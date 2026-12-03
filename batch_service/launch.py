"""Generation-bound gated startup built on AnyIO's task-group handshake.

The startup chain mirrors a batch service that must not accept orders until a
control task has verified the permission configuration and obtained the
consumption resource:

1. The control task (started with ``TaskGroup.start``) waits for the permission
   configuration to be available, checks it and applies for a resource.
2. While the resource is not yet confirmed, the control task retains cleanup
   responsibility and closes it in its ``finally`` block if the launch is
   cancelled or fails.
3. The control task then calls ``task_status.started(lease)``.  That handshake
   value is the atomic ownership transfer: the parent receives the
   generation-bound :class:`ResourceLease` and spawns this generation's consumer
   with ``TaskGroup.start_soon``.
4. The consumer claims the lease before the first consumption starts and closes
   the resource when it exits.  Lease/resource close is idempotent and a
   generation-scoped reaper in :meth:`BatchLauncher.run_generation` guarantees
   that every published lease is closed exactly once even in the narrow race
   where cancellation hits the handshake itself.
5. Every object carries a :class:`Generation` epoch.  The
   :class:`GenerationRegistry` only accepts results for the current epoch, so a
   delayed result from an old launch can never be claimed by a restart.

Plain ``TaskGroup.start_soon`` tasks are untouched by this machinery and keep
working exactly as before for tasks that need no confirmation.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Awaitable, Callable

import anyio

from .journal import Journal
from .resources import ResourceBroker

if TYPE_CHECKING:
    from anyio.abc import TaskStatus

    from .resources import ConsumptionResource


class PermissionDeniedError(RuntimeError):
    """Raised by the control task when the permission configuration rejects it."""


class StaleGenerationError(RuntimeError):
    """Raised when a result belonging to a previous generation is accepted."""


@dataclass(frozen=True, slots=True)
class Generation:
    """Identity of one startup attempt.

    The epoch is monotonic per :class:`GenerationRegistry`; every resource,
    lease, record and callback from a launch carries the generation it was
    created for.
    """

    epoch: int
    label: str


@dataclass(frozen=True, slots=True)
class PermissionConfig:
    """The permission configuration the control task verifies."""

    allowed: bool = True
    reason: str = "permission configuration verified"
    version: str = "config-1"


class LaunchSignals:
    """Deterministic synchronization points for one generation.

    The ``*_waiting`` events are set by the tasks when they reach a point and
    the ``*_release`` events are driven by the service (or by the acceptance
    driver) to let the chain proceed.  The ``confirmed``/``claimed``/
    ``available`` events are observation points.
    """

    def __init__(self) -> None:
        self.config_waiting = anyio.Event()
        self.config_release = anyio.Event()
        self.confirm_waiting = anyio.Event()
        self.confirm_release = anyio.Event()
        self.confirmed = anyio.Event()
        self.consumer_waiting = anyio.Event()
        self.claim_release = anyio.Event()
        self.claimed = anyio.Event()
        self.available = anyio.Event()
        self.resource_ready = anyio.Event()


Barrier = Callable[["GenerationHandle", "ResourceLease"], Awaitable[None]]


@dataclass(slots=True)
class LaunchOptions:
    """Tuning and optional deterministic barriers for one generation."""

    consume_items: int = 3
    confirm_barrier: Barrier | None = None
    claim_barrier: Barrier | None = None


class ResourceLease:
    """The ownership token for one confirmed consumption resource."""

    def __init__(
        self,
        generation: Generation,
        resource: ConsumptionResource,
        journal: Journal,
        case: str,
    ) -> None:
        self.generation = generation
        self.resource = resource
        self.journal = journal
        self.case = case
        self.claimed = False
        self._closed = False

    @property
    def resource_id(self) -> str:
        return self.resource.resource_id

    async def claim(self, *, actor: str) -> None:
        """The generation's consumer picks up the resource and starts using it."""
        if self.claimed:
            return

        self.claimed = True
        self.journal.add(
            "consumer_claim",
            case=self.case,
            epoch=self.generation.epoch,
            resource_id=self.resource_id,
            actor=actor,
        )

    async def close(self, *, actor: str) -> bool:
        """Release the leased resource; safe to call from multiple cleanup paths."""
        if self._closed:
            return await self.resource.aclose(closer=actor, case=self.case)

        self._closed = True
        return await self.resource.aclose(closer=actor, case=self.case)


class GenerationHandle:
    """Handle to one running or finished generation."""

    def __init__(self, generation: Generation, case: str) -> None:
        self.generation = generation
        self.case = case
        self.signals = LaunchSignals()
        self.leases: list[ResourceLease] = []
        self.lease: ResourceLease | None = None
        self.finished = anyio.Event()
        self.scope: anyio.CancelScope | None = None
        self.outcome: str | None = None
        self.error: BaseException | None = None
        self.control_actor = f"control:{case}:gen{generation.epoch}"
        self.consumer_actor = f"consumer:{case}:gen{generation.epoch}"

    def publish_lease(self, lease: ResourceLease) -> None:
        self.leases.append(lease)
        self.lease = lease

    def bind_scope(self, scope: anyio.CancelScope) -> None:
        self.scope = scope

    def cancel(self, *, reason: str = "cancelled by startup-chain driver") -> None:
        """Cancel this generation only.

        The generation owns its own cancel scope and task group, so cancelling
        here cannot reach another generation.
        """
        if self.scope is None:
            raise RuntimeError("generation scope is not bound yet")

        self.scope.cancel(reason)


class GenerationRegistry:
    """Tracks the current generation and rejects stale handoff results."""

    def __init__(self, journal: Journal) -> None:
        self.journal = journal
        self._epoch = 0
        self.current: Generation | None = None

    def begin(self, case: str) -> Generation:
        self._epoch += 1
        generation = Generation(epoch=self._epoch, label=case)
        self.current = generation
        self.journal.add(
            "generation_begin",
            case=case,
            epoch=generation.epoch,
            actor="generation-registry",
            detail=f"new generation for case {case!r}",
        )
        return generation

    def is_current(self, generation: Generation) -> bool:
        return self.current is not None and generation.epoch == self.current.epoch

    def accept(
        self, generation: Generation, lease: ResourceLease, *, actor: str
    ) -> None:
        """Bind a confirmed lease to its generation if it is still current.

        A result whose epoch differs from the current generation is a delayed
        old result and is rejected (and recorded) instead of being adopted.
        """
        if not self.is_current(generation):
            current_epoch = self.current.epoch if self.current is not None else None
            self.journal.add(
                "stale_result_rejected",
                case=lease.case,
                epoch=generation.epoch,
                resource_id=lease.resource_id,
                actor=actor,
                detail=(
                    f"result epoch {generation.epoch} is stale; "
                    f"current epoch {current_epoch}"
                ),
            )
            raise StaleGenerationError(
                f"delayed result from generation {generation.epoch} cannot be claimed "
                f"by generation {current_epoch}"
            )

        self.journal.add(
            "handover_bound",
            case=lease.case,
            epoch=generation.epoch,
            resource_id=lease.resource_id,
            actor=actor,
            detail="confirmed resource bound to this generation",
        )


class BatchLauncher:
    """Runs the gated control-to-consumer startup chain per generation."""

    def __init__(
        self, *, journal: Journal, broker: ResourceBroker, registry: GenerationRegistry
    ) -> None:
        self.journal = journal
        self.broker = broker
        self.registry = registry

    def new_handle(self, case: str) -> GenerationHandle:
        generation = self.registry.begin(case)
        return GenerationHandle(generation, case)

    async def run_generation(
        self,
        handle: GenerationHandle,
        config: PermissionConfig,
        options: LaunchOptions | None = None,
    ) -> None:
        """Run one generation to completion, recording its outcome on ``handle``.

        Expected startup failures and cancellations requested through
        :meth:`GenerationHandle.cancel` are captured in ``handle.outcome``.
        Cancellation from an outer scope (whole-service shutdown) is re-raised
        after the generation's leases have been reaped.
        """
        options = options or LaunchOptions()
        scope = anyio.CancelScope()
        handle.bind_scope(scope)
        cancelled_exc = anyio.get_cancelled_exc_class()

        try:
            with scope:
                await self._run_chain(handle, config, options)

            handle.outcome = "cancelled" if scope.cancelled_caught else "completed"
        except cancelled_exc:
            if scope.cancel_called:
                handle.outcome = "cancelled"
                self.journal.add(
                    "generation_cancelled",
                    case=handle.case,
                    epoch=handle.generation.epoch,
                    actor="launcher",
                )
            else:
                handle.outcome = "cancelled_external"
                raise
        except BaseException as exc:  # recorded as a generation failure
            handle.outcome = "failed"
            handle.error = unwrap_exception_group(exc)
            self.journal.add(
                "generation_failed",
                case=handle.case,
                epoch=handle.generation.epoch,
                actor="launcher",
                detail=f"{type(handle.error).__name__}: {handle.error}",
            )
        finally:
            await self._reap_leases(handle)
            handle.finished.set()

    async def _run_chain(
        self,
        handle: GenerationHandle,
        config: PermissionConfig,
        options: LaunchOptions,
    ) -> None:
        signals = handle.signals
        async with anyio.create_task_group() as task_group:
            lease = await task_group.start(
                control_task,
                handle,
                config,
                options,
                self,
            )
            assert isinstance(lease, ResourceLease)
            self.registry.accept(handle.generation, lease, actor="launcher.start")
            signals.confirmed.set()
            task_group.start_soon(consumer_task, handle, lease, options)

    async def _reap_leases(self, handle: GenerationHandle) -> None:
        for lease in list(handle.leases):
            with contextlib.suppress(Exception):
                with anyio.CancelScope(shield=True):
                    await lease.close(
                        actor=f"generation-reaper:gen{handle.generation.epoch}"
                    )


def unwrap_exception_group(exc: BaseException) -> BaseException:
    """Return the meaningful leaf exception from a single-leaf exception group."""
    if isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        return unwrap_exception_group(exc.exceptions[0])

    return exc


async def control_task(
    handle: GenerationHandle,
    config: PermissionConfig,
    options: LaunchOptions,
    launcher: BatchLauncher,
    *,
    task_status: TaskStatus[ResourceLease],
) -> None:
    """Control task: verify permissions, obtain resources, then confirm.

    The resource is reclaimed here unless ``task_status.started`` was reached,
    at which point ownership moves to the generation's consumer.
    """
    signals = handle.signals
    journal = launcher.journal
    broker = launcher.broker
    lease: ResourceLease | None = None
    handed_off = False

    journal.add(
        "control_start",
        case=handle.case,
        epoch=handle.generation.epoch,
        actor=handle.control_actor,
    )
    try:
        signals.config_waiting.set()
        journal.add(
            "config_wait",
            case=handle.case,
            epoch=handle.generation.epoch,
            actor=handle.control_actor,
            detail="waiting for permission configuration",
        )
        await signals.config_release.wait()

        journal.add(
            "permission_check_start",
            case=handle.case,
            epoch=handle.generation.epoch,
            actor=handle.control_actor,
            detail=f"config version {config.version}",
        )
        if not config.allowed:
            journal.add(
                "permission_denied",
                case=handle.case,
                epoch=handle.generation.epoch,
                actor=handle.control_actor,
                detail=config.reason,
            )
            raise PermissionDeniedError(config.reason)

        journal.add(
            "permission_granted",
            case=handle.case,
            epoch=handle.generation.epoch,
            actor=handle.control_actor,
            detail=config.reason,
        )

        resource = await broker.acquire(handle.generation, case=handle.case)
        lease = ResourceLease(handle.generation, resource, journal, handle.case)
        handle.publish_lease(lease)
        signals.resource_ready.set()

        if options.confirm_barrier is not None:
            await options.confirm_barrier(handle, lease)

        journal.add(
            "confirm_send",
            case=handle.case,
            epoch=handle.generation.epoch,
            resource_id=lease.resource_id,
            actor=handle.control_actor,
            detail="task_status.started()",
        )
        task_status.started(lease)
        handed_off = True
        journal.add(
            "confirm_sent",
            case=handle.case,
            epoch=handle.generation.epoch,
            resource_id=lease.resource_id,
            actor=handle.control_actor,
        )
    finally:
        if lease is not None and not handed_off:
            journal.add(
                "control_cleanup_start",
                case=handle.case,
                epoch=handle.generation.epoch,
                resource_id=lease.resource_id,
                actor=handle.control_actor,
                detail="reclaiming unconfirmed resource",
            )
            with anyio.CancelScope(shield=True):
                await lease.close(actor=f"{handle.control_actor}:unconfirmed-cleanup")


async def consumer_task(
    handle: GenerationHandle,
    lease: ResourceLease,
    options: LaunchOptions,
) -> None:
    """This generation's consumer: claim the lease and run the consumption loop."""
    signals = handle.signals
    journal = lease.journal
    actor = handle.consumer_actor
    journal.add(
        "consumer_start",
        case=handle.case,
        epoch=handle.generation.epoch,
        resource_id=lease.resource_id,
        actor=actor,
    )
    try:
        if options.claim_barrier is not None:
            await options.claim_barrier(handle, lease)

        with anyio.CancelScope(shield=True):
            await lease.claim(actor=actor)
        signals.claimed.set()
        signals.available.set()
        journal.add(
            "consume_start",
            case=handle.case,
            epoch=handle.generation.epoch,
            resource_id=lease.resource_id,
            actor=actor,
            detail="first consumption begins",
        )
        for item in range(options.consume_items):
            journal.add(
                "consume_item",
                case=handle.case,
                epoch=handle.generation.epoch,
                resource_id=lease.resource_id,
                actor=actor,
                detail=f"processed item {item + 1}/{options.consume_items}",
            )
            await anyio.sleep(0)
    finally:
        journal.add(
            "consumer_exit",
            case=handle.case,
            epoch=handle.generation.epoch,
            resource_id=lease.resource_id,
            actor=actor,
        )
        with anyio.CancelScope(shield=True):
            await lease.close(actor=f"{actor}:lease-owner")
