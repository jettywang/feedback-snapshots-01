"""Executable acceptance matrix for the gated startup chain.

Runs the same scenario sequence on both ``asyncio`` and ``Trio``:

* ``cancel-before-confirm``: cancellation while the control task holds the
  acquired resource but has not yet called ``task_status.started``; the
  launcher reclaims the resource, then a fresh generation starts and consumes.
* ``cancel-after-confirm-before-claim``: cancellation after the handshake value
  was delivered but before the generation's consumer claims the lease; the
  confirmed resource is closed by that generation's consumer cleanup, then a
  fresh generation starts and consumes.
* ``permission-failure-restart``: the control task ends early because the
  permission configuration rejects it; the service immediately restarts with a
  valid configuration and the new generation consumes.
* ``plain-start-soon``: an ordinary task started with ``TaskGroup.start_soon``
  runs alongside a gated generation exactly as before.

Each case records explicit checks plus the full ordered journal.  The module is
both the reference verification (``python -m batch_service.demo``) and a
reusable probe for external acceptance tests.
"""

from __future__ import annotations

import traceback
from dataclasses import dataclass, field
from typing import Any

import anyio
import sniffio

from .journal import Journal
from .launch import (
    BatchLauncher,
    GenerationHandle,
    GenerationRegistry,
    LaunchOptions,
    PermissionConfig,
    PermissionDeniedError,
    StaleGenerationError,
)
from .resources import ResourceBroker

CASE_CANCEL_BEFORE_CONFIRM = "cancel-before-confirm-restart"
CASE_CANCEL_AFTER_CONFIRM = "cancel-after-confirm-before-claim-restart"
CASE_PERMISSION_FAILURE = "permission-failure-immediate-restart"
CASE_PLAIN_START_SOON = "plain-start-soon-coexistence"

WAIT_TIMEOUT_SECONDS = 20.0


@dataclass(slots=True)
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass(slots=True)
class CaseReport:
    name: str
    checks: list[Check] = field(default_factory=list)
    error: str | None = None

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        self.checks.append(Check(name=name, passed=bool(condition), detail=detail))
        return bool(condition)

    @property
    def ok(self) -> bool:
        return self.error is None and all(check.passed for check in self.checks)

    @property
    def passed_count(self) -> int:
        return sum(check.passed for check in self.checks)

    @property
    def failed_checks(self) -> list[Check]:
        return [check for check in self.checks if not check.passed]

    def to_dict(self, journal: Journal) -> dict[str, Any]:
        return {
            "case": self.name,
            "ok": self.ok,
            "error": self.error,
            "checks": [
                {"name": check.name, "passed": check.passed, "detail": check.detail}
                for check in self.checks
            ],
            "timeline": [
                {
                    "seq": record.seq,
                    "elapsed_ms": round(record.elapsed_ms, 3),
                    "phase": record.phase,
                    "epoch": record.epoch,
                    "resource_id": record.resource_id,
                    "actor": record.actor,
                    "detail": record.detail,
                }
                for record in journal.for_case(self.name)
            ],
        }


@dataclass(slots=True)
class BackendReport:
    backend: str
    cases: list[CaseReport] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(case.ok for case in self.cases)

    def to_dict(self, journal: Journal) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "ok": self.ok,
            "cases": [case.to_dict(journal) for case in self.cases],
        }


@dataclass(slots=True)
class AcceptanceReport:
    backends: list[BackendReport] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(backend.ok for backend in self.backends)

    def to_dict(self, journals: dict[str, Journal]) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "backends": [
                backend.to_dict(journals[backend.backend]) for backend in self.backends
            ],
        }


@dataclass(slots=True)
class Environment:
    journal: Journal
    broker: ResourceBroker
    registry: GenerationRegistry
    launcher: BatchLauncher

    @classmethod
    def create(cls) -> Environment:
        journal = Journal()
        broker = ResourceBroker(journal)
        registry = GenerationRegistry(journal)
        launcher = BatchLauncher(journal=journal, broker=broker, registry=registry)
        return cls(journal=journal, broker=broker, registry=registry, launcher=launcher)


async def wait_event(event: anyio.Event, label: str) -> None:
    try:
        with anyio.fail_after(WAIT_TIMEOUT_SECONDS):
            await event.wait()
    except TimeoutError as exc:
        raise AssertionError(f"timed out waiting for {label}") from exc


async def confirm_barrier(handle: GenerationHandle, lease: Any) -> None:
    handle.signals.confirm_waiting.set()
    await handle.signals.confirm_release.wait()


async def claim_barrier(handle: GenerationHandle, lease: Any) -> None:
    handle.signals.consumer_waiting.set()
    await handle.signals.claim_release.wait()


def matrix_options() -> LaunchOptions:
    return LaunchOptions(
        consume_items=3,
        confirm_barrier=confirm_barrier,
        claim_barrier=claim_barrier,
    )


async def drive_to_first_consume(
    handle: GenerationHandle, *, release_claim: bool = True
) -> None:
    """Release config/confirm gates and drive a generation to first consumption."""
    handle.signals.config_release.set()
    await wait_event(handle.signals.resource_ready, "resource_ready")
    handle.signals.confirm_release.set()
    await wait_event(handle.signals.confirmed, "confirmed")
    await wait_event(handle.signals.consumer_waiting, "consumer_waiting")
    if release_claim:
        handle.signals.claim_release.set()
    await wait_event(handle.signals.available, "available")


def assert_stale_rejected(env: Environment, handle: GenerationHandle) -> bool:
    try:
        assert handle.lease is not None
        env.registry.accept(handle.generation, handle.lease, actor="delayed-old-result")
    except StaleGenerationError:
        return True

    return False


async def case_cancel_before_confirm(env: Environment) -> CaseReport:
    report = CaseReport(CASE_CANCEL_BEFORE_CONFIRM)
    journal = env.journal
    options = matrix_options()
    try:
        async with anyio.create_task_group() as driver_tg:
            first = env.launcher.new_handle(CASE_CANCEL_BEFORE_CONFIRM)
            driver_tg.start_soon(
                env.launcher.run_generation, first, PermissionConfig(), options
            )
            await wait_event(first.signals.config_waiting, "A config_waiting")
            first.signals.config_release.set()
            await wait_event(first.signals.resource_ready, "A resource_ready")
            await wait_event(first.signals.confirm_waiting, "A confirm_waiting")

            first_resource = first.lease
            assert first_resource is not None
            report.check(
                "cancel point A is before confirmation",
                not first.signals.confirmed.is_set(),
                f"confirmed={first.signals.confirmed.is_set()}",
            )
            report.check(
                "resource was applied for before confirmation",
                first_resource.resource.close_count == 0,
                f"resource={first_resource.resource_id} close_count="
                f"{first_resource.resource.close_count}",
            )

            first.cancel()
            await wait_event(first.finished, "A first generation finished")
            report.check(
                "first generation outcome is cancelled",
                first.outcome == "cancelled",
                f"outcome={first.outcome!r} error={first.error!r}",
            )
            old_resource = first_resource.resource
            report.check(
                "pre-confirmation resource closed exactly once",
                old_resource.close_count == 1,
                f"close_count={old_resource.close_count}",
            )
            report.check(
                "pre-confirmation resource reclaimed by the control/launcher side",
                old_resource.closed_by is not None
                and first.control_actor in old_resource.closed_by,
                f"closed_by={old_resource.closed_by!r}",
            )
            report.check(
                "cancelled generation was never bound through the registry",
                journal.last(
                    "handover_bound",
                    case=CASE_CANCEL_BEFORE_CONFIRM,
                    epoch=first.generation.epoch,
                )
                is None,
            )
            seq_acquired = journal.seq_of(
                "resource_acquired",
                case=CASE_CANCEL_BEFORE_CONFIRM,
                epoch=first.generation.epoch,
            )
            seq_old_close = journal.seq_of(
                "resource_close_done",
                case=CASE_CANCEL_BEFORE_CONFIRM,
                epoch=first.generation.epoch,
            )
            report.check(
                "old resource acquired before its cleanup close",
                seq_acquired is not None
                and seq_old_close is not None
                and seq_acquired < seq_old_close,
                f"acquired_seq={seq_acquired} close_seq={seq_old_close}",
            )

            # Immediate restart of a new generation.
            second = env.launcher.new_handle(CASE_CANCEL_BEFORE_CONFIRM)
            driver_tg.start_soon(
                env.launcher.run_generation, second, PermissionConfig(), options
            )
            await wait_event(second.signals.config_waiting, "A2 config_waiting")
            await drive_to_first_consume(second)

            new_resource = second.lease.resource if second.lease is not None else None
            assert new_resource is not None
            report.check(
                "restart obtains a distinct resource",
                new_resource.resource_id != old_resource.resource_id,
                f"old={old_resource.resource_id} new={new_resource.resource_id}",
            )
            seq_new_begin = journal.seq_of(
                "generation_begin",
                case=CASE_CANCEL_BEFORE_CONFIRM,
                epoch=second.generation.epoch,
            )
            seq_first_consume = journal.seq_of(
                "consume_start",
                case=CASE_CANCEL_BEFORE_CONFIRM,
                epoch=second.generation.epoch,
            )
            report.check(
                "new generation starts consuming after old cleanup",
                seq_old_close is not None
                and seq_new_begin is not None
                and seq_first_consume is not None
                and seq_old_close < seq_new_begin < seq_first_consume,
                f"old_close={seq_old_close} new_begin={seq_new_begin} "
                f"first_consume={seq_first_consume}",
            )
            report.check(
                "new resource is open while its consumer runs",
                new_resource.close_count == 0,
                f"close_count={new_resource.close_count}",
            )

            # A delayed result from the cancelled generation arrives now.
            report.check(
                "delayed old result cannot be claimed by the restart",
                assert_stale_rejected(env, first),
                "registry.accept raised StaleGenerationError",
            )
            report.check(
                "stale rejection is recorded in the journal",
                journal.last(
                    "stale_result_rejected",
                    case=CASE_CANCEL_BEFORE_CONFIRM,
                    epoch=first.generation.epoch,
                )
                is not None,
            )

            # A late cleanup from the old launch must be a no-op and must not
            # touch the new generation's resource.
            late_close_performed = await first.lease.close(
                actor="late-old-cleanup-callback"
            )  # type: ignore[union-attr]
            report.check(
                "late old cleanup closes nothing additional",
                late_close_performed is False and old_resource.close_count == 1,
                f"performed={late_close_performed} close_count={old_resource.close_count}",
            )
            report.check(
                "old cleanup does not interrupt the new generation",
                new_resource.close_count == 0 and not second.finished.is_set(),
                f"new_close_count={new_resource.close_count} finished={second.finished.is_set()}",
            )

            await wait_event(second.finished, "A2 second generation finished")
            report.check(
                "restart generation completes normally",
                second.outcome == "completed",
                f"outcome={second.outcome!r} error={second.error!r}",
            )
            report.check(
                "new resource closed exactly once by its own consumer",
                new_resource.close_count == 1
                and second.consumer_actor in (new_resource.closed_by or ""),
                f"close_count={new_resource.close_count} closed_by={new_resource.closed_by!r}",
            )
    except BaseException as exc:  # - reported by the matrix
        report.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"

    return report


async def case_cancel_after_confirm(env: Environment) -> CaseReport:
    report = CaseReport(CASE_CANCEL_AFTER_CONFIRM)
    journal = env.journal
    options = matrix_options()
    try:
        async with anyio.create_task_group() as driver_tg:
            first = env.launcher.new_handle(CASE_CANCEL_AFTER_CONFIRM)
            driver_tg.start_soon(
                env.launcher.run_generation, first, PermissionConfig(), options
            )
            await wait_event(first.signals.config_waiting, "B config_waiting")
            first.signals.config_release.set()
            await wait_event(first.signals.resource_ready, "B resource_ready")
            first.signals.confirm_release.set()
            await wait_event(first.signals.confirmed, "B confirmed")
            await wait_event(first.signals.consumer_waiting, "B consumer_waiting")

            assert first.lease is not None
            confirmed_resource = first.lease.resource
            report.check(
                "cancel point B is after confirmation was sent",
                first.signals.confirmed.is_set(),
            )
            report.check(
                "consumer has not claimed the resource yet",
                not first.signals.claimed.is_set()
                and not first.signals.available.is_set()
                and first.lease.claimed is False,
                f"claimed={first.signals.claimed.is_set()} available={first.signals.available.is_set()}",
            )
            report.check(
                "confirmed resource is still open before the claim",
                confirmed_resource.close_count == 0,
                f"close_count={confirmed_resource.close_count}",
            )
            report.check(
                "confirmed lease is bound to this generation",
                journal.last(
                    "handover_bound",
                    case=CASE_CANCEL_AFTER_CONFIRM,
                    epoch=first.generation.epoch,
                )
                is not None,
            )

            first.cancel()
            await wait_event(first.finished, "B first generation finished")
            report.check(
                "first generation outcome is cancelled",
                first.outcome == "cancelled",
                f"outcome={first.outcome!r} error={first.error!r}",
            )
            report.check(
                "confirmed resource closed exactly once",
                confirmed_resource.close_count == 1,
                f"close_count={confirmed_resource.close_count}",
            )
            report.check(
                "confirmed resource cleanup belongs to this generation's consumer",
                confirmed_resource.closed_by is not None
                and first.consumer_actor in confirmed_resource.closed_by,
                f"closed_by={confirmed_resource.closed_by!r}",
            )
            report.check(
                "cancelled-before-claim consumer never started consumption",
                journal.seq_of(
                    "consume_start",
                    case=CASE_CANCEL_AFTER_CONFIRM,
                    epoch=first.generation.epoch,
                )
                is None,
                "no consume_start record for the cancelled generation",
            )
            seq_bound = journal.seq_of(
                "handover_bound",
                case=CASE_CANCEL_AFTER_CONFIRM,
                epoch=first.generation.epoch,
            )
            seq_old_close = journal.seq_of(
                "resource_close_done",
                case=CASE_CANCEL_AFTER_CONFIRM,
                epoch=first.generation.epoch,
            )
            seq_parked = journal.seq_of(
                "consumer_start",
                case=CASE_CANCEL_AFTER_CONFIRM,
                epoch=first.generation.epoch,
            )
            report.check(
                "ordering: bound -> consumer started -> close",
                seq_bound is not None
                and seq_parked is not None
                and seq_old_close is not None
                and seq_bound < seq_parked < seq_old_close,
                f"bound={seq_bound} consumer_start={seq_parked} close={seq_old_close}",
            )

            # Immediate restart.
            second = env.launcher.new_handle(CASE_CANCEL_AFTER_CONFIRM)
            driver_tg.start_soon(
                env.launcher.run_generation, second, PermissionConfig(), options
            )
            await wait_event(second.signals.config_waiting, "B2 config_waiting")
            await drive_to_first_consume(second)

            assert second.lease is not None
            new_resource = second.lease.resource
            report.check(
                "restart owns a new resource",
                new_resource.resource_id != confirmed_resource.resource_id,
                f"old={confirmed_resource.resource_id} new={new_resource.resource_id}",
            )
            seq_new_begin = journal.seq_of(
                "generation_begin",
                case=CASE_CANCEL_AFTER_CONFIRM,
                epoch=second.generation.epoch,
            )
            seq_first_consume = journal.seq_of(
                "consume_start",
                case=CASE_CANCEL_AFTER_CONFIRM,
                epoch=second.generation.epoch,
            )
            report.check(
                "new first consumption is timed after old generation's close",
                seq_old_close is not None
                and seq_new_begin is not None
                and seq_first_consume is not None
                and seq_old_close < seq_new_begin < seq_first_consume,
                f"old_close={seq_old_close} new_begin={seq_new_begin} "
                f"first_consume={seq_first_consume}",
            )

            report.check(
                "stale confirmed lease from old generation is rejected",
                assert_stale_rejected(env, first),
            )
            late_close = await first.lease.close(actor="late-old-cleanup-callback")  # type: ignore[union-attr]
            report.check(
                "old generation's late cleanup stays idempotent",
                late_close is False and confirmed_resource.close_count == 1,
                f"performed={late_close} count={confirmed_resource.close_count}",
            )
            report.check(
                "old cancellation cleanup did not interrupt the new generation",
                new_resource.close_count == 0 and second.outcome is None,
                f"new_close={new_resource.close_count} outcome={second.outcome!r}",
            )

            await wait_event(second.finished, "B2 second generation finished")
            report.check(
                "restart generation completes",
                second.outcome == "completed",
                f"outcome={second.outcome!r} error={second.error!r}",
            )
            report.check(
                "new resource closed once by the new consumer",
                new_resource.close_count == 1
                and second.consumer_actor in (new_resource.closed_by or ""),
                f"count={new_resource.close_count} closed_by={new_resource.closed_by!r}",
            )
    except BaseException as exc:  # - reported by the matrix
        report.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"

    return report


async def case_permission_failure_restart(env: Environment) -> CaseReport:
    report = CaseReport(CASE_PERMISSION_FAILURE)
    journal = env.journal
    options = matrix_options()
    try:
        async with anyio.create_task_group() as driver_tg:
            failed = env.launcher.new_handle(CASE_PERMISSION_FAILURE)
            denied_config = PermissionConfig(
                allowed=False,
                reason="permission configuration denies this batch profile",
                version="config-bad",
            )
            driver_tg.start_soon(
                env.launcher.run_generation, failed, denied_config, options
            )
            await wait_event(failed.signals.config_waiting, "C config_waiting")
            failed.signals.config_release.set()
            await wait_event(failed.finished, "C failed generation finished")

            report.check(
                "failed generation outcome is failed",
                failed.outcome == "failed",
                f"outcome={failed.outcome!r}",
            )
            report.check(
                "failure is the permission denial",
                isinstance(failed.error, PermissionDeniedError),
                f"error={type(failed.error).__name__}: {failed.error}",
            )
            report.check(
                "failed control task never published a resource lease",
                failed.lease is None and failed.leases == [],
                f"lease={failed.lease!r} leases={len(failed.leases)}",
            )
            orphan_resources = [
                resource
                for resource in env.broker.resources.values()
                if resource.epoch == failed.generation.epoch
            ]
            report.check(
                "no consumption resource was applied for after denial",
                orphan_resources == [],
                f"resources={[r.resource_id for r in orphan_resources]}",
            )
            seq_denied = journal.seq_of(
                "permission_denied",
                case=CASE_PERMISSION_FAILURE,
                epoch=failed.generation.epoch,
            )
            report.check(
                "permission denial is recorded",
                seq_denied is not None,
            )

            # Immediate restart with a corrected configuration.
            restarted = env.launcher.new_handle(CASE_PERMISSION_FAILURE)
            driver_tg.start_soon(
                env.launcher.run_generation,
                restarted,
                PermissionConfig(allowed=True, version="config-fixed"),
                options,
            )
            await wait_event(restarted.signals.config_waiting, "C2 config_waiting")
            await drive_to_first_consume(restarted)
            assert restarted.lease is not None
            restarted_resource = restarted.lease.resource

            seq_begin = journal.seq_of(
                "generation_begin",
                case=CASE_PERMISSION_FAILURE,
                epoch=restarted.generation.epoch,
            )
            seq_first = journal.seq_of(
                "consume_start",
                case=CASE_PERMISSION_FAILURE,
                epoch=restarted.generation.epoch,
            )
            report.check(
                "restart after failure reaches first consumption in order",
                seq_denied is not None
                and seq_begin is not None
                and seq_first is not None
                and seq_denied < seq_begin < seq_first,
                f"denied={seq_denied} begin={seq_begin} consume={seq_first}",
            )
            await wait_event(restarted.finished, "C2 restart finished")
            report.check(
                "restarted generation completes",
                restarted.outcome == "completed",
                f"outcome={restarted.outcome!r} error={restarted.error!r}",
            )
            report.check(
                "restarted resource closed exactly once by its consumer",
                restarted_resource.close_count == 1
                and restarted.consumer_actor in (restarted_resource.closed_by or ""),
                f"count={restarted_resource.close_count} closed_by={restarted_resource.closed_by!r}",
            )
    except BaseException as exc:  # - reported by the matrix
        report.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"

    return report


async def case_plain_start_soon(env: Environment) -> CaseReport:
    report = CaseReport(CASE_PLAIN_START_SOON)
    journal = env.journal
    plain_done = anyio.Event()

    async def plain_worker() -> None:
        journal.add(
            "plain_task_start",
            case=CASE_PLAIN_START_SOON,
            actor="plain-start-soon",
            detail="ordinary task launched via TaskGroup.start_soon",
        )
        await anyio.sleep(0)
        journal.add(
            "plain_task_done",
            case=CASE_PLAIN_START_SOON,
            actor="plain-start-soon",
            detail="ordinary task completed without any confirmation gate",
        )
        plain_done.set()

    try:
        options = matrix_options()
        async with anyio.create_task_group() as driver_tg:
            driver_tg.start_soon(plain_worker)
            gated = env.launcher.new_handle(CASE_PLAIN_START_SOON)
            driver_tg.start_soon(
                env.launcher.run_generation, gated, PermissionConfig(), options
            )

            await wait_event(plain_done, "plain worker done")
            report.check(
                "plain start_soon task runs with the original API",
                journal.last("plain_task_done", case=CASE_PLAIN_START_SOON) is not None,
            )

            await wait_event(gated.signals.config_waiting, "D config_waiting")
            await drive_to_first_consume(gated)
            await wait_event(gated.finished, "D gated generation finished")
            report.check(
                "gated generation coexists with plain start_soon tasks",
                gated.outcome == "completed",
                f"outcome={gated.outcome!r} error={gated.error!r}",
            )
    except BaseException as exc:  # - reported by the matrix
        report.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"

    return report


CASE_FUNCTIONS = (
    case_cancel_before_confirm,
    case_cancel_after_confirm,
    case_permission_failure_restart,
    case_plain_start_soon,
)


async def _run_backend_matrix() -> tuple[BackendReport, Journal]:
    backend = sniffio.current_async_library()
    env = Environment.create()
    backend_report = BackendReport(backend=backend)
    for case_function in CASE_FUNCTIONS:
        backend_report.cases.append(await case_function(env))

    return backend_report, env.journal


def run_backend_with_journal(backend: str) -> tuple[BackendReport, Journal]:
    """Run every case on one backend and return the report plus its timeline."""
    return anyio.run(_run_backend_matrix, backend=backend)


def run_backend(backend: str) -> BackendReport:
    backend_report, _journal = run_backend_with_journal(backend)
    return backend_report


def run_matrix() -> AcceptanceReport:
    report = AcceptanceReport()
    for backend in ("asyncio", "trio"):
        report.backends.append(run_backend(backend))

    return report


def run_matrix_with_journals() -> tuple[AcceptanceReport, dict[str, Journal]]:
    """Run the matrix on both backends and return reports with their journals."""
    report = AcceptanceReport()
    journals: dict[str, Journal] = {}
    for backend in ("asyncio", "trio"):
        backend_report, journal = run_backend_with_journal(backend)
        report.backends.append(backend_report)
        journals[backend] = journal

    return report, journals


def render_text_with_journals(
    report: AcceptanceReport, journals: dict[str, Journal]
) -> str:
    lines: list[str] = []
    for backend_report in report.backends:
        journal = journals[backend_report.backend]
        lines.append("=" * 92)
        lines.append(
            f"Batch launch-chain acceptance — backend: {backend_report.backend}"
        )
        lines.append("=" * 92)
        total_checks = sum(
            case.passed_count + len(case.failed_checks) for case in backend_report.cases
        )
        passed_checks = sum(case.passed_count for case in backend_report.cases)
        for case in backend_report.cases:
            status = "PASS" if case.ok else "FAIL"
            lines.append("")
            lines.append(f"[{status}] {case.name}")
            if case.error is not None:
                lines.append(f"  CASE ERROR: {case.error}")
            for check in case.checks:
                mark = "ok  " if check.passed else "FAIL"
                lines.append(f"  {mark} {check.name}")
                if check.detail:
                    lines.append(f"         {check.detail}")

            records = journal.for_case(case.name)
            if records:
                lines.append(
                    "  ordered timeline (seq, t_ms, phase, gen, resource, actor):"
                )
                for record in records:
                    resource = record.resource_id or "-"
                    epoch = f"e{record.epoch}" if record.epoch is not None else "-"
                    lines.append(
                        f"    #{record.seq:03d} +{record.elapsed_ms:8.3f}ms "
                        f"{record.phase:28s} {epoch:>3s} {resource:22s} {record.actor}"
                    )
                    if record.detail:
                        lines.append(f"           ↳ {record.detail}")

        lines.append("")
        lines.append(
            f"backend summary: {passed_checks}/{total_checks} checks passed; "
            f"cases={sum(case.ok for case in backend_report.cases)}/"
            f"{len(backend_report.cases)}"
        )

    lines.append("=" * 92)
    if report.ok:
        lines.append("OVERALL: ALL ACCEPTANCE CHECKS PASSED on asyncio and Trio")
    else:
        lines.append("OVERALL: ACCEPTANCE FAILURES PRESENT")
    lines.append("=" * 92)
    return "\n".join(lines)
