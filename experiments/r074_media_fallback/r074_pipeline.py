"""Candidate media generations, the in-process fallback gate, and the
connection-scoped conversion task/stream machinery for R074.

The central invariant is that a :class:`Plan` bundles one candidate together
with the media type and the immutable stream profile used for a single
response.  The response headers are published from that same plan, so a
response can never advertise the new candidate's media type while delivering
the old generation's bytes (or vice versa).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
import itertools
import time
from typing import Any, Callable

MEDIA_SUMMARY = 'application/json'
MEDIA_DOWNLOAD_LEGACY = 'application/vnd.feedback.r074.report+legacy'
MEDIA_DOWNLOAD_V2 = 'application/vnd.feedback.r074.report+v2'

LEGACY_GENERATION = 'legacy'
CANDIDATE_GENERATION = 'candidate'

# The leading tag is the wire-format signature of the generation that produced
# the body.  It makes a Content-Type/bytes mismatch directly observable.
LEGACY_TAG = b'R074-LEGACY/1\n'
V2_TAG = b'R074-V2/2\n'

_CONVERGENCE_BOUND_SECONDS = 2.0
_PLAN_IDS = itertools.count(1)


class CandidateFailure(RuntimeError):
    """Raised by a candidate generator when its generation fails."""


@dataclass(frozen=True)
class StreamProfile:
    """Immutable per-response streaming shape and pacing."""

    chunk_count: int = 24
    chunk_size: int = 512
    chunk_delay: float = 0.0
    queue_max: int = 16


@dataclass(frozen=True)
class CandidateFault:
    """Fault injection knobs for the replacement (v2) candidate."""

    fail_setup: bool = False
    fail_after_chunks: int | None = None


def block_payload(
    report_id: str,
    generation: str,
    index: int,
    chunk_size: int,
) -> bytes:
    """Return one deterministic data block for a generation/report/chunk."""

    prefix = (f'{generation[0].upper()}{report_id}:{index:06d}:').encode('ascii')
    if chunk_size < len(prefix):
        raise ValueError('chunk_size must fit the block prefix')
    repeats = (chunk_size + len(prefix) - 1) // len(prefix)
    return (prefix * repeats)[:chunk_size]


def corpus_payload(
    report_id: str,
    generation: str,
    profile: StreamProfile,
) -> bytes:
    """Reconstruct the complete byte payload a candidate is expected to send."""

    tag = V2_TAG if generation == CANDIDATE_GENERATION else LEGACY_TAG
    blocks = b''.join(
        block_payload(report_id, generation, index, profile.chunk_size)
        for index in range(profile.chunk_count)
    )
    return tag + blocks


# Backwards-friendly alias used by the acceptance runner.
expected_payload = corpus_payload


@dataclass
class Plan:
    """The fully resolved generation decision for one download response."""

    plan_id: str
    report_id: str
    generation: str
    media_type: str
    candidate: Candidate
    profile: StreamProfile
    fault: CandidateFault | None = None
    accepted: str | None = None
    fell_back_from: str | None = None
    created_monotonic: float = field(default_factory=time.monotonic)


class ConversionTask:
    """Observable lifecycle record for one server-side conversion."""

    _ids = itertools.count(1)

    def __init__(self, plan: Plan):
        self.id = f'conv-{next(self._ids):04d}'
        self.plan = plan
        self.report_id = plan.report_id
        self.generation = plan.generation
        self.media_type = plan.media_type
        self.status = 'running'
        self.started_monotonic = time.monotonic()
        self.ended_monotonic: float | None = None
        self.bytes_delivered = 0
        self.chunks_delivered = 0
        self.error: str | None = None
        self.settled = False

    def mark_completed(self) -> None:
        if self.status == 'running':
            self.status = 'completed'

    def mark_failed(self, exc: BaseException) -> None:
        self.status = 'failed'
        self.error = repr(exc)

    def mark_cancelled(self) -> None:
        if self.status == 'running':
            self.status = 'cancelled'

    def settle(self) -> None:
        if not self.settled:
            self.settled = True
            self.ended_monotonic = time.monotonic()

    def convergence_seconds(self) -> float | None:
        if self.ended_monotonic is None:
            return None
        return self.ended_monotonic - self.started_monotonic

    def snapshot(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'report_id': self.report_id,
            'generation': self.generation,
            'media_type': self.media_type,
            'status': self.status,
            'bytes_delivered': self.bytes_delivered,
            'chunks_delivered': self.chunks_delivered,
            'error': self.error,
            'started_monotonic': self.started_monotonic,
            'ended_monotonic': self.ended_monotonic,
        }


class SiteState:
    """Process-wide, request-scoped observability and the operator gate."""

    def __init__(self, gate: CandidateGate | None = None):
        self._tasks: dict[str, ConversionTask] = {}
        self.history: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.shared: dict[str, Any] = {
            'last_settled_generation': None,
            'settled_count': 0,
        }
        self.started_monotonic = time.monotonic()
        self.gate = gate or CandidateGate(self)

    def record_event(self, kind: str, **details: Any) -> None:
        event = {'at_monotonic': time.monotonic(), 'kind': kind}
        event.update(details)
        self.events.append(event)
        if len(self.events) > 500:
            del self.events[: len(self.events) - 500]

    def register_task(self, task: ConversionTask) -> None:
        self._tasks[task.id] = task
        self.record_event(
            'conversion_started',
            task_id=task.id,
            generation=task.generation,
            report_id=task.report_id,
        )

    def settle_task(self, task: ConversionTask) -> None:
        if task.settled or task.id not in self._tasks:
            return
        task.settle()
        self.shared['settled_count'] += 1
        # Only a cleanly settled generation updates the shared marker that the
        # structured summary reads; a cancelled/failed orphan must not leak its
        # candidate identity into the other response kind.
        if task.status == 'completed':
            self.shared['last_settled_generation'] = task.generation
        summary = task.snapshot()
        self.history.append(summary)
        if len(self.history) > 200:
            del self.history[: len(self.history) - 200]
        self.record_event(
            'conversion_settled',
            task_id=task.id,
            status=task.status,
            generation=task.generation,
            bytes_delivered=task.bytes_delivered,
        )

    def active_tasks(self) -> list[ConversionTask]:
        return [task for task in self._tasks.values() if task.status == 'running']

    def active_count(self) -> int:
        return len(self.active_tasks())

    def get_task(self, task_id: str) -> ConversionTask | None:
        return self._tasks.get(task_id)

    def snapshot(self) -> dict[str, Any]:
        active = [task.snapshot() for task in self.active_tasks()]
        return {
            'uptime_seconds': time.monotonic() - self.started_monotonic,
            'gate_mode': self.gate.mode,
            'gate_counters': dict(self.gate.counters),
            'profile': self.gate.profile_snapshot(),
            'candidate_fault': self.gate.fault_snapshot(),
            'active_count': len(active),
            'active_tasks': active,
            'history_tail': self.history[-10:],
            'shared': dict(self.shared),
            'events_tail': self.events[-20:],
        }

    def reset(self) -> None:
        self._tasks.clear()
        self.history.clear()
        self.events.clear()
        self.shared = {'last_settled_generation': None, 'settled_count': 0}
        self.gate = CandidateGate(self)


class Candidate:
    """A swappable download generation."""

    generation = 'base'
    media_type = 'application/octet-stream'
    tag = b''

    async def prepare(self, fault: CandidateFault | None) -> None:
        """Eagerly validate the candidate before response headers are sent."""

    async def produce(
        self,
        plan: Plan,
        task: ConversionTask,
        queue: asyncio.Queue[Any],
    ) -> None:
        profile = plan.profile
        await queue.put(self.tag)
        for index in range(profile.chunk_count):
            if (
                plan.fault is not None
                and plan.fault.fail_after_chunks is not None
                and index == plan.fault.fail_after_chunks
            ):
                raise CandidateFailure(
                    f'{self.generation} candidate failed after '
                    f'{plan.fault.fail_after_chunks} data chunk(s)'
                )
            if profile.chunk_delay:
                await asyncio.sleep(profile.chunk_delay)
            await queue.put(
                block_payload(
                    plan.report_id, self.generation, index, profile.chunk_size
                )
            )


class LegacyCandidate(Candidate):
    """The proven, legal old generation still served during recovery."""

    generation = LEGACY_GENERATION
    media_type = MEDIA_DOWNLOAD_LEGACY
    tag = LEGACY_TAG


class NewCandidate(Candidate):
    """The replacement v2 generation that was switched in on site."""

    generation = CANDIDATE_GENERATION
    media_type = MEDIA_DOWNLOAD_V2
    tag = V2_TAG

    async def prepare(self, fault: CandidateFault | None) -> None:
        if fault is not None and fault.fail_setup:
            raise CandidateFailure('v2 candidate setup failed')


def generation_from_accept(accept: str | None) -> str | None:
    """Extract an explicit generation preference from an Accept header."""

    if not accept:
        return None
    if MEDIA_DOWNLOAD_V2 in accept:
        return CANDIDATE_GENERATION
    if MEDIA_DOWNLOAD_LEGACY in accept:
        return LEGACY_GENERATION
    return None


class CandidateGate:
    """Process-wide rollout switch with failure-driven in-process fallback."""

    def __init__(self, state: SiteState, mode: str = LEGACY_GENERATION):
        self.state = state
        self.mode = mode
        self.candidates: dict[str, Candidate] = {
            LEGACY_GENERATION: LegacyCandidate(),
            CANDIDATE_GENERATION: NewCandidate(),
        }
        self.profile = StreamProfile()
        self.fault = CandidateFault()
        self.counters: dict[str, int] = {
            'attempts_legacy': 0,
            'attempts_candidate': 0,
            'failures_legacy': 0,
            'failures_candidate': 0,
            'fallbacks': 0,
            'trips_to_legacy': 0,
        }

    def switch(self, mode: str) -> None:
        if mode not in self.candidates:
            raise ValueError(f'unknown generation: {mode!r}')
        if self.mode != mode:
            self.state.record_event('gate_switch', **{'from': self.mode, 'to': mode})
        self.mode = mode

    def configure(
        self,
        *,
        chunk_count: int | None = None,
        chunk_size: int | None = None,
        chunk_delay: float | None = None,
        queue_max: int | None = None,
        fail_setup: bool | None = None,
        fail_after_chunks: int | None = None,
    ) -> None:
        if chunk_count is not None:
            self.profile = replace(self.profile, chunk_count=chunk_count)
        if chunk_size is not None:
            self.profile = replace(self.profile, chunk_size=chunk_size)
        if chunk_delay is not None:
            self.profile = replace(self.profile, chunk_delay=chunk_delay)
        if queue_max is not None:
            self.profile = replace(self.profile, queue_max=queue_max)
        if fail_setup is not None or fail_after_chunks is not None:
            current = self.fault
            self.fault = replace(
                current,
                fail_setup=(current.fail_setup if fail_setup is None else fail_setup),
                fail_after_chunks=(
                    current.fail_after_chunks
                    if fail_after_chunks is None
                    else fail_after_chunks
                ),
            )

    def profile_snapshot(self) -> dict[str, Any]:
        return dict(self.profile.__dict__)

    def fault_snapshot(self) -> dict[str, Any]:
        return dict(self.fault.__dict__)

    def trip_to_legacy(self, reason: str) -> None:
        if self.mode == CANDIDATE_GENERATION:
            self.counters['trips_to_legacy'] += 1
        self.mode = LEGACY_GENERATION
        self.state.record_event('gate_trip_legacy', reason=reason)

    def note_stream_failure(self, plan: Plan, exc: BaseException) -> None:
        if plan.generation == CANDIDATE_GENERATION:
            self.counters['failures_candidate'] += 1
            self.trip_to_legacy(f'mid-stream candidate failure: {exc!r}')

    def _make_plan(
        self,
        report_id: str,
        generation: str,
        accepted: str | None,
        *,
        fell_back_from: str | None = None,
    ) -> Plan:
        candidate = self.candidates[generation]
        fault = replace(self.fault) if generation == CANDIDATE_GENERATION else None
        return Plan(
            plan_id=f'plan-{next(_PLAN_IDS):06d}',
            report_id=report_id,
            generation=generation,
            media_type=candidate.media_type,
            candidate=candidate,
            profile=replace(self.profile),
            fault=fault,
            accepted=accepted,
            fell_back_from=fell_back_from,
        )

    async def prepare_plan(self, report_id: str, accept: str | None = None) -> Plan:
        """Resolve the plan for one download request, recovering in-process.

        An explicit generation in ``Accept`` is honoured as the requested
        candidate; otherwise the operator gate decides.  If the candidate
        fails during eager setup (before any response byte is published), the
        gate opens the circuit and this request is served by the proven
        legacy generation with the matching legacy media type.
        """

        requested = generation_from_accept(accept)
        chosen = requested or self.mode
        self.counters[f'attempts_{chosen}'] += 1

        plan = self._make_plan(report_id, chosen, accept)

        if chosen == CANDIDATE_GENERATION:
            try:
                await plan.candidate.prepare(plan.fault)
            except Exception as ex:
                self.counters['failures_candidate'] += 1
                self.state.record_event(
                    'candidate_setup_failed', report_id=report_id, error=repr(ex)
                )
                self.trip_to_legacy(f'candidate setup failure: {ex!r}')
                self.counters['fallbacks'] += 1
                fallback = self._make_plan(
                    report_id,
                    LEGACY_GENERATION,
                    accept,
                    fell_back_from=CANDIDATE_GENERATION,
                )
                self.state.record_event(
                    'fallback_served',
                    report_id=report_id,
                    plan_id=fallback.plan_id,
                    error=repr(ex),
                )
                return fallback

        self.state.record_event(
            'plan_selected',
            report_id=report_id,
            plan_id=plan.plan_id,
            generation=plan.generation,
            media_type=plan.media_type,
            fell_back_from=plan.fell_back_from,
        )
        return plan


@dataclass
class _Terminal:
    exc: BaseException | None = None
    disconnected: bool = False


class DownloadStream:
    """ASGI async iterator owning its conversion task and disconnect watcher.

    Falcon iterates this object with ``async for`` and invokes
    :meth:`close` from its ``finally`` block.  A single bounded queue carries
    produced chunks and one terminal marker.  A watcher on the raw ASGI
    ``receive`` channel observes ``http.disconnect`` and cancels the producer,
    so a client that leaves after a prefix settles its conversion task within
    the convergence bound instead of leaving it running against shared state.
    """

    def __init__(
        self,
        plan: Plan,
        state: SiteState,
        receive: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    ):
        self.plan = plan
        self.state = state
        self.task = ConversionTask(plan)
        state.register_task(self.task)
        self._queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=plan.profile.queue_max)
        self._closed = False
        self._producer = asyncio.create_task(self._produce())
        self._watcher = (
            asyncio.create_task(self._watch_disconnect(receive))
            if receive is not None
            else None
        )
        self.task_id = self.task.id

    def __aiter__(self) -> DownloadStream:
        return self

    async def _watch_disconnect(
        self,
        receive: Callable[..., Awaitable[dict[str, Any]]],
    ) -> None:
        try:
            while True:
                event = await receive()
                if event.get('type') == 'http.disconnect':
                    await self._on_disconnect()
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            # Best-effort watcher; Falcon's send/close path still releases
            # the stream if the server surfaces a write failure.
            return

    async def _on_disconnect(self) -> None:
        if self._closed:
            return
        if self._producer is not None and not self._producer.done():
            self._producer.cancel()
        try:
            await self._queue.put(_Terminal(disconnected=True))
        except Exception:
            pass

    async def _produce(self) -> None:
        task = self.task
        terminal: _Terminal | None = None
        try:
            await self.plan.candidate.produce(self.plan, task, self._queue)
            task.mark_completed()
            terminal = _Terminal()
        except asyncio.CancelledError:
            task.mark_cancelled()
            raise
        except Exception as ex:
            task.mark_failed(ex)
            self.state.gate.note_stream_failure(self.plan, ex)
            terminal = _Terminal(exc=ex)
        finally:
            if terminal is not None:
                try:
                    await self._queue.put(terminal)
                except Exception:
                    pass
            self.state.settle_task(task)

    async def __anext__(self) -> bytes:
        item = await self._queue.get()
        if isinstance(item, _Terminal):
            if item.exc is not None:
                raise item.exc
            raise StopAsyncIteration

        self.task.bytes_delivered += len(item)
        self.task.chunks_delivered += 1
        return item

    async def close(self) -> None:
        """Cancel watcher/producer and settle the task; idempotent."""

        if self._closed:
            return
        self._closed = True

        if self._watcher is not None:
            self._watcher.cancel()
        if self._producer is not None and not self._producer.done():
            self._producer.cancel()

        # Bound the settlement wait so cleanup can never blow the 2 s SLA.
        for member in (self._watcher, self._producer):
            if member is None:
                continue
            try:
                await asyncio.wait_for(
                    asyncio.gather(member, return_exceptions=True),
                    timeout=_CONVERGENCE_BOUND_SECONDS / 2,
                )
            except Exception:
                pass

        if self.task.status == 'running':
            self.task.mark_cancelled()
        self.state.settle_task(self.task)
