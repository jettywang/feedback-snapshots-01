"""Runtime-switchable sampling for outbound client requests.

The sampler is deliberately split into two halves:

* ``RequestSampler`` owns the sampling decision, correlation state and a
  bounded in-memory queue.  Every method on it called from the request path
  is synchronous and non-blocking: enqueueing an event either appends to the
  queue or drops the oldest queued event, so a slow or stalled export sink can
  never exert backpressure on a request or hold a pooled connection.
* A single worker task drains the queue and hands batches to a user supplied
  :class:`SampleExporter`.  Exporter failures are contained and counted; they
  never propagate into the traced request.

Terminals (``request_end`` / ``request_exception``) are correlated through an
in-flight registry keyed by the sampler assigned trace id, so every terminal
is attributed exactly once.  A terminal that arrives twice is counted as a
duplicate and dropped; a terminal without a matching in-flight request is
counted as unattributable and dropped.  Neither can reach the exporter.  A
bounded ring of finalized requests is retained afterwards because aiohttp emits
``request_end`` when the response headers arrive while body chunk events can
still be delivered later; the ring keeps those late events attributable
without growing without limit.
"""

from __future__ import annotations

import asyncio
import random
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Protocol, TypeAlias, runtime_checkable

from .helpers import frozen_dataclass_decorator
from .log import client_logger
from .tracing import (
    TraceConfig,
    TraceConnectionCreateEndParams,
    TraceConnectionCreateStartParams,
    TraceConnectionQueuedEndParams,
    TraceConnectionQueuedStartParams,
    TraceConnectionReuseconnParams,
    TraceDnsCacheHitParams,
    TraceDnsCacheMissParams,
    TraceDnsResolveHostEndParams,
    TraceDnsResolveHostStartParams,
    TraceRequestChunkSentParams,
    TraceRequestEndParams,
    TraceRequestExceptionParams,
    TraceRequestHeadersSentParams,
    TraceRequestRedirectParams,
    TraceRequestStartParams,
    TraceResponseChunkReceivedParams,
)

if TYPE_CHECKING:
    from .client import ClientSession

__all__ = (
    "SAMPLE_FULL",
    "SAMPLE_OFF",
    "SAMPLE_PARTIAL",
    "BoundedSampleQueue",
    "CallbackSampleExporter",
    "InMemorySampleExporter",
    "RequestSampler",
    "SampleEvent",
    "SampleExporter",
    "SampleLevel",
    "SampleStats",
    "SamplingTraceConfig",
    "SamplingTraceContext",
)

# Public level constants.  ``SAMPLE_OFF`` is numerically zero so the hot path
# can short-circuit with a single integer comparison.
SAMPLE_OFF = 0
SAMPLE_PARTIAL = 1
SAMPLE_FULL = 2

SampleLevel: TypeAlias = int

# Event kind labels.  They are plain strings rather than an ``Enum`` so that
# :class:`SampleEvent` stays cheap to build and cheap to serialise.
EVENT_REQUEST_START = "request_start"
EVENT_REQUEST_HEADERS_SENT = "request_headers_sent"
EVENT_REQUEST_CHUNK_SENT = "request_chunk_sent"
EVENT_RESPONSE_CHUNK_RECEIVED = "response_chunk_received"
EVENT_REQUEST_REDIRECT = "request_redirect"
EVENT_REQUEST_END = "request_end"
EVENT_REQUEST_EXCEPTION = "request_exception"
EVENT_CONNECTION_QUEUED_START = "connection_queued_start"
EVENT_CONNECTION_QUEUED_END = "connection_queued_end"
EVENT_CONNECTION_CREATE_START = "connection_create_start"
EVENT_CONNECTION_CREATE_END = "connection_create_end"
EVENT_CONNECTION_REUSECONN = "connection_reuseconn"
EVENT_DNS_RESOLVEHOST_START = "dns_resolvehost_start"
EVENT_DNS_RESOLVEHOST_END = "dns_resolvehost_end"
EVENT_DNS_CACHE_HIT = "dns_cache_hit"
EVENT_DNS_CACHE_MISS = "dns_cache_miss"

# Events that close a request's lifetime.  At most one terminal per trace id
# may ever be exported; the sampler enforces that itself.
_TERMINAL_EVENTS = frozenset(
    (EVENT_REQUEST_END, EVENT_REQUEST_EXCEPTION)
)

# Chunk-level events are only recorded while sampling at :data:`SAMPLE_FULL`.
_CHUNK_EVENTS = frozenset(
    (
        EVENT_REQUEST_CHUNK_SENT,
        EVENT_RESPONSE_CHUNK_RECEIVED,
    )
)

# How long :meth:`RequestSampler.aclose` waits for the worker to flush the
# queue before it stops the worker outright.  Bounded so sampler shutdown can
# never hang a closing session.
_DEFAULT_CLOSE_TIMEOUT = 5.0


@frozen_dataclass_decorator
class SampleEvent:
    """One sampled observability event.

    The fields are deliberately limited to cheap, long-lived scalars.  Heavy
    request/response objects are not retained (they may own a connection), so
    queued events cannot keep sockets or buffers alive.
    """

    seq: int
    trace_id: int
    kind: str
    monotonic_time: float
    method: str
    url: str
    size: int
    detail: str


@frozen_dataclass_decorator
class SampleStats:
    """Point-in-time counters describing sampler health."""

    level: SampleLevel
    sample_rate: float
    queue_depth: int
    queue_capacity: int
    seen: int
    sampled: int
    exported: int
    dropped_queue_full: int
    dropped_unsampled: int
    export_failures: int
    duplicate_terminals: int
    unattributable_terminals: int
    unattributable_events: int
    in_flight: int


@runtime_checkable
class SampleExporter(Protocol):
    """Sink that receives drained sample events."""

    async def export(self, events: list[SampleEvent]) -> None: ...


class BoundedSampleQueue:
    """Bounded FIFO that always accepts enqueue without blocking.

    When the capacity is reached the oldest queued event is evicted instead of
    applying backpressure.  Evictions are surfaced through
    :attr:`dropped_queue_full` so callers can prove the queue reached a steady
    state rather than growing without limit.
    """

    __slots__ = ("_capacity", "_items", "dropped_queue_full")

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be a positive integer")
        self._capacity = capacity
        self._items: deque[SampleEvent] = deque(maxlen=capacity)
        self.dropped_queue_full = 0

    def put(self, event: SampleEvent) -> None:
        if len(self._items) >= self._capacity:
            self.dropped_queue_full += 1
        self._items.append(event)

    def drain_batch(self, max_batch: int) -> list[SampleEvent]:
        if not self._items:
            return []
        batch_size = min(max_batch, len(self._items))
        return [self._items.popleft() for _ in range(batch_size)]

    def clear(self) -> None:
        self._items.clear()

    @property
    def depth(self) -> int:
        return len(self._items)

    @property
    def capacity(self) -> int:
        return self._capacity

    def __len__(self) -> int:
        return len(self._items)


@dataclass(slots=True)
class _InFlight:
    """Correlation record for a sampled request.

    The record stays around after the terminal so late body events remain
    attributable; :class:`RequestSampler` bounds how many are retained.
    """

    trace_id: int
    method: str
    url: str
    level: SampleLevel
    terminal_emitted: bool = False


class SamplingTraceContext(SimpleNamespace):
    """Trace context carrying the sampler assigned trace id.

    Instances are created fresh for every request by the trace config's
    context factory, mirroring the default ``SimpleNamespace`` contract used
    by :class:`~aiohttp.tracing.TraceConfig`.  ``trace_id`` is ``None`` until
    the ``on_request_start`` hook admits the request for sampling.
    """

    trace_id: int | None
    request_sampler: "RequestSampler"


class RequestSampler:
    """Coordinates sampling decisions and the bounded export queue.

    The level can be changed at any time with :meth:`set_level`; in-flight
    requests keep the level they started with while new requests are admitted
    at the new level.  Toggling the level never touches a connection and never
    changes a request's result.
    """

    def __init__(
        self,
        exporter: SampleExporter,
        *,
        level: SampleLevel = SAMPLE_PARTIAL,
        sample_rate: float = 1.0,
        queue_capacity: int = 1024,
        max_batch_size: int = 64,
        max_records: int = 4096,
        close_timeout: float = _DEFAULT_CLOSE_TIMEOUT,
    ) -> None:
        if level not in (SAMPLE_OFF, SAMPLE_PARTIAL, SAMPLE_FULL):
            raise ValueError(f"unknown sampling level: {level!r}")
        if not 0.0 <= sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0.0 and 1.0")
        if max_batch_size <= 0:
            raise ValueError("max_batch_size must be a positive integer")
        if max_records <= 0:
            raise ValueError("max_records must be a positive integer")

        self._exporter = exporter
        self._level = level
        self._sample_rate = sample_rate
        self._max_batch_size = max_batch_size
        self._max_records = max_records
        self._close_timeout = close_timeout

        self._queue = BoundedSampleQueue(queue_capacity)
        # Correlation records for sampled requests that have not emitted a
        # terminal yet.  aiohttp fires ``request_end`` when the response
        # headers arrive while body chunk events can still arrive afterwards,
        # so finalized records move to ``_finalized`` (a bounded ring) instead
        # of being discarded immediately.
        self._in_flight: dict[int, _InFlight] = {}
        self._finalized: OrderedDict[int, _InFlight] = OrderedDict()

        self._trace_seq = 0
        self._event_seq = 0
        self._seen = 0
        self._sampled = 0
        self._dropped_unsampled = 0
        self._exported = 0
        self._export_failures = 0
        self._duplicate_terminals = 0
        self._unattributable_terminals = 0
        self._unattributable_events = 0

        self._loop: asyncio.AbstractEventLoop | None = None
        self._worker: asyncio.Task[None] | None = None
        self._wakeup: asyncio.Event | None = None
        self._closing = False

    # ------------------------------------------------------------------
    # Configuration (safe to call repeatedly while the service is running)
    # ------------------------------------------------------------------
    @property
    def level(self) -> SampleLevel:
        return self._level

    @property
    def sample_rate(self) -> float:
        return self._sample_rate

    def set_level(self, level: SampleLevel) -> None:
        if level not in (SAMPLE_OFF, SAMPLE_PARTIAL, SAMPLE_FULL):
            raise ValueError(f"unknown sampling level: {level!r}")
        self._level = level

    def set_sample_rate(self, sample_rate: float) -> None:
        if not 0.0 <= sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0.0 and 1.0")
        self._sample_rate = sample_rate

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Start the background export worker.

        Called lazily by :meth:`begin_request`, so callers do not have to
        remember it, but exposed explicitly for deterministic startup.
        """
        if self._worker is not None or self._closing:
            return
        self._loop = asyncio.get_running_loop()
        self._wakeup = asyncio.Event()
        self._worker = self._loop.create_task(
            self._run_worker(), name="aiohttp-sample-exporter"
        )

    async def aclose(self) -> None:
        """Flush queued events and stop the worker.

        Idempotent.  A stuck exporter is abandoned after
        ``close_timeout`` seconds rather than allowed to hang the caller.
        """
        if self._worker is None:
            self._closing = True
            return
        self._closing = True
        if self._wakeup is not None:
            self._wakeup.set()
        _, pending = await asyncio.wait(
            (asyncio.ensure_future(self._worker),), timeout=self._close_timeout
        )
        for task in pending:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        self._worker = None
        self._wakeup = None

    # ------------------------------------------------------------------
    # Request path hooks (all synchronous, never awaited by Trace signals)
    # ------------------------------------------------------------------
    def begin_request(self, method: str, url: str) -> int | None:
        """Make the sampling decision for a new request.

        Returns the assigned trace id when the request is sampled, otherwise
        ``None``.  A ``None`` result makes every subsequent signal hook a
        cheap attribute check that enqueues nothing.
        """
        self._seen += 1
        level = self._level
        if self._closing or level == SAMPLE_OFF:
            self._dropped_unsampled += 1
            return None
        if level == SAMPLE_PARTIAL and random.random() >= self._sample_rate:
            self._dropped_unsampled += 1
            return None

        self.start()
        self._trace_seq += 1
        trace_id = self._trace_seq
        self._sampled += 1
        self._in_flight[trace_id] = _InFlight(
            trace_id=trace_id, method=method, url=url, level=level
        )
        self._enqueue(
            trace_id,
            EVENT_REQUEST_START,
            method=method,
            url=url,
        )
        return trace_id

    def record_event(
        self,
        trace_id: int,
        kind: str,
        *,
        method: str,
        url: str,
        size: int = 0,
        detail: str = "",
    ) -> None:
        if kind in _TERMINAL_EVENTS:
            self.record_terminal(
                trace_id,
                kind,
                method=method,
                url=url,
                detail=detail,
            )
            return
        record = self._in_flight.get(trace_id)
        if record is None:
            record = self._finalized.get(trace_id)
        if record is None:
            # A non-terminal event without a correlated sampled request can
            # only come from a context this sampler did not create or from a
            # request whose finalized record has already been evicted.
            self._unattributable_events += 1
            return
        if kind in _CHUNK_EVENTS and record.level != SAMPLE_FULL:
            return
        self._enqueue(
            trace_id,
            kind,
            method=method or record.method,
            url=url or record.url,
            size=size,
            detail=detail,
        )

    def record_terminal(
        self,
        trace_id: int,
        kind: str,
        *,
        method: str,
        url: str,
        detail: str = "",
    ) -> None:
        if kind not in _TERMINAL_EVENTS:
            raise ValueError(f"{kind!r} is not a terminal event")
        record = self._in_flight.pop(trace_id, None)
        if record is None:
            finalized = self._finalized.get(trace_id)
            if finalized is not None and finalized.terminal_emitted:
                self._duplicate_terminals += 1
                return
            # Unknown trace id, or a record evicted while the request was
            # still live: the terminal cannot be owned.
            self._unattributable_terminals += 1
            return
        record.terminal_emitted = True
        self._finalized[trace_id] = record
        self._evict_finalized()
        self._enqueue(
            trace_id,
            kind,
            method=method or record.method,
            url=url or record.url,
            detail=detail,
        )

    def _evict_finalized(self) -> None:
        """Bound the retention window for post-terminal correlation.

        Finalized records are evicted oldest-first only; they never displace a
        live request.  The in-flight map is bounded naturally by the number of
        concurrent sampled requests.
        """
        while len(self._finalized) > self._max_records:
            self._finalized.popitem(last=False)

    def _enqueue(
        self,
        trace_id: int,
        kind: str,
        *,
        method: str,
        url: str,
        size: int = 0,
        detail: str = "",
    ) -> None:
        if self._closing:
            # The worker is draining for shutdown; never queue work that no
            # one would export or wake a worker that has already exited.
            return
        self._event_seq += 1
        event = SampleEvent(
            seq=self._event_seq,
            trace_id=trace_id,
            kind=kind,
            monotonic_time=asyncio.get_running_loop().time(),
            method=method,
            url=url,
            size=size,
            detail=detail,
        )
        self._queue.put(event)
        if self._wakeup is not None and not self._closing:
            self._wakeup.set()

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------
    def stats(self) -> SampleStats:
        return SampleStats(
            level=self._level,
            sample_rate=self._sample_rate,
            queue_depth=self._queue.depth,
            queue_capacity=self._queue.capacity,
            seen=self._seen,
            sampled=self._sampled,
            exported=self._exported,
            dropped_queue_full=self._queue.dropped_queue_full,
            dropped_unsampled=self._dropped_unsampled,
            export_failures=self._export_failures,
            duplicate_terminals=self._duplicate_terminals,
            unattributable_terminals=self._unattributable_terminals,
            unattributable_events=self._unattributable_events,
            in_flight=len(self._in_flight),
        )

    def trace_config(self) -> "SamplingTraceConfig":
        return SamplingTraceConfig(self)

    async def wait_until_drained(self, timeout: float = 5.0) -> None:
        """Yield until every queued event has been handed to the exporter.

        Intended for tests and orderly shutdown checks; the request path never
        calls it.  Raises :class:`asyncio.TimeoutError` if a stalled exporter
        keeps the queue from draining.
        """
        deadline = asyncio.get_running_loop().time() + timeout
        while self._queue.depth:
            if asyncio.get_running_loop().time() > deadline:
                raise asyncio.TimeoutError("sample queue did not drain")
            await asyncio.sleep(0)

    # ------------------------------------------------------------------
    # Worker
    # ------------------------------------------------------------------
    async def _run_worker(self) -> None:
        assert self._wakeup is not None
        wakeup = self._wakeup
        while True:
            await wakeup.wait()
            wakeup.clear()
            # Drain everything currently queued.  A producer that enqueues
            # after this point re-sets the event (unless closing), so the outer
            # loop picks it up instead of the notification being lost.
            while self._queue.depth:
                batch = self._queue.drain_batch(self._max_batch_size)
                await self._export_batch(batch)
            if self._closing:
                # Producers can no longer wake us; export whatever arrived in
                # the final scheduling window before exiting.
                while self._queue.depth:
                    batch = self._queue.drain_batch(self._max_batch_size)
                    await self._export_batch(batch)
                return

    async def _export_batch(self, batch: list[SampleEvent]) -> None:
        if not batch:
            return
        try:
            await self._exporter.export(batch)
        except asyncio.CancelledError:
            raise
        except Exception:
            self._export_failures += len(batch)
            client_logger.exception(
                "sample exporter failed; dropping %d event(s)", len(batch)
            )
            return
        self._exported += len(batch)


class InMemorySampleExporter:
    """Exporter that retains events in memory for tests and diagnostics."""

    def __init__(self) -> None:
        self.events: list[SampleEvent] = []

    async def export(self, events: list[SampleEvent]) -> None:
        self.events.extend(events)

    def __aiter__(self) -> AsyncIterator[SampleEvent]:
        return _InMemoryExporterIterator(self.events)

    def clear(self) -> None:
        self.events.clear()


class _InMemoryExporterIterator:
    def __init__(self, events: list[SampleEvent]) -> None:
        self._iter = iter(events)

    def __aiter__(self) -> "_InMemoryExporterIterator":
        return self

    async def __anext__(self) -> SampleEvent:
        try:
            return next(self._iter)
        except StopIteration:
            raise StopAsyncIteration


class CallbackSampleExporter:
    """Exporter adapting a synchronous or asynchronous callback.

    The callback receives a list of :class:`SampleEvent`; a raised exception
    is contained by the sampler worker and counted as an export failure.
    """

    def __init__(
        self,
        callback: Callable[[list[SampleEvent]], Awaitable[None] | None],
    ) -> None:
        self._callback = callback

    async def export(self, events: list[SampleEvent]) -> None:
        result = self._callback(events)
        if asyncio.iscoroutine(result):
            await result


def _params_url(params: Any) -> str:
    url = getattr(params, "url", None)
    return str(url) if url is not None else ""


def _params_method(params: Any) -> str:
    return getattr(params, "method", "") or ""


def _params_size(params: Any) -> int:
    chunk = getattr(params, "chunk", None)
    return len(chunk) if chunk is not None else 0


def _params_detail(params: Any) -> str:
    if isinstance(params, TraceRequestExceptionParams):
        return repr(params.exception)
    if isinstance(params, (TraceDnsResolveHostStartParams, TraceDnsResolveHostEndParams,
                            TraceDnsCacheHitParams, TraceDnsCacheMissParams)):
        return params.host
    return ""


class SamplingTraceConfig(TraceConfig):
    """:class:`~aiohttp.tracing.TraceConfig` backed by a :class:`RequestSampler`.

    Every signal handler performs only synchronous sampler calls.  It never
    awaits the exporter and never touches the response connection, so a slow
    sampling sink cannot delay request completion or connection release, and
    toggling the sampler level cannot change a response.
    """

    def __init__(self, sampler: RequestSampler) -> None:
        super().__init__(trace_config_ctx_factory=self._make_ctx)
        self._sampler = sampler

        self.on_request_start.append(self._handle_request_start)
        self.on_request_headers_sent.append(self._handle_request_headers_sent)
        self.on_request_chunk_sent.append(self._handle_request_chunk_sent)
        self.on_response_chunk_received.append(self._handle_response_chunk_received)
        self.on_request_redirect.append(self._handle_request_redirect)
        self.on_request_end.append(self._handle_request_end)
        self.on_request_exception.append(self._handle_request_exception)
        self.on_connection_queued_start.append(self._handle_connection_queued_start)
        self.on_connection_queued_end.append(self._handle_connection_queued_end)
        self.on_connection_create_start.append(self._handle_connection_create_start)
        self.on_connection_create_end.append(self._handle_connection_create_end)
        self.on_connection_reuseconn.append(self._handle_connection_reuseconn)
        self.on_dns_resolvehost_start.append(self._handle_dns_resolvehost_start)
        self.on_dns_resolvehost_end.append(self._handle_dns_resolvehost_end)
        self.on_dns_cache_hit.append(self._handle_dns_cache_hit)
        self.on_dns_cache_miss.append(self._handle_dns_cache_miss)

    @property
    def sampler(self) -> RequestSampler:
        return self._sampler

    def _make_ctx(self, trace_request_ctx: Any = None) -> SamplingTraceContext:
        # ``trace_id`` is assigned when ``on_request_start`` makes the
        # sampling decision; until then every hook no-ops on ``None``.
        ctx = SamplingTraceContext(trace_request_ctx=trace_request_ctx)
        ctx.trace_id = None
        ctx.request_sampler = self._sampler
        return ctx

    async def _handle_request_start(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestStartParams,
    ) -> None:
        ctx.trace_id = self._sampler.begin_request(
            _params_method(params), _params_url(params)
        )

    async def _handle_request_headers_sent(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestHeadersSentParams,
    ) -> None:
        self._record(ctx, EVENT_REQUEST_HEADERS_SENT, params)

    async def _handle_request_chunk_sent(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestChunkSentParams,
    ) -> None:
        self._record(
            ctx,
            EVENT_REQUEST_CHUNK_SENT,
            params,
            size=_params_size(params),
        )

    async def _handle_response_chunk_received(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceResponseChunkReceivedParams,
    ) -> None:
        self._record(
            ctx,
            EVENT_RESPONSE_CHUNK_RECEIVED,
            params,
            size=_params_size(params),
        )

    async def _handle_request_redirect(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestRedirectParams,
    ) -> None:
        self._record(ctx, EVENT_REQUEST_REDIRECT, params)

    async def _handle_request_end(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestEndParams,
    ) -> None:
        trace_id = getattr(ctx, "trace_id", None)
        if trace_id is None:
            return
        self._sampler.record_terminal(
            trace_id,
            EVENT_REQUEST_END,
            method=_params_method(params),
            url=_params_url(params),
        )

    async def _handle_request_exception(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceRequestExceptionParams,
    ) -> None:
        trace_id = getattr(ctx, "trace_id", None)
        if trace_id is None:
            return
        self._sampler.record_terminal(
            trace_id,
            EVENT_REQUEST_EXCEPTION,
            method=_params_method(params),
            url=_params_url(params),
            detail=repr(params.exception),
        )

    async def _handle_connection_queued_start(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceConnectionQueuedStartParams,
    ) -> None:
        self._record(ctx, EVENT_CONNECTION_QUEUED_START, params)

    async def _handle_connection_queued_end(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceConnectionQueuedEndParams,
    ) -> None:
        self._record(ctx, EVENT_CONNECTION_QUEUED_END, params)

    async def _handle_connection_create_start(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceConnectionCreateStartParams,
    ) -> None:
        self._record(ctx, EVENT_CONNECTION_CREATE_START, params)

    async def _handle_connection_create_end(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceConnectionCreateEndParams,
    ) -> None:
        self._record(ctx, EVENT_CONNECTION_CREATE_END, params)

    async def _handle_connection_reuseconn(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceConnectionReuseconnParams,
    ) -> None:
        self._record(ctx, EVENT_CONNECTION_REUSECONN, params)

    async def _handle_dns_resolvehost_start(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceDnsResolveHostStartParams,
    ) -> None:
        self._record(ctx, EVENT_DNS_RESOLVEHOST_START, params, detail=params.host)

    async def _handle_dns_resolvehost_end(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceDnsResolveHostEndParams,
    ) -> None:
        self._record(ctx, EVENT_DNS_RESOLVEHOST_END, params, detail=params.host)

    async def _handle_dns_cache_hit(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceDnsCacheHitParams,
    ) -> None:
        self._record(ctx, EVENT_DNS_CACHE_HIT, params, detail=params.host)

    async def _handle_dns_cache_miss(
        self,
        session: "ClientSession",
        ctx: SamplingTraceContext | None,
        params: TraceDnsCacheMissParams,
    ) -> None:
        self._record(ctx, EVENT_DNS_CACHE_MISS, params, detail=params.host)

    def _record(
        self,
        ctx: SamplingTraceContext | None,
        kind: str,
        params: Any,
        *,
        size: int = 0,
        detail: str | None = None,
    ) -> None:
        trace_id = getattr(ctx, "trace_id", None)
        if trace_id is None:
            return
        self._sampler.record_event(
            trace_id,
            kind,
            method=_params_method(params),
            url=_params_url(params),
            size=size,
            detail=_params_detail(params) if detail is None else detail,
        )
