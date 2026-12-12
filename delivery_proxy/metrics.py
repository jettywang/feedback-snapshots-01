"""Per-stream progress accounting and deadline estimation.

The central idea of this package lives here: a proxy sees two distinct byte
flows that a naive implementation conflates.

* **source supply** -- bytes read from the upstream/origin socket.  These keep
  arriving while the client is not reading, and only describe how fast the
  origin can produce.
* **client delivery** -- bytes actually drained by the downstream client.
  This is the only rate that tells us when the request will really finish.

Estimating the remaining duration from source supply makes a healthy request
that is merely throttled (or whose client briefly paused) look doomed, so the
estimator here tracks three clocks separately: wall time, active delivery time
(excluding client pauses) and throttled time (spent waiting on the route rate
limiter).
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Deque, Optional

#: Hard ceiling for data queued inside the proxy for one request.  Chunks that
#: would exceed it keep applying back-pressure to the origin read instead.
DEFAULT_BUFFER_CAP = 12 * 1024 * 1024

#: Bound on the outgoing socket write buffer.  Keeping it well below the
#: overall cap means a non-reading client hits write back-pressure quickly,
#: while the internal origin queue can still absorb up to ``BUFFER_CAP``;
#: the two together never exceed 12 MiB per request.
CLIENT_WRITE_BUFFER_MAX = 1024 * 1024

#: Explicit kernel send-buffer size for downstream sockets.  The OS default
#: can auto-tune to several MiB and hide a non-reading client; a small value
#: makes write back-pressure (and thus pause detection) engage promptly.
KERNEL_SEND_BUFFER = 64 * 1024

#: Number of consecutive 100 ms polls without acknowledged-byte progress before
#: a downstream client is considered to have paused (~0.5 s).
STALE_POLL_THRESHOLD = 5

#: Rate-sampling window used for deadline estimation.
SAMPLE_WINDOW_SECONDS = 5.0

#: Minimum samples before an estimated rate is considered trustworthy.
MIN_RATE_SAMPLES = 4


class StreamPhase(str, Enum):
    """Lifecycle phase of one proxied request, visible on the terminal."""

    CONNECTING = "connecting"
    STREAMING = "streaming"
    PAUSED = "paused"
    THROTTLED = "throttled"
    DONE = "done"
    ABORTED = "aborted"
    ERROR = "error"


@dataclass
class StreamEvent:
    """A point on the per-stream timeline shown by the terminal."""

    t: float
    kind: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {"t": round(self.t, 3), "kind": self.kind, "detail": self.detail}


@dataclass
class _RateSample:
    t: float
    active_t: float
    bytes: int


class _RateSampler:
    """Sliding-window byte rate measured against a chosen clock."""

    def __init__(self, window: float = SAMPLE_WINDOW_SECONDS) -> None:
        self._window = window
        self._samples: Deque[_RateSample] = deque()

    def add(self, t: float, active_t: float, total_bytes: int) -> None:
        self._samples.append(_RateSample(t, active_t, total_bytes))
        cutoff = t - self._window
        while len(self._samples) > 1 and self._samples[0].t < cutoff:
            self._samples.popleft()

    def rate_per_active_second(self, now: float, active_now: float) -> Optional[float]:
        """Byte rate per *active* second (pause periods excluded)."""
        if len(self._samples) < MIN_RATE_SAMPLES:
            return None
        first = self._samples[0]
        duration = active_now - first.active_t
        if duration <= 0:
            return None
        return (self._samples[-1].bytes - first.bytes) / duration

    def rate_per_wall_second(self, now: float) -> Optional[float]:
        if len(self._samples) < MIN_RATE_SAMPLES:
            return None
        first = self._samples[0]
        duration = now - first.t
        if duration <= 0:
            return None
        return (self._samples[-1].bytes - first.bytes) / duration


@dataclass
class StreamMetrics:
    """Observable state for one proxied request/response."""

    stream_id: str
    route: str
    method: str
    path: str
    started_at: float = field(default_factory=time.monotonic)
    phase: StreamPhase = StreamPhase.CONNECTING

    # Source-side supply (origin -> proxy) and client-side delivery
    # (proxy -> client) are intentionally separate counters.
    source_bytes: int = 0
    delivered_bytes: int = 0
    content_length: Optional[int] = None

    # Bytes handed to the framework but not yet drained by the client socket.
    in_flight_bytes: int = 0
    buffered_bytes: int = 0
    buffer_cap: int = DEFAULT_BUFFER_CAP
    max_buffered_bytes: int = 0

    # Three clocks, all in seconds.
    active_seconds: float = 0.0
    paused_seconds: float = 0.0
    throttled_seconds: float = 0.0

    status_code: Optional[int] = None
    ended_at: Optional[float] = None
    abort_reason: Optional[str] = None
    work_order_id: Optional[str] = None
    sla_seconds: Optional[float] = None

    _paused: bool = field(default=False, repr=False)
    _last_tick: Optional[float] = field(default=None, repr=False)
    _last_sample_bytes: int = field(default=0, repr=False)
    _events: Deque[StreamEvent] = field(
        default_factory=lambda: deque(maxlen=200), repr=False
    )
    _delivery_rate: _RateSampler = field(default_factory=_RateSampler, repr=False)
    _source_rate: _RateSampler = field(default_factory=_RateSampler, repr=False)

    # -- timeline -------------------------------------------------------

    def event(self, kind: str, detail: str = "") -> None:
        self._events.append(StreamEvent(time.monotonic() - self.started_at, kind, detail))

    def events(self) -> list[StreamEvent]:
        return list(self._events)

    # -- clock / phase --------------------------------------------------

    @property
    def paused(self) -> bool:
        return self._paused

    def set_paused(self, paused: bool) -> None:
        """Mark whether the client is currently draining the response."""
        if paused == self._paused:
            return
        self._paused = paused
        if paused:
            self.phase = StreamPhase.PAUSED
            self.event("pause_begin", "client stopped reading")
        else:
            self.phase = StreamPhase.STREAMING
            self.event("pause_end", "client resumed reading")

    def add_throttled(self, seconds: float) -> None:
        if seconds > 0:
            self.throttled_seconds += seconds
            if not self._paused:
                self.phase = StreamPhase.THROTTLED

    def note_streaming(self) -> None:
        if self.phase == StreamPhase.CONNECTING:
            self.phase = StreamPhase.STREAMING

    # -- byte accounting ------------------------------------------------

    def note_source(self, chunk: bytes) -> None:
        self.source_bytes += len(chunk)
        self.buffered_bytes += len(chunk)
        queued = self.buffered_bytes + self.in_flight_bytes
        if queued > self.max_buffered_bytes:
            self.max_buffered_bytes = queued

    def note_pumped(self, size: int) -> None:
        """A chunk left the internal queue for the framework's write buffer."""
        self.buffered_bytes -= size
        self.in_flight_bytes += size

    def note_client_drained(self, size: int) -> None:
        """Bytes actually read out of the outgoing socket by the client."""
        # Never book more than was supplied: TCP_INFO is connection-level and
        # a baseline/timing hiccup must not inflate delivery past the source.
        room = self.source_bytes - self.delivered_bytes
        size = max(0, min(size, room, self.in_flight_bytes))
        if size == 0:
            return
        self.in_flight_bytes -= size
        self.delivered_bytes += size

    def buffer_cap_reached(self, incoming_size: int) -> bool:
        # Both the internal origin queue and the outgoing socket buffer count
        # toward the per-request memory ceiling.
        return (
            self.buffered_bytes + self.in_flight_bytes + incoming_size
            > self.buffer_cap
        )

    # -- periodic sampling ----------------------------------------------

    def _tick_clocks(self, now: float) -> None:
        if self._last_tick is not None:
            delta = now - self._last_tick
            if self._paused:
                self.paused_seconds += delta
            else:
                self.active_seconds += delta
        self._last_tick = now

    def tick(self, now: Optional[float] = None) -> None:
        """Advance clocks and record one rate-sampling point.

        ``now`` defaults to the monotonic wall clock; tests may inject a
        synthetic timestamp to make the rate window deterministic.
        """
        now = time.monotonic() if now is None else now
        self._tick_clocks(now)
        if self.delivered_bytes != self._last_sample_bytes:
            rel = now - self.started_at
            self._delivery_rate.add(rel, self.active_seconds, self.delivered_bytes)
            self._source_rate.add(rel, self.active_seconds, self.source_bytes)
            self._last_sample_bytes = self.delivered_bytes

    # -- estimation ------------------------------------------------------

    def delivery_rate(self) -> Optional[float]:
        """Actual client drain rate, bytes per active second."""
        if self._last_tick is None:
            return None
        return self._delivery_rate.rate_per_active_second(
            self._last_tick - self.started_at, self.active_seconds
        )

    def source_rate(self) -> Optional[float]:
        if self._last_tick is None:
            return None
        return self._source_rate.rate_per_wall_second(
            self._last_tick - self.started_at
        )

    def remaining_bytes(self) -> Optional[int]:
        if self.content_length is None:
            return None
        return max(0, self.content_length - self.delivered_bytes)

    def eta_active_seconds(self) -> Optional[float]:
        """Remaining work divided by the *real* client delivery rate.

        Paused time is never counted as progress, so a client that stops
        reading freezes this estimate instead of inflating it.
        """
        remaining = self.remaining_bytes()
        if remaining == 0:
            return 0.0
        if remaining is None:
            return None
        rate = self.delivery_rate()
        if not rate or rate <= 0:
            return None
        return remaining / rate

    def eta_wall_seconds(self) -> Optional[float]:
        """Same estimate expressed in wall-clock time including the pause."""
        active_eta = self.eta_active_seconds()
        if active_eta is None:
            return None
        if self._paused:
            # While paused no progress happens; the wall clock keeps running.
            return active_eta
        return active_eta

    # -- snapshots -------------------------------------------------------

    def snapshot(self) -> dict:
        now = time.monotonic()
        self.tick(now)
        return {
            "stream_id": self.stream_id,
            "route": self.route,
            "method": self.method,
            "path": self.path,
            "phase": self.phase.value,
            "status_code": self.status_code,
            "source_bytes": self.source_bytes,
            "delivered_bytes": self.delivered_bytes,
            "in_flight_bytes": self.in_flight_bytes,
            "content_length": self.content_length,
            "buffered_bytes": self.buffered_bytes,
            "max_buffered_bytes": self.max_buffered_bytes,
            "buffer_cap": self.buffer_cap,
            "active_seconds": round(self.active_seconds, 3),
            "paused_seconds": round(self.paused_seconds, 3),
            "throttled_seconds": round(self.throttled_seconds, 3),
            "elapsed_seconds": round(now - self.started_at, 3),
            "delivery_rate_bps": _round_or_none(self.delivery_rate()),
            "source_rate_bps": _round_or_none(self.source_rate()),
            "remaining_bytes": self.remaining_bytes(),
            "eta_active_seconds": _round_or_none(self.eta_active_seconds()),
            "eta_wall_seconds": _round_or_none(self.eta_wall_seconds()),
            "paused": self._paused,
            "work_order_id": self.work_order_id,
            "sla_seconds": self.sla_seconds,
            "abort_reason": self.abort_reason,
            "events": [event.as_dict() for event in list(self._events)[-8:]],
        }

    def finish(self, phase: StreamPhase, abort_reason: Optional[str] = None) -> None:
        now = time.monotonic()
        self.tick(now)
        self.ended_at = now
        self.phase = phase
        self.abort_reason = abort_reason
        self.event(phase.value, abort_reason or "")


def _round_or_none(value: Optional[float]) -> Optional[float]:
    if value is None:
        return None
    return round(value, 2)
