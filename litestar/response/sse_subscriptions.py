"""Backpressure-safe SSE subscription hub with per-connection resume cursors.

The incident this module addresses has three independent pieces of state that
must never be collapsed into one buffer:

1. The shared, append-only :class:`EventLog` owns the monotonic event numbers
   (the SSE ``id:`` field).  Publishing only appends and wakes waiters, so a
   stalled connection can never block publication or other subscriptions.
2. Every :class:`Subscription` owns its own cursor.  ``after_id`` is the
   position confirmed by a client through ``Last-Event-ID`` (a reconnect
   delivers strictly newer events); ``written_seq`` is the last event whose
   ASGI ``send`` completed, i.e. the connection's real receive progress.  A
   same-connection pause therefore resumes from exactly the missing segment.
3. The :class:`SubscriptionHub` registry is the process-wide view of active
   subscriptions.  Disconnect, per-frame write timeout and per-subscription
   backlog limits all release a subscription idempotently and promptly.

The transport integration is :class:`SubscriptionSSE` (the high-level
:class:`~litestar.response.Response`) returning
:class:`SubscriptionSSEResponse` (the low-level ASGI response).  A stock
``ServerSentEvent`` can also stream a subscription via
:meth:`Subscription.iter_messages`.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

import anyio

from litestar.response.base import Response
from litestar.response.sse import ServerSentEventMessage
from litestar.response.streaming import ASGIStreamingResponse

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Iterable

    from litestar.connection import Request
    from litestar.enums import MediaType
    from litestar.types import Receive, ResponseHeaders, Send, TypeEncodersMap

__all__ = (
    "HubConfig",
    "SSEEvent",
    "Subscription",
    "SubscriptionHub",
    "SubscriptionSSE",
    "SubscriptionSSEResponse",
    "parse_last_event_id",
)

_DEFAULT_SEP = "\r\n"


def parse_last_event_id(value: str | int | None) -> int | None:
    """Parse an SSE ``Last-Event-ID`` value into a nonnegative event sequence.

    Returns ``None`` for missing, empty or non-numeric values so callers can
    fall back to "start at the current log tip".  Negative or obviously bogus
    values are clamped to ``None``-style handling by the subscription cursor
    logic rather than trusted blindly.
    """
    if value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = value.strip()
    if not text:
        return None
    try:
        parsed = int(text)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


@dataclass(frozen=True)
class HubConfig:
    """Runtime-tunable hub behaviour.

    Every field can be changed at runtime through
    :meth:`SubscriptionHub.configure`; a temporary tightening and the later
    rollback therefore never requires restarting the process or listener.
    """

    retention_events: int = 200_000
    """Maximum number of events retained in the shared log."""
    retention_bytes: int = 128 * 1024 * 1024
    """Maximum encoded bytes retained in the shared log."""
    write_timeout: float = 2.0
    """Max seconds a single frame send may stay blocked before the stalled
    subscription is released.  ``0`` disables the timeout."""
    ping_interval: float | None = 15.0
    """Seconds between SSE comment keepalives; ``None`` disables pings."""
    max_pending_events: int = 10_000
    """Per-subscription cap on undelivered events before release."""
    max_pending_bytes: int = 16 * 1024 * 1024
    """Per-subscription cap on undelivered encoded bytes before release."""
    backlog_grace: float = 0.5
    """Seconds a progressing subscription may stay over the backlog cap while it
    drains a burst.  A healthy client catching up is never reaped for a
    transient lag; only a subscription that remains over the cap (typically
    because its writes are stalled) is released."""

    def as_dict(self) -> dict[str, Any]:
        return {field_name: getattr(self, field_name) for field_name in self.__dataclass_fields__}

    def validated_update(self, changes: dict[str, Any]) -> HubConfig:
        unknown = set(changes) - set(self.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown hub config option(s): {sorted(unknown)}")
        updated = replace(self, **changes)
        if updated.retention_events < 1:
            raise ValueError("retention_events must be >= 1")
        if updated.retention_bytes < 1024:
            raise ValueError("retention_bytes must be >= 1024")
        if updated.write_timeout < 0:
            raise ValueError("write_timeout must be >= 0")
        if updated.ping_interval is not None and updated.ping_interval <= 0:
            raise ValueError("ping_interval must be > 0 or None")
        if updated.max_pending_events < 1:
            raise ValueError("max_pending_events must be >= 1")
        if updated.max_pending_bytes < 1:
            raise ValueError("max_pending_bytes must be >= 1")
        if updated.backlog_grace < 0:
            raise ValueError("backlog_grace must be >= 0")
        return updated


@dataclass(slots=True)
class SSEEvent:
    """One numbered event in the shared log."""

    seq: int
    data: str
    frame: bytes
    event: str | None = None
    retry: int | None = None
    created_at: float = field(default_factory=time.time)

    @property
    def frame_size(self) -> int:
        return len(self.frame)

    def message(self) -> ServerSentEventMessage:
        return ServerSentEventMessage(data=self.data, id=self.seq, event=self.event, retry=self.retry, sep=_DEFAULT_SEP)


class EventLog:
    """Append-only, bounded, contiguous event log indexed by sequence number."""

    def __init__(self, config: HubConfig) -> None:
        self._config = config
        self._events: deque[SSEEvent] = deque()
        self._by_seq: dict[int, SSEEvent] = {}
        self._bytes = 0
        self.last_seq = 0

    @property
    def oldest_seq(self) -> int:
        return self._events[0].seq if self._events else self.last_seq

    @property
    def byte_size(self) -> int:
        return self._bytes

    def __len__(self) -> int:
        return len(self._events)

    def append(self, data: str, *, event: str | None = None, retry: int | None = None) -> SSEEvent:
        self.last_seq += 1
        seq = self.last_seq
        message = ServerSentEventMessage(data=data, id=seq, event=event, retry=retry, sep=_DEFAULT_SEP)
        sse_event = SSEEvent(seq=seq, data=data, frame=message.encode(), event=event, retry=retry)
        self._events.append(sse_event)
        self._by_seq[seq] = sse_event
        self._bytes += sse_event.frame_size
        self._trim()
        return sse_event

    def _trim(self) -> None:
        while self._events and (
            len(self._events) > self._config.retention_events or self._bytes > self._config.retention_bytes
        ):
            oldest = self._events.popleft()
            self._by_seq.pop(oldest.seq, None)
            self._bytes -= oldest.frame_size

    def apply_config(self, config: HubConfig) -> None:
        self._config = config
        self._trim()

    def get(self, seq: int) -> SSEEvent | None:
        return self._by_seq.get(seq)

    def next_after(self, cursor_seq: int) -> SSEEvent | None:
        """Return the next log event strictly after ``cursor_seq``.

        If the cursor has fallen outside the retained window, the oldest
        retained event is returned so a live writer can re-anchor instead of
        waiting forever for a sequence the log no longer holds.
        """
        nxt = cursor_seq + 1
        candidate = self._by_seq.get(nxt)
        if candidate is not None:
            return candidate
        if self._events and nxt < self._events[0].seq:
            return self._events[0]
        return None

    def events_after(self, seq: int) -> list[SSEEvent]:
        return [event for event in self._events if event.seq > seq]


class Subscription:
    """Per-connection delivery state.

    The three cursor-like values are deliberately distinct:

    * ``after_id`` / ``confirmed_id``: the client's Last-Event-ID position for
      a reconnect (the events it already confirmed);
    * ``written_seq``: the last event successfully handed to the ASGI server
      via ``send`` on this connection - the server-side real progress;
    * ``state``/registry membership: lifecycle owned by the hub.
    """

    __slots__ = (
        "sid",
        "peer",
        "after_id",
        "confirmed_id",
        "written_seq",
        "frames_sent",
        "state",
        "close_reason",
        "created_at",
        "created_monotonic",
        "closed_at",
        "closed_monotonic",
        "write_started_monotonic",
        "last_write_latency_ms",
        "last_write_at",
        "inflight_bytes",
        "retention_gap",
        "overflow_since",
        "wake",
    )

    def __init__(self, sid: int, peer: str, after_id: int | None, start_seq: int) -> None:
        self.sid = sid
        self.peer = peer
        self.after_id = after_id if after_id is not None else start_seq
        self.confirmed_id = after_id if after_id is not None else start_seq
        self.written_seq = start_seq
        self.frames_sent = 0
        self.state = "active"
        self.close_reason: str | None = None
        self.created_at = time.time()
        self.created_monotonic = time.monotonic()
        self.closed_at: float | None = None
        self.closed_monotonic: float | None = None
        self.write_started_monotonic: float | None = None
        self.last_write_latency_ms: float | None = None
        self.last_write_at: float | None = None
        self.inflight_bytes = 0
        self.retention_gap = False
        self.overflow_since: float | None = None
        self.wake = asyncio.Event()

    @property
    def closed(self) -> bool:
        return self.state == "closed"

    @property
    def age_seconds(self) -> float:
        return time.monotonic() - self.created_monotonic

    def begin_write(self, frame_size: int) -> None:
        self.write_started_monotonic = time.monotonic()
        self.inflight_bytes += frame_size

    def end_write(self, frame_size: int) -> None:
        self.inflight_bytes = max(0, self.inflight_bytes - frame_size)
        if self.write_started_monotonic is not None:
            self.last_write_latency_ms = (time.monotonic() - self.write_started_monotonic) * 1000.0
        self.write_started_monotonic = None

    def mark_written(self, seq: int) -> None:
        self.written_seq = seq
        self.frames_sent += 1
        self.last_write_at = time.time()

    def close(self, reason: str) -> None:
        if self.closed:
            return
        self.state = "closed"
        self.close_reason = reason
        self.closed_at = time.time()
        self.closed_monotonic = time.monotonic()
        self.write_started_monotonic = None
        self.wake.set()

    def current_write_wait_ms(self) -> float:
        if self.write_started_monotonic is None:
            return 0.0
        return (time.monotonic() - self.write_started_monotonic) * 1000.0

    def snapshot(self, log: EventLog) -> dict[str, Any]:
        pending_events = max(0, log.last_seq - self.written_seq)
        pending_bytes = sum(event.frame_size for event in log.events_after(self.written_seq))
        return {
            "id": self.sid,
            "peer": self.peer,
            "state": self.state,
            "close_reason": self.close_reason,
            "last_event_id": self.after_id,
            "confirmed_id": self.confirmed_id,
            "written_seq": self.written_seq,
            "next_seq": self.written_seq + 1,
            "frames_sent": self.frames_sent,
            "pending_events": pending_events,
            "pending_bytes": pending_bytes,
            "inflight_bytes": self.inflight_bytes,
            "write_wait_ms": round(self.current_write_wait_ms(), 3),
            "last_write_latency_ms": (
                round(self.last_write_latency_ms, 3) if self.last_write_latency_ms is not None else None
            ),
            "last_write_at": self.last_write_at,
            "created_at": self.created_at,
            "age_seconds": round(self.age_seconds, 3),
            "closed_at": self.closed_at,
            "retention_gap": self.retention_gap,
        }


class SubscriptionHub:
    """Process-wide registry and event log for one SSE event stream."""

    def __init__(self, config: HubConfig | None = None) -> None:
        self.config = config or HubConfig()
        self.log = EventLog(self.config)
        self._subscriptions: dict[int, Subscription] = {}
        self._next_sid = 1
        self.registered_total = 0
        self.released_total = 0
        self.release_log: deque[dict[str, Any]] = deque(maxlen=200)

    def configure(self, **changes: Any) -> HubConfig:
        """Atomically update runtime config (tighten now, rollback later)."""
        self.config = self.config.validated_update(changes)
        self.log.apply_config(self.config)
        return self.config

    def publish(
        self,
        data: str | int | bytes | dict[str, Any],
        *,
        event: str | None = None,
        retry: int | None = None,
    ) -> SSEEvent:
        """Number and store one event, then wake every subscriber.

        This is intentionally synchronous and never awaits a subscriber: fan-out
        is a log append plus an in-process wakeup, so a slow connection cannot
        apply backpressure to the publisher or to other subscriptions.
        """
        if isinstance(data, bytes):
            text = data.decode("utf-8")
        elif isinstance(data, (int, float)):
            text = str(data)
        elif isinstance(data, dict):
            import json

            text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        else:
            text = str(data)
        sse_event = self.log.append(text, event=event, retry=retry)
        for subscription in self._subscriptions.values():
            subscription.wake.set()
        return sse_event

    def register(self, peer: str, last_event_id: int | None = None) -> Subscription:
        """Register a new SSE connection.

        With an explicit ``Last-Event-ID`` the cursor starts at that confirmed
        position so delivery begins at ``id + 1``.  Without one, a fresh
        connection starts at the current log tip and only receives future
        events.
        """
        if last_event_id is not None and last_event_id > self.log.last_seq:
            start_seq = self.log.last_seq
        elif last_event_id is not None and last_event_id < self.log.oldest_seq - 1:
            start_seq = last_event_id
        else:
            start_seq = last_event_id if last_event_id is not None else self.log.last_seq
        subscription = Subscription(sid=self._next_sid, peer=peer, after_id=last_event_id, start_seq=start_seq)
        self._next_sid += 1
        self._subscriptions[subscription.sid] = subscription
        self.registered_total += 1
        return subscription

    def release(self, subscription: int | Subscription, reason: str) -> Subscription | None:
        """Remove a subscription from the active registry (idempotent)."""
        sid = subscription if isinstance(subscription, int) else subscription.sid
        current = self._subscriptions.pop(sid, None)
        if current is None:
            return None
        current.close(reason)
        self.released_total += 1
        self.release_log.append({"sid": sid, "peer": current.peer, "reason": reason, "at": time.time()})
        return current

    def get(self, sid: int) -> Subscription | None:
        return self._subscriptions.get(sid)

    @property
    def active_count(self) -> int:
        return len(self._subscriptions)

    @property
    def subscriptions(self) -> tuple[Subscription, ...]:
        return tuple(self._subscriptions.values())

    async def wait_next(self, subscription: Subscription) -> SSEEvent | None:
        """Wait for and return the next event for this subscription's cursor.

        Returns ``None`` once the subscription has been released.  The
        clear-then-recheck sequence makes wakeups race-free under cooperative
        asyncio scheduling.
        """
        while not subscription.closed:
            event = self.log.next_after(subscription.written_seq)
            if event is not None:
                if subscription.written_seq < self.log.oldest_seq - 1:
                    subscription.retention_gap = True
                return event
            subscription.wake.clear()
            event = self.log.next_after(subscription.written_seq)
            if event is not None:
                return event
            await subscription.wake.wait()
        return None

    async def iter_messages(self, subscription: Subscription) -> AsyncGenerator[ServerSentEventMessage, None]:
        """Yield per-event :class:`ServerSentEventMessage` objects.

        Use this with the stock ``ServerSentEvent(content=hub.iter_messages(sub))``
        integration.  Cursor advancement happens only after the downstream
        send chain resumes, i.e. after the frame was written successfully.
        """
        try:
            while True:
                event = await self.wait_next(subscription)
                if event is None:
                    break
                yield event.message()
                subscription.mark_written(event.seq)
                reason = self.backlog_reap_reason(subscription)
                if reason is not None:
                    self.release(subscription, reason)
                    break
        finally:
            self.release(subscription, subscription.close_reason or "generator_closed")

    def _over_backlog(self, subscription: Subscription) -> bool:
        config = self.config
        pending_events = max(0, self.log.last_seq - subscription.written_seq)
        pending_bytes = sum(event.frame_size for event in self.log.events_after(subscription.written_seq))
        return pending_events > config.max_pending_events or pending_bytes > config.max_pending_bytes

    def backlog_reap_reason(self, subscription: Subscription, now: float | None = None) -> str | None:
        """Return ``"backlog_limit"`` when an over-cap subscription stays over
        the cap for ``backlog_grace``.

        A client draining a burst is allowed to be transiently behind the tip;
        only a subscription whose backlog does not clear within the grace
        window (in practice a stalled writer) is released.
        """
        if not self._over_backlog(subscription):
            subscription.overflow_since = None
            return None
        current = time.monotonic() if now is None else now
        if subscription.overflow_since is None:
            subscription.overflow_since = current
            return None
        if current - subscription.overflow_since >= self.config.backlog_grace:
            return "backlog_limit"
        return None

    def snapshot(self) -> dict[str, Any]:
        return {
            "pid": os.getpid(),
            "rss_bytes": current_rss_bytes(),
            "event_seq": self.log.last_seq,
            "oldest_seq": self.log.oldest_seq,
            "log_events": len(self.log),
            "log_bytes": self.log.byte_size,
            "active_subscriptions": self.active_count,
            "registered_total": self.registered_total,
            "released_total": self.released_total,
            "recent_releases": list(self.release_log)[-30:],
            "config": self.config.as_dict(),
            "subscriptions": [subscription.snapshot(self.log) for subscription in self._subscriptions.values()],
        }


def current_rss_bytes() -> int | None:
    """Best-effort current resident set size of this process."""
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return usage * 1024 if os.name == "posix" and sys.platform.startswith("linux") else usage
    except Exception:  # pragma: no cover - platform dependent
        return None


class SubscriptionSSEResponse(ASGIStreamingResponse):
    """Low-level SSE response with write timeouts, locked sends and cleanup."""

    __slots__ = ("hub", "subscription", "ping_interval", "_send_lock")

    def __init__(
        self,
        *,
        subscription: Subscription,
        hub: SubscriptionHub,
        ping_interval: float | None = 15.0,
        **kwargs: Any,
    ) -> None:
        async def _empty_iterator() -> AsyncGenerator[bytes, None]:
            if False:  # pragma: no cover
                yield b""

        super().__init__(iterator=_empty_iterator(), **kwargs)
        self.subscription = subscription
        self.hub = hub
        self.ping_interval = ping_interval
        self._send_lock = anyio.Lock()

    async def _send_locked(self, send: Send, frame: bytes) -> None:
        async with self._send_lock:
            await send({"type": "http.response.body", "body": frame, "more_body": True})

    async def _watch_disconnect(self, receive: Receive, cancel_scope: anyio.CancelScope) -> None:
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                self.hub.release(self.subscription, "client_disconnect")
                cancel_scope.cancel()
                return

    async def _ping(self, send: Send) -> None:
        assert self.ping_interval is not None
        while True:
            await anyio.sleep(self.ping_interval)
            with contextlib.suppress(Exception):
                await self._send_locked(send, b": ping\r\n\r\n")

    async def _writer(self, send: Send, cancel_scope: anyio.CancelScope) -> None:
        subscription = self.subscription
        frame_size = 0
        try:
            while not subscription.closed:
                event = await self.hub.wait_next(subscription)
                if event is None:
                    break
                frame = event.frame
                frame_size = len(frame)
                subscription.begin_write(frame_size)
                timeout = self.hub.config.write_timeout
                try:
                    if timeout and timeout > 0:
                        await asyncio.wait_for(self._send_locked(send, frame), timeout=timeout)
                    else:
                        await self._send_locked(send, frame)
                except asyncio.TimeoutError:
                    self.hub.release(subscription, "write_timeout")
                    return
                except OSError as exc:
                    self.hub.release(subscription, f"send_error:{type(exc).__name__}")
                    return
                finally:
                    subscription.end_write(frame_size)
                subscription.mark_written(event.seq)
                reason = self.hub.backlog_reap_reason(subscription)
                if reason is not None:
                    self.hub.release(subscription, reason)
                    return
        finally:
            self.hub.release(subscription, subscription.close_reason or "writer_exit")
            with contextlib.suppress(Exception):
                cancel_scope.cancel()

    async def send_body(self, send: Send, receive: Receive) -> None:
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(self._watch_disconnect, receive, task_group.cancel_scope)
            task_group.start_soon(self._writer, send, task_group.cancel_scope)
            if self.ping_interval is not None:
                task_group.start_soon(self._ping, send)

        with contextlib.suppress(Exception):
            await send({"type": "http.response.body", "body": b"", "more_body": False})


class SubscriptionSSE(Response):
    """High-level Litestar response that streams one hub subscription."""

    def __init__(
        self,
        subscription: Subscription,
        hub: SubscriptionHub,
        *,
        ping_interval: float | None = 15.0,
        status_code: int | None = None,
        headers: ResponseHeaders | None = None,
    ) -> None:
        sse_headers: dict[str, str] = {
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
        if headers:
            sse_headers.update(headers)
        super().__init__(
            content=None,
            media_type="text/event-stream",
            headers=sse_headers,
            status_code=status_code,
        )
        self.subscription = subscription
        self.hub = hub
        self.ping_interval = ping_interval

    def to_asgi_response(
        self,
        request: Request,
        *,
        background: Any = None,
        cookies: Iterable[Any] | None = None,
        headers: dict[str, str] | None = None,
        is_head_response: bool = False,
        media_type: MediaType | str | None = None,
        status_code: int | None = None,
        type_encoders: TypeEncodersMap | None = None,
    ) -> SubscriptionSSEResponse:
        merged_headers = {**headers, **self.headers} if headers is not None else dict(self.headers)
        return SubscriptionSSEResponse(
            subscription=self.subscription,
            hub=self.hub,
            ping_interval=self.ping_interval,
            background=self.background or background,
            content_length=0,
            cookies=self._merge_cookies(cookies),
            encoding=self.encoding,
            headers=merged_headers,
            is_head_response=is_head_response,
            media_type="text/event-stream",
            status_code=self.status_code or status_code or 200,
        )
