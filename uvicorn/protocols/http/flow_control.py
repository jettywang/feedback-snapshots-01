from __future__ import annotations

import asyncio
from collections.abc import Callable

from uvicorn._types import ASGIReceiveCallable, ASGISendCallable, Scope

CLOSE_HEADER = (b"connection", b"close")

HIGH_WATER_LIMIT = 65536

# Process-wide ceiling for request-body bytes buffered by the HTTP protocols.
# The per-connection high-water mark alone lets a burst of slow uploads hold
# ``connections * HIGH_WATER_LIMIT`` bytes. This shared budget keeps the total
# bounded no matter how many uploads are in flight. It is deliberately much
# larger than the per-connection mark so ordinary traffic never notices it.
DEFAULT_INBOUND_BODY_LIMIT = 8 * 1024 * 1024

# At most this many parser events are handled before yielding to the event
# loop. A body framed in tiny chunks can otherwise make a single
# ``data_received`` callback (or a whole sweep over ready sockets) monopolize
# the loop for hundreds of milliseconds, stalling unrelated short requests.
MAX_EVENTS_PER_TURN = 256

# Fallback slice for parsers that only expose a whole-buffer ``feed_data``.
READ_SLICE = 64 * 1024


_INBOUND_BODY_DISABLED_TOKENS = frozenset({"off", "none", "disabled", "unlimited", "-"})


def parse_inbound_body_limit(raw: str | bytes | int | None) -> int | None:
    """Parse an inbound body-budget value.

    A non-negative integer sets the ceiling in bytes. ``off``/``none``/
    ``disabled``/``unlimited``/``-`` (or ``None``) remove it. Raises
    ``ValueError`` otherwise so callers can keep the previous value and log the
    bad input. Accepts an int so programmatic configuration can pass the value
    through without going via the string form.
    """
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0:
            raise ValueError(f"inbound body limit must be non-negative, got {raw}")
        return raw
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    text = raw.strip().lower()
    if text in _INBOUND_BODY_DISABLED_TOKENS:
        return None
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise ValueError(f"invalid inbound body limit: {raw!r}") from exc
    if value < 0:
        raise ValueError(f"inbound body limit must be non-negative, got {value}")
    return value


class InboundBodyBudget:
    """Shared accounting for request-body bytes buffered by HTTP protocols.

    Every protocol charges the bytes it appends to a request body buffer and
    credits them back when the application consumes or discards them. When the
    running total reaches :attr:`limit`, connections that try to buffer more
    pause reading and register a wake callback. Credits, or a live limit
    increase, wake waiters in FIFO order so the freed capacity is shared fairly
    between uploads instead of being taken by whichever connection runs first.

    All mutation happens on the event-loop thread, so no locking is required.
    """

    def __init__(self, limit: int | None = DEFAULT_INBOUND_BODY_LIMIT) -> None:
        self._validate_limit(limit)
        self._limit = limit
        self.buffered = 0
        self.total_buffered = 0
        self.peak_buffered = 0
        self.total_pauses = 0
        self.total_resumes = 0
        self._waiters: list[Callable[[], None]] = []

    @staticmethod
    def _validate_limit(limit: int | None) -> None:
        if limit is not None and limit < 0:
            raise ValueError("inbound body limit must be non-negative or None")

    @property
    def limit(self) -> int | None:
        return self._limit

    def set_limit(self, limit: int | None) -> None:
        """Apply a new ceiling, keeping already-buffered bytes charged.

        Lowering the limit never truncates in-flight uploads: the excess simply
        keeps the budget full until the application drains it. Raising it wakes
        a waiter so the freed room can be used by a paused connection. A live
        withdrawal resumes them all: with no ceiling there is nothing to wait
        for.
        """
        self._validate_limit(limit)
        if limit == self._limit:
            return
        previous = self._limit
        self._limit = limit
        if limit is None and previous is not None and self._waiters:
            # No ceiling: every paused connection may read again.
            self._wake_all()
        elif self.has_room() and limit is not None:
            self._wake_one()

    def has_room(self, extra: int = 0) -> bool:
        return self._limit is None or self.buffered + extra <= self._limit

    def charge(self, size: int) -> None:
        if not size:
            return
        self.buffered += size
        self.total_buffered += size
        if self.buffered > self.peak_buffered:
            self.peak_buffered = self.buffered

    def credit(self, size: int) -> None:
        if not size:
            return
        self.buffered = max(0, self.buffered - size)
        if self._waiters and self.has_room():
            self._wake_one()

    def wait(self, wake: Callable[[], None]) -> None:
        if wake not in self._waiters:
            self._waiters.append(wake)
            self.total_pauses += 1

    def unwait(self, wake: Callable[[], None]) -> None:
        try:
            self._waiters.remove(wake)
        except ValueError:
            pass

    @property
    def waiting(self) -> int:
        return len(self._waiters)

    def _wake_one(self) -> bool:
        if not self._waiters or not self.has_room():
            return False
        waiter = self._waiters.pop(0)
        self.total_resumes += 1
        waiter()
        return True

    def _wake_all(self) -> None:
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            self.total_resumes += 1
            waiter()


class FlowControl:
    """Read/write flow control for one transport.

    Read pauses are ref-counted by reason (the per-connection body high-water
    mark, the process-wide inbound budget, pipelining). The transport is only
    resumed once every reason has been released, so the shared budget cannot
    be bypassed by an application calling ``receive`` on one connection.
    """

    BODY = "body"
    BUDGET = "budget"
    PIPELINE = "pipeline"

    def __init__(self, transport: asyncio.Transport) -> None:
        self._transport = transport
        self._read_pause_reasons: set[str] = set()
        self.write_paused = False
        self._is_writable_event = asyncio.Event()
        self._is_writable_event.set()

    @property
    def read_paused(self) -> bool:
        return bool(self._read_pause_reasons)

    async def drain(self) -> None:
        await self._is_writable_event.wait()  # pragma: full coverage

    def pause_reading(self, reason: str = BODY) -> None:
        if reason in self._read_pause_reasons:
            return
        self._read_pause_reasons.add(reason)
        if len(self._read_pause_reasons) == 1:
            self._transport.pause_reading()

    def resume_reading(self, reason: str = BODY) -> None:
        if reason not in self._read_pause_reasons:
            return
        self._read_pause_reasons.discard(reason)
        if not self._read_pause_reasons:
            self._transport.resume_reading()

    def pause_writing(self) -> None:
        if not self.write_paused:  # pragma: full coverage
            self.write_paused = True
            self._is_writable_event.clear()

    def resume_writing(self) -> None:
        if self.write_paused:  # pragma: full coverage
            self.write_paused = False
            self._is_writable_event.set()


async def service_unavailable(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 503,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", b"19"),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": b"Service Unavailable", "more_body": False})
