from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

#: Sentinel used by the runtime reconfiguration API to mean "leave this
#: policy value unchanged". ``None`` is a real value that disables the check.
KEEPALIVE_UNSET: Any = object()


def validate_keepalive_delay(value: Any, name: str) -> float | None:
    """Validate a WebSocket keepalive interval/timeout.

    ``None`` disables the corresponding keepalive check. Non-negative finite
    numbers are accepted and normalized to ``float``. Booleans are rejected
    because they are not meaningful delays.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"{name} must be a non-negative number or None, got {type(value).__name__!r}")
    delay = float(value)
    if not math.isfinite(delay) or delay < 0:
        raise ValueError(f"{name} must be a finite non-negative number or None, got {value!r}")
    return delay


@dataclass(frozen=True)
class KeepaliveEvent:
    """One observable keepalive transition on a local WebSocket connection.

    ``loop_time`` uses the same monotonic clock as ``asyncio.AbstractEventLoop``
    (``time.monotonic``), so it can be aligned with timer-handle samples and
    with client-side frame records taken in the same process.
    """

    seq: int
    kind: str
    connection: str
    loop_time: float
    wall_time: float
    ping_interval: float | None = None
    ping_timeout: float | None = None
    phase: str | None = None
    payload: str | None = None
    rtt: float | None = None
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class KeepaliveRecorder:
    """Loop-affine journal of keepalive PING/PONG/timeout/policy events.

    The journal is a bounded deque so a long-running server does not grow
    without limit. External drivers (live verification scripts, operators) can
    also attach listeners that receive every event as it is recorded.
    """

    def __init__(self, capacity: int = 20000) -> None:
        self._events: deque[KeepaliveEvent] = deque(maxlen=capacity)
        self._listeners: list[Callable[[KeepaliveEvent], None]] = []
        self._seq = 0

    def add_listener(self, listener: Callable[[KeepaliveEvent], None]) -> None:
        self._listeners.append(listener)

    def remove_listener(self, listener: Callable[[KeepaliveEvent], None]) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def record(self, *, kind: str, connection: str, loop_time: float | None = None, **fields: Any) -> KeepaliveEvent:
        self._seq += 1
        event = KeepaliveEvent(
            seq=self._seq,
            kind=kind,
            connection=connection,
            loop_time=time.monotonic() if loop_time is None else loop_time,
            wall_time=time.time(),
            **fields,
        )
        self._events.append(event)
        for listener in list(self._listeners):
            listener(event)
        return event

    @property
    def events(self) -> tuple[KeepaliveEvent, ...]:
        return tuple(self._events)

    def as_dicts(self) -> list[dict[str, Any]]:
        return [event.as_dict() for event in self._events]

    def clear(self) -> None:
        self._events.clear()
        self._seq = 0


@dataclass
class KeepaliveConnectionStatus:
    """Point-in-time keepalive scheduling state of one live connection."""

    connection: str
    implementation: str
    phase: str
    ping_interval: float | None
    ping_timeout: float | None
    scheduler_resources: int
    ping_sent_at: float | None = None
    deadline: float | None = None
    rtt: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class KeepalivePolicyUpdate:
    """Result of a fleet-wide keepalive policy reconfiguration."""

    ping_interval: float | None
    ping_timeout: float | None
    connections: list[KeepaliveConnectionStatus] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ping_interval": self.ping_interval,
            "ping_timeout": self.ping_timeout,
            "connections": [status.as_dict() for status in self.connections],
        }
