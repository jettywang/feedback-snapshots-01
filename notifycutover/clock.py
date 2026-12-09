"""Clock abstraction so deadline timing can be tested with a controllable clock.

The scheduling contract is expressed in monotonic seconds. Wall clock is only
used for the absolute effective timestamp carried in messages and for logs.
"""
from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def monotonic(self) -> float:
        """Return a non-decreasing clock in seconds."""

    def wall(self) -> float:
        """Return wall-clock epoch seconds."""

    def sleep(self, seconds: float) -> None:
        """Suspend the caller for ``seconds``."""


class SystemClock:
    """The process real-time clock."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)


class FakeClock:
    """Deterministic clock whose ``sleep`` advances time immediately.

    A thread lock keeps ``advance``/``sleep`` usable from several threads in
    tests that drive the real scheduler logic without real waiting.
    """

    def __init__(self, start_monotonic: float = 1000.0, start_wall: float = 1_700_000_000.0):
        self._mono = float(start_monotonic)
        self._wall = float(start_wall)
        self._lock = __import__('threading').Lock()

    def monotonic(self) -> float:
        with self._lock:
            return self._mono

    def wall(self) -> float:
        with self._lock:
            return self._wall

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._mono += max(0.0, seconds)
            self._wall += max(0.0, seconds)

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)
