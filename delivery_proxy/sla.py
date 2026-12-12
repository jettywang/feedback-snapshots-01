"""Deadline watchdog based on *actual client delivery*.

The failure mode this corrects: the old watchdog estimated the remaining time
from source-side supply, which stays fast while a client is paused or while a
route is throttled.  When ops temporarily slowed one route, the resulting low
delivery rate made an unrelated healthy long request exceed its estimated
budget and fail early.

The guard here uses only:

* the client delivery rate (pauses excluded via the active clock), and
* active delivery seconds, so paused time never burns the budget,
* a warm-up window, so brand-new streams are never judged on noisy samples.
"""

from __future__ import annotations

from .metrics import StreamMetrics

#: Wait this long after streaming starts before enforcing the budget.
WARMUP_SECONDS = 1.0


class SLAExceeded(Exception):
    def __init__(self, stream_id: str, budget: float, projected: float) -> None:
        super().__init__(
            f"stream {stream_id} projected active time {projected:.2f}s "
            f"exceeds budget {budget:.2f}s"
        )
        self.stream_id = stream_id
        self.budget = budget
        self.projected = projected


class SLAGuard:
    def __init__(self, metrics: StreamMetrics, budget_seconds: float) -> None:
        self._metrics = metrics
        self._budget = budget_seconds
        self._tripped = False

    def start(self) -> None:
        self._metrics.event("sla_armed", f"budget={self._budget}s")

    @property
    def tripped(self) -> bool:
        return self._tripped

    def projected_active_seconds(self) -> float | None:
        eta = self._metrics.eta_active_seconds()
        if eta is None:
            return None
        return self._metrics.active_seconds + eta

    def check(self) -> None:
        if self._tripped:
            return
        if self._metrics.active_seconds < WARMUP_SECONDS:
            return
        projected = self.projected_active_seconds()
        if projected is None:
            return
        if projected > self._budget:
            self._tripped = True
            raise SLAExceeded(self._metrics.stream_id, self._budget, projected)
