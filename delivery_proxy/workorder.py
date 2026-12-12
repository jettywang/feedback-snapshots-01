"""Ops work orders.

A work order is opened for an incident on a route and accumulates every
throttle change made while it is open, including the two adjustments of the
"temporary throttle" scenario.  Closing it does not discard the history, so a
ticket opened before the first adjustment still reports the complete summary
after both changes and after recovery.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ThrottleEvent:
    t: float
    rate_bps: Optional[float]
    burst_bytes: int
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "t": round(self.t, 3),
            "rate_bps": self.rate_bps,
            "burst_bytes": self.burst_bytes,
            "note": self.note,
        }


@dataclass
class WorkOrder:
    work_order_id: str
    route: str
    opened_at: float = field(default_factory=time.monotonic)
    closed_at: Optional[float] = None
    reason: str = ""
    events: list[ThrottleEvent] = field(default_factory=list)
    affected_stream_ids: set[str] = field(default_factory=set)

    @property
    def open(self) -> bool:
        return self.closed_at is None

    def record(
        self,
        rate_bps: Optional[float],
        burst_bytes: int,
        note: str = "",
        t: Optional[float] = None,
    ) -> ThrottleEvent:
        event = ThrottleEvent(
            t=time.monotonic() if t is None else t,
            rate_bps=rate_bps,
            burst_bytes=burst_bytes,
            note=note,
        )
        self.events.append(event)
        return event

    def summary(self) -> dict:
        rates = [event.rate_bps for event in self.events]
        return {
            "work_order_id": self.work_order_id,
            "route": self.route,
            "reason": self.reason,
            "open": self.open,
            "opened_at": round(self.opened_at, 3),
            "closed_at": round(self.closed_at, 3) if self.closed_at else None,
            "throttle_events": [event.as_dict() for event in self.events],
            "event_count": len(self.events),
            "min_rate_bps": min(
                (rate for rate in rates if rate is not None), default=None
            ),
            "affected_stream_ids": sorted(self.affected_stream_ids),
            "affected_stream_count": len(self.affected_stream_ids),
        }


class WorkOrderRegistry:
    def __init__(self) -> None:
        self._orders: dict[str, WorkOrder] = {}

    def open(self, route: str, reason: str = "") -> WorkOrder:
        order = WorkOrder(
            work_order_id=uuid.uuid4().hex[:12], route=route, reason=reason
        )
        self._orders[order.work_order_id] = order
        return order

    def get(self, work_order_id: str) -> WorkOrder:
        if work_order_id not in self._orders:
            raise KeyError(work_order_id)
        return self._orders[work_order_id]

    def close(self, work_order_id: str) -> WorkOrder:
        order = self.get(work_order_id)
        if order.open:
            order.closed_at = time.monotonic()
        return order

    def open_orders_for(self, route: str) -> list[WorkOrder]:
        return [
            order
            for order in self._orders.values()
            if order.route == route and order.open
        ]

    def list(self) -> list[WorkOrder]:
        return list(self._orders.values())
