"""Small latency/statistics helpers used by the publish SLO check."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Sequence


def percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile on an already sorted sequence."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = math.ceil(pct / 100.0 * len(sorted_values))
    rank = max(1, min(len(sorted_values), rank))
    return float(sorted_values[rank - 1])


@dataclass
class LatencyStats:
    values_ms: list[float]

    @classmethod
    def from_values(cls, values: Iterable[float]) -> "LatencyStats":
        return cls(list(values))

    def report(self) -> dict:
        values = sorted(self.values_ms)
        if not values:
            return {"count": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0,
                    "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
        return {
            "count": len(values),
            "min_ms": round(values[0], 4),
            "p50_ms": round(percentile(values, 50), 4),
            "p95_ms": round(percentile(values, 95), 4),
            "p99_ms": round(percentile(values, 99), 4),
            "max_ms": round(values[-1], 4),
            "mean_ms": round(sum(values) / len(values), 4),
        }
