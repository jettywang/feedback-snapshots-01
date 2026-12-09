"""Small latency / percentile helpers used by the drill and checker."""
from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass, field


def now_ms() -> float:
    """Wall-clock milliseconds; shared by producers and consumers on one host/VM."""
    return time.time() * 1000.0


def monotonic_ms() -> float:
    return time.monotonic() * 1000.0


def percentile(values, p: float) -> float:
    """Nearest-rank percentile matching the task checker convention."""
    data = sorted(float(v) for v in values if v is not None)
    if not data:
        return 0.0
    if p <= 0:
        return data[0]
    if p >= 100:
        return data[-1]
    rank = math.ceil(p / 100.0 * len(data))
    return data[min(max(rank - 1, 0), len(data) - 1)]


@dataclass
class LatencyRecorder:
    samples: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    events: list[dict] = field(default_factory=list)

    def record(self, name: str, value_ms: float, **extra) -> None:
        self.samples[name].append(float(value_ms))
        row = {'metric': name, 'ms': round(float(value_ms), 4)}
        row.update(extra)
        self.events.append(row)

    def summary(self, name: str) -> dict:
        values = self.samples.get(name, [])
        if not values:
            return {'count': 0, 'p50_ms': 0.0, 'p95_ms': 0.0, 'p99_ms': 0.0,
                    'max_ms': 0.0, 'mean_ms': 0.0}
        return {
            'count': len(values),
            'p50_ms': round(percentile(values, 50), 3),
            'p95_ms': round(percentile(values, 95), 3),
            'p99_ms': round(percentile(values, 99), 3),
            'max_ms': round(max(values), 3),
            'mean_ms': round(sum(values) / len(values), 3),
        }

    def all_summaries(self) -> dict:
        return {name: self.summary(name) for name in sorted(self.samples)}


def p99_with_budget(values, budget_ms: float) -> dict:
    p99 = percentile(values, 99)
    return {
        'count': len(values),
        'p99_ms': round(p99, 3),
        'max_ms': round(max(values), 3) if values else 0.0,
        'budget_ms': budget_ms,
        'within_budget': bool(values) and p99 < budget_ms,
    }
