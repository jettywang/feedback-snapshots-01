"""Live registry of per-stream metrics for the terminal and control API."""

from __future__ import annotations

from typing import Optional

from .metrics import StreamMetrics


class StreamRegistry:
    def __init__(self) -> None:
        self._streams: dict[str, StreamMetrics] = {}
        self._finished: list[StreamMetrics] = []

    def add(self, metrics: StreamMetrics) -> None:
        self._streams[metrics.stream_id] = metrics

    def get(self, stream_id: str) -> StreamMetrics:
        return self._streams[stream_id]

    def remove(self, stream_id: str) -> None:
        metrics = self._streams.pop(stream_id, None)
        if metrics is not None:
            self._finished.append(metrics)
            self._finished = self._finished[-200:]

    def snapshots(self, route: Optional[str] = None) -> list[dict]:
        return [
            metrics.snapshot()
            for metrics in self._streams.values()
            if route is None or metrics.route == route
        ]

    def finished_summaries(self, route: Optional[str] = None) -> list[dict]:
        return [
            metrics.snapshot()
            for metrics in self._finished
            if route is None or metrics.route == route
        ]
