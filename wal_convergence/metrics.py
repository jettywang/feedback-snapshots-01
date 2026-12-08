"""Measurement primitives: lock waits, percentiles, WAL size and page counts."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import apsw

from .workload import PAGE_SIZE, wal_path, wal_size


class BusyRecorder:
    """Counts SQLite busy-handler invocations (lock contention) per connection."""

    def __init__(self) -> None:
        self.invocations = 0
        self.max_prior = 0
        self.first_at: float | None = None
        self.last_at: float | None = None

    def note_invocation(self, prior_calls: int) -> None:
        now = time.monotonic()
        if self.first_at is None:
            self.first_at = now
        self.last_at = now
        self.invocations += 1
        self.max_prior = max(self.max_prior, prior_calls)

    def as_dict(self) -> dict[str, Any]:
        waited_ms = 0.0
        if self.first_at is not None and self.last_at is not None:
            waited_ms = round((self.last_at - self.first_at) * 1000.0, 4)
        return {
            "busy_invocations": self.invocations,
            "max_retries_for_one_lock": self.max_prior,
            "span_ms": waited_ms,
        }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    fraction = rank - low
    return round(ordered[low] + (ordered[high] - ordered[low]) * fraction, 4)


def summarize_latencies(values: list[float]) -> dict[str, float]:
    if not values:
        return {"n": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    return {
        "n": len(values),
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "max_ms": round(max(values), 4),
    }


def wal_page_counts(conn: apsw.Connection) -> dict[str, int]:
    """Page accounting straight from SQLite.

    WAL frame counts are not exposed as a PRAGMA on this build; they come from
    the return value of ``Connection.wal_checkpoint`` instead.
    """

    def scalar(pragma: str) -> int:
        rows = conn.execute(f"PRAGMA {pragma}").fetchall()
        if not rows or rows[0][0] is None:
            return 0
        return int(rows[0][0])

    return {
        "page_size": scalar("page_size") or PAGE_SIZE,
        "db_page_count": scalar("page_count"),
        "freelist_count": scalar("freelist_count"),
    }


def wal_state(db_path: str, conn: apsw.Connection | None = None) -> dict[str, Any]:
    """Cross-check the real on-disk byte size against SQLite's frame counts."""

    state: dict[str, Any] = {
        "t": round(time.time(), 4),
        "wal_bytes": wal_size(db_path),
        "wal_frames_on_disk": wal_size(db_path) // PAGE_SIZE,
        "wal_exists": os.path.exists(wal_path(db_path)),
    }
    if conn is not None:
        state.update(wal_page_counts(conn))
    return state


@dataclass
class MetricLog:
    """Append-only, thread-safe JSONL sink for step-by-step verification."""

    path: str
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # Truncate any previous run so each scenario starts from a clean log.
        open(self.path, "w").close()

    def emit(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, sort_keys=True)
        with self._lock:
            with open(self.path, "a") as handle:
                handle.write(line + "\n")

    def read(self) -> list[dict[str, Any]]:
        with open(self.path) as handle:
            return [json.loads(line) for line in handle if line.strip()]


class WalSampler:
    """Samples the on-disk WAL size and page counts without taking write locks.

    Observation must never perturb the lock state under test, so this thread
    opens a read-only connection and only reads file/PRAGMA state.  Checkpoint
    progress itself is driven by the committing writer connection.
    """

    def __init__(self, db_path: str, log: MetricLog, *, interval: float = 0.1) -> None:
        self.db_path = db_path
        self.log = log
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples = 0
        self.peak_bytes = 0

    def _run(self) -> None:
        # Read-only URI connection: it cannot take a write/checkpoint lock.
        uri = "file:" + os.path.abspath(self.db_path) + "?mode=ro"
        conn = apsw.Connection(uri, flags=apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI)
        conn.pragma("query_only", 1)
        try:
            while not self._stop.is_set():
                state = wal_state(self.db_path, conn)
                self.samples += 1
                self.peak_bytes = max(self.peak_bytes, state["wal_bytes"])
                self.log.emit({"kind": "wal_sample", "sample": self.samples, **state})
                self._stop.wait(self.interval)
        finally:
            conn.close()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="wal-sampler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
