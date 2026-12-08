"""Persistent delivery ledger for one logical subscription or shared group.

A logical subscription (an independent per-subscription queue *or* a shared
consumer group) can observe the same business event from both RabbitMQ
generations during a dual-write migration.  The ledger is the alignment
authority:

* every AMQP delivery is recorded in ``deliveries-<role>.jsonl`` (transport
  accounting, including cross-broker mirror copies and redelivery);
* the first delivery of an ``event_uid`` is the one that runs the business
  handler and is recorded in ``ledger-<role>.jsonl``; later copies are
  idempotently acknowledged and suppressed.

The processed ledger is append-only and reloaded on consumer reload/restart,
so a graceful reload or a switch-back cannot make the business side process
an event twice.  All methods are thread-safe because several competing
replicas may share one ledger inside a drill process.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable


def now_ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z"


class Timeline:
    """Append-only phase timeline shared by the orchestrator."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.events: list[dict] = []
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def add(self, phase: str, **detail) -> dict:
        record = {"ts": now_ts(), "t": round(time.monotonic(), 3), "phase": phase, **detail}
        with self._lock:
            self.events.append(record)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def phases(self) -> list[str]:
        return [event["phase"] for event in self.events]


@dataclass
class DeliveryLedger:
    role: str
    run_dir: Path
    processed_path: Path = field(init=False)
    deliveries_path: Path = field(init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _seen_uids: set[str] = field(default_factory=set, repr=False)
    _processed_seqs: set[int] = field(default_factory=set, repr=False)
    _exec_counts: dict[int, int] = field(default_factory=dict, repr=False)
    delivery_count: int = 0
    duplicate_count: int = 0

    def __post_init__(self) -> None:
        self.run_dir = Path(self.run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.processed_path = self.run_dir / f"ledger-{self.role}.jsonl"
        self.deliveries_path = self.run_dir / f"deliveries-{self.role}.jsonl"
        self.reload()

    # ------------------------------------------------------------------ io
    def reload(self) -> None:
        """Rebuild dedup state from the append-only processed ledger."""
        with self._lock:
            self._seen_uids.clear()
            self._processed_seqs.clear()
            self._exec_counts.clear()
            if self.processed_path.exists():
                for line in self.processed_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)
                    uid = record["uid"]
                    seq = int(record["seq"])
                    self._seen_uids.add(uid)
                    self._processed_seqs.add(seq)
                    self._exec_counts[seq] = self._exec_counts.get(seq, 0) + 1

    def _append(self, path: Path, record: dict) -> None:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()

    # ------------------------------------------------------------ accounting
    def accept(
        self,
        uid: str,
        seq: int,
        broker: str,
        replica: str,
        redelivered: bool = False,
    ) -> bool:
        """Record one transport delivery.

        Returns ``True`` iff this is the first observation of the event and
        the business handler must run.  Returns ``False`` for a duplicate
        mirror/redelivery that must be acked without side effects.
        """
        first = False
        with self._lock:
            self.delivery_count += 1
            is_first = uid not in self._seen_uids
            self._append(self.deliveries_path, {
                "ts": now_ts(), "uid": uid, "seq": int(seq), "broker": broker,
                "replica": replica, "redelivered": bool(redelivered),
                "first": is_first,
            })
            if is_first:
                self._seen_uids.add(uid)
                self._processed_seqs.add(int(seq))
                self._exec_counts[int(seq)] = self._exec_counts.get(int(seq), 0) + 1
                self._append(self.processed_path, {
                    "ts": now_ts(), "uid": uid, "seq": int(seq),
                    "broker": broker, "replica": replica,
                })
                first = True
            else:
                self.duplicate_count += 1
        return first

    # ------------------------------------------------------------- queries
    def processed_seqs(self) -> list[int]:
        with self._lock:
            return sorted(self._processed_seqs)

    def exec_counts(self) -> dict[int, int]:
        with self._lock:
            return dict(self._exec_counts)

    def has_seq(self, seq: int) -> bool:
        with self._lock:
            return int(seq) in self._processed_seqs

    def max_seq(self) -> int:
        with self._lock:
            return max(self._processed_seqs, default=0)

    def wait_for_seq(self, seq: int, timeout: float = 30.0, interval: float = 0.1) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.has_seq(seq):
                return True
            time.sleep(interval)
        return self.has_seq(seq)

    def wait_for_count(self, count: int, timeout: float = 30.0, interval: float = 0.1) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(self.processed_seqs()) >= count:
                return True
            time.sleep(interval)
        return len(self.processed_seqs()) >= count

    def delivery_broker_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        if not self.deliveries_path.exists():
            return counts
        for line in self.deliveries_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            counts[record["broker"]] = counts.get(record["broker"], 0) + 1
        return counts

    def delivery_replicas(self) -> set[str]:
        replicas: set[str] = set()
        if not self.deliveries_path.exists():
            return replicas
        for line in self.deliveries_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                replicas.add(json.loads(line)["replica"])
        return replicas

    def snapshot(self) -> dict:
        seqs = self.processed_seqs()
        counts = self.exec_counts()
        return {
            "role": self.role,
            "business_processed": len(seqs),
            "seq_min": seqs[0] if seqs else None,
            "seq_max": seqs[-1] if seqs else None,
            "seqs": seqs,
            "exec_counts": {str(seq): count for seq, count in counts.items()},
            "handler_executions_total": sum(counts.values()),
            "duplicate_deliveries_suppressed": self.duplicate_count,
            "transport_deliveries_total": self.delivery_count,
            "deliveries_by_broker": self.delivery_broker_counts(),
            "replicas_seen": sorted(self.delivery_replicas()),
        }


def contiguous_window(seqs: Iterable[int], start: int, end: int) -> set[int]:
    """Return the expected exact window ``[start, end]`` as a set."""
    return set(range(start, end + 1))
