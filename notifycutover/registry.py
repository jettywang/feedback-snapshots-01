"""Durable-feeling revocation set and idempotent send ledger.

The lab exercise has no database profile for this question, so the authoritative
state lives in-process for the single service peer and is journaled to the shared
run directory. The interfaces are small enough to back with PostgreSQL or a
RabbitMQ-backed store in a real deployment without changing the runner.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set

from .model import OUTCOME_SENT, SendRecord


class RevocationRegistry:
    """Thread-safe set of revoked notification ids with an append-only journal."""

    def __init__(self, journal: Optional[Path] = None):
        self._ids: Set[str] = set()
        self._records: Dict[str, dict] = {}
        self._lock = threading.RLock()
        self._journal = journal
        if journal is not None:
            journal.parent.mkdir(parents=True, exist_ok=True)

    def revoke(self, nid: str, *, reason: str = '', at_mono: Optional[float] = None,
               at_wall: Optional[float] = None) -> dict:
        with self._lock:
            record = {
                'nid': nid,
                'reason': reason,
                'at_mono': time.monotonic() if at_mono is None else at_mono,
                'at_wall': time.time() if at_wall is None else at_wall,
            }
            if nid not in self._ids:
                self._ids.add(nid)
                self._records[nid] = record
                if self._journal is not None:
                    with self._journal.open('a', encoding='utf-8') as fh:
                        fh.write(__import__('json').dumps(record, ensure_ascii=False) + '\n')
            return dict(self._records[nid])

    def is_revoked(self, nid: str) -> bool:
        with self._lock:
            return nid in self._ids

    def ids(self) -> Set[str]:
        with self._lock:
            return set(self._ids)

    def records(self) -> List[dict]:
        with self._lock:
            return [dict(v) for v in self._records.values()]


class DeliveryLedger:
    """Exactly-once effect ledger keyed by notification id.

    RabbitMQ redelivery (dead-letter replay, consumer reconnect, migration
    overlap) can present the same notification more than once. Only the first
    committed send produces a terminal record; later presentations are counted
    as suppressed duplicates and still acknowledged.
    """

    def __init__(self) -> None:
        self._sent: Dict[str, SendRecord] = {}
        self._suppressed: Dict[str, int] = {}
        self._lock = threading.RLock()

    def committed(self, nid: str) -> Optional[SendRecord]:
        with self._lock:
            return self._sent.get(nid)

    def commit(self, record: SendRecord) -> bool:
        """Commit a send. Return True for the first commit, False for a duplicate."""
        with self._lock:
            existing = self._sent.get(record.nid)
            if existing is not None:
                self._suppressed[record.nid] = self._suppressed.get(record.nid, 0) + 1
                existing.duplicate_suppressed += 1
                return False
            record.outcome = OUTCOME_SENT
            self._sent[record.nid] = record
            self._suppressed.setdefault(record.nid, 0)
            return True

    def suppress(self, nid: str) -> int:
        with self._lock:
            self._suppressed[nid] = self._suppressed.get(nid, 0) + 1
            return self._suppressed[nid]

    def records(self) -> List[SendRecord]:
        with self._lock:
            return [r for r in self._sent.values()]

    def suppressed_count(self, nid: str) -> int:
        with self._lock:
            return self._suppressed.get(nid, 0)
