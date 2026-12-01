"""Append-only structured event ledger for the diagnostic run.

Every observation from every phase is written as one JSON line to
``events.jsonl`` and kept in memory for report generation.  Records carry
``run_id`` / ``order`` / ``scenario`` / ``case_id`` / ``seq`` so that swapping
the project check order never mixes attribution between runs.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def new_run_id() -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


@dataclass
class Ledger:
    run_dir: Path
    run_id: str
    events: list[dict[str, Any]] = field(default_factory=list)
    _seq: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.run_dir = Path(self.run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.run_dir / "events.jsonl"

    def event(
        self,
        *,
        order: str,
        scenario: str,
        phase: str,
        data: dict[str, Any] | None = None,
        case_id: str | None = None,
    ) -> dict[str, Any]:
        key = case_id or f"{order}::{scenario}"
        with self._lock:
            seq = self._seq.get(key, 0) + 1
            self._seq[key] = seq
            record = {
                "run_id": self.run_id,
                "order": order,
                "scenario": scenario,
                "case_id": case_id or f"{order}--{scenario}",
                "seq": seq,
                "phase": phase,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}",
                "data": data or {},
            }
            self.events.append(record)
            with self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(record, ensure_ascii=False, sort_keys=True, default=str) + "\n"
                )
            return record

    def events_for(self, case_id: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["case_id"] == case_id]

    def write_json(self, name: str, payload: Any) -> Path:
        path = self.run_dir / name
        path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        return path
