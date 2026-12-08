"""Durable per-database receipts and independent SQLite mode probes.

A receipt is the only authoritative "this database is now in WAL" token the
maintenance batch emits.  It is written atomically (temp file + fsync +
``os.replace`` + directory fsync) so a process killed at any point either
leaves the previous receipt intact or a complete new one.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

RECEIPT_SCHEMA = "field-wal-receipt/1"
EVENT_LOG_NAME = "events.jsonl"
RECEIPT_DIRNAME = "receipts"

STATE_PLANNED = "planned"
STATE_SWITCHING = "switching"
STATE_CONFIRMED = "confirmed"
STATE_BUSY = "busy"
STATE_FAILED = "failed"

OUTCOME_SWITCHED = "switched"
OUTCOME_RECONCILED = "reconciled"
OUTCOME_ALREADY_CONFIRMED = "already_confirmed"
OUTCOME_BUSY = "busy"
OUTCOME_FAILED = "failed"


def now_iso() -> str:
    """Local wall-clock timestamp with millisecond precision and offset."""
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def new_receipt_id() -> str:
    return "rcpt-" + uuid.uuid4().hex[:16]


def fsync_directory(path: Path) -> None:
    """Fsync a directory so a rename/create is durable across a crash."""
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically and fsync the file and its parent directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
    with open(tmp_path, "w", encoding="utf-8") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)
    fsync_directory(path.parent)


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def change_id_for(db_path: str | Path) -> str:
    """Deterministic idempotency key for the WAL switch of one database."""
    return f"wal-switch-v1:{Path(db_path).resolve()}"


def probe_journal_mode(
    db_path: str | Path, busy_timeout_ms: int = 2000
) -> dict[str, Any]:
    """Read the *real* journal mode through a brand-new connection.

    ``PRAGMA journal_mode`` (no argument) reports the persisted mode.  The
    SQLite header bytes 18/19 are the file-format read/write versions
    (1 = legacy rollback journal, 2 = WAL); they give an on-disk cross-check
    that does not depend on the pragma round-trip.
    """
    path = Path(db_path)
    result: dict[str, Any] = {
        "path": str(path.resolve()),
        "exists": path.exists(),
        "sqlite_version": sqlite3.sqlite_version,
    }
    if not path.exists():
        result.update(ok=False, journal_mode=None, header_read_version=None,
                      header_write_version=None,
                      error="database file does not exist")
        return result

    with open(path, "rb") as handle:
        header = handle.read(20)
    result["header_read_version"] = header[19] if len(header) >= 20 else None
    result["header_write_version"] = header[18] if len(header) >= 20 else None
    result["wal_file_exists"] = path.with_name(path.name + "-wal").exists()
    result["shm_file_exists"] = path.with_name(path.name + "-shm").exists()

    connection = sqlite3.connect(str(path), timeout=max(0.0, busy_timeout_ms / 1000.0))
    try:
        connection.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        mode_row = connection.execute("PRAGMA journal_mode").fetchone()
        mode = mode_row[0] if mode_row else None
        result["journal_mode"] = mode
        result["ok"] = (
            mode == "wal"
            and result["header_read_version"] == 2
            and result["header_write_version"] == 2
        )
        return result
    except sqlite3.Error as exc:  # pragma/lock failure on the probe itself
        result["journal_mode"] = None
        result["ok"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    finally:
        connection.close()


class ReceiptStore:
    """Per-database receipt files plus an append-only audit event log."""

    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.receipt_dir = self.state_dir / RECEIPT_DIRNAME
        self.receipt_dir.mkdir(parents=True, exist_ok=True)
        self.event_path = self.state_dir / EVENT_LOG_NAME

    def receipt_path(self, db_id: str) -> Path:
        if not db_id or "/" in db_id or db_id in {".", ".."}:
            raise ValueError(f"invalid database id: {db_id!r}")
        return self.receipt_dir / f"{db_id}.json"

    def load_receipt(self, db_id: str) -> dict[str, Any] | None:
        return read_json(self.receipt_path(db_id))

    def save_receipt(self, receipt: dict[str, Any]) -> None:
        receipt["updated_at"] = now_iso()
        atomic_write_json(self.receipt_path(receipt["db_id"]), receipt)

    def all_receipts(self) -> dict[str, dict[str, Any]]:
        receipts: dict[str, dict[str, Any]] = {}
        for path in sorted(self.receipt_dir.glob("*.json")):
            payload = read_json(path)
            if payload and "db_id" in payload:
                receipts[payload["db_id"]] = payload
        return receipts

    def append_event(self, event: dict[str, Any]) -> None:
        record = {"ts": now_iso(), "pid": os.getpid(), **event}
        with open(self.event_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def read_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        if not self.event_path.exists():
            return events
        with open(self.event_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return events
