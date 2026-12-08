"""Durable shared ledger: slot fence, execution records and manual results.

All drill roles (two Beats, two workers, writers, orchestrator) run as
independent processes in the same Linux fixture and open the same SQLite
database (WAL mode, busy timeout).  The atomic
``INSERT ... ON CONFLICT DO NOTHING`` claim is the cross-instance fencing
point that guarantees one Celery execution id per scheduled slot even when
two Beats with hundreds of ms clock skew race the handover boundary.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    role TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS beat_heartbeats (
    profile TEXT PRIMARY KEY,
    pid INTEGER,
    ts_ms INTEGER,
    offset_ms INTEGER,
    last_key TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS slots (
    slot_key TEXT PRIMARY KEY,
    group_name TEXT NOT NULL,
    grid_index INTEGER NOT NULL,
    scheduled_at_ms INTEGER NOT NULL,
    phase TEXT NOT NULL,
    cadence TEXT NOT NULL,
    profiles TEXT NOT NULL DEFAULT '',
    claim_owner TEXT,
    clock_offset_ms INTEGER,
    task_id TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending',
    claimed_at_ms INTEGER,
    dispatch_attempt_ms INTEGER,
    dispatched_at_ms INTEGER,
    finished_at_ms INTEGER,
    latency_attempt_ms INTEGER,
    latency_exec_ms INTEGER,
    detail TEXT DEFAULT '',
    error TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS executions (
    task_id TEXT PRIMARY KEY,
    slot_key TEXT UNIQUE,
    group_name TEXT,
    worker_node TEXT,
    pid INTEGER,
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    latency_exec_ms INTEGER,
    status TEXT,
    result TEXT
);
CREATE TABLE IF NOT EXISTS task_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT,
    slot_key TEXT,
    worker_node TEXT,
    pid INTEGER,
    started_at_ms INTEGER
);
CREATE TABLE IF NOT EXISTS manual_tasks (
    task_id TEXT PRIMARY KEY,
    seq INTEGER,
    role TEXT,
    route TEXT,
    kind TEXT,
    submitted_at_ms INTEGER,
    status TEXT NOT NULL DEFAULT 'submitted',
    result TEXT DEFAULT '',
    finished_at_ms INTEGER,
    latency_ms INTEGER,
    attempts INTEGER DEFAULT 0,
    error TEXT DEFAULT ''
);
"""


class Ledger:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path or config.ledger_path())
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=15.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=15000")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    # ---- event / heartbeat -------------------------------------------------
    def event(self, event: str, role: str = "", detail: str = "") -> None:
        # Call sites use the natural order event-name, actor-role, detail.
        self.conn.execute(
            "INSERT INTO events(ts_ms, role, event, detail) VALUES(?,?,?,?)",
            (config.now_ms(), role, event, detail),
        )
        self.conn.commit()

    def heartbeat(self, profile: str, pid: int, ts_ms: int,
                  offset_ms: int, last_key: str = "") -> None:
        self.conn.execute((
            "INSERT INTO beat_heartbeats(profile,pid,ts_ms,offset_ms,last_key) "
            "VALUES(?,?,?,?,?) ON CONFLICT(profile) DO UPDATE SET "
            "pid=excluded.pid, ts_ms=excluded.ts_ms, "
            "offset_ms=excluded.offset_ms, last_key=excluded.last_key"),
            (profile, pid, ts_ms, offset_ms, last_key),
        )
        self.conn.commit()

    def heartbeat_age_ms(self, profile: str) -> int | None:
        row = self.conn.execute(
            "SELECT ts_ms FROM beat_heartbeats WHERE profile=?", (profile,)
        ).fetchone()
        return None if row is None else config.now_ms() - int(row["ts_ms"])

    # ---- slot fence ---------------------------------------------------------
    def claim_slot(self, *, slot_key: str, group: str, grid_index: int,
                   scheduled_at_ms: int, phase: str, cadence: str,
                   profiles: list[str], owner: str,
                   offset_ms: int) -> dict[str, Any]:
        """Atomically claim a slot. Returns ``{'won': bool, 'task_id': str}``."""
        task_id = f"drill-{uuid.uuid4().hex}"
        cur = self.conn.execute(
            "INSERT INTO slots(slot_key,group_name,grid_index,scheduled_at_ms,"
            "phase,cadence,profiles,claim_owner,clock_offset_ms,task_id,status,"
            "claimed_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,'claimed',?) "
            "ON CONFLICT(slot_key) DO NOTHING",
            (slot_key, group, grid_index, scheduled_at_ms, phase, cadence,
             ",".join(profiles), owner, offset_ms, task_id, config.now_ms()),
        )
        self.conn.commit()
        if cur.rowcount == 1:
            return {"won": True, "task_id": task_id}
        row = self.conn.execute(
            "SELECT task_id FROM slots WHERE slot_key=?", (slot_key,)
        ).fetchone()
        return {"won": False, "task_id": row["task_id"] if row else None}

    def mark_dispatched(self, slot_key: str, task_id: str,
                        attempt_ms: int, dispatched_ms: int) -> None:
        row = self.conn.execute(
            "SELECT scheduled_at_ms FROM slots WHERE slot_key=?", (slot_key,)
        ).fetchone()
        latency = attempt_ms - int(row["scheduled_at_ms"]) if row else None
        self.conn.execute(
            "UPDATE slots SET status='dispatched', dispatch_attempt_ms=?, "
            "dispatched_at_ms=?, latency_attempt_ms=? WHERE slot_key=?",
            (attempt_ms, dispatched_ms, latency, slot_key),
        )
        self.conn.commit()

    def mark_claim_error(self, slot_key: str, error: str) -> None:
        self.conn.execute(
            "UPDATE slots SET status='error', error=? WHERE slot_key=?",
            (error[:500], slot_key),
        )
        self.conn.commit()

    def stale_claims(self, max_age_ms: int = 8000) -> list[sqlite3.Row]:
        cutoff = config.now_ms() - max_age_ms
        return list(self.conn.execute(
            "SELECT * FROM slots WHERE status='claimed' AND claimed_at_ms < ?",
            (cutoff,),
        ).fetchall())

    def complete_slot(self, *, slot_key: str, task_id: str, worker_node: str,
                     pid: int, started_ms: int, finished_ms: int,
                     scheduled_at_ms: int, result: dict) -> None:
        latency_exec = started_ms - int(scheduled_at_ms)
        self.conn.execute(
            "INSERT INTO task_runs(task_id,slot_key,worker_node,pid,started_at_ms)"
            " VALUES(?,?,?,?,?)",
            (task_id, slot_key, worker_node, pid, started_ms),
        )
        self.conn.execute(
            "INSERT INTO executions(task_id,slot_key,group_name,worker_node,pid,"
            "started_at_ms,finished_at_ms,latency_exec_ms,status,result) "
            "VALUES(?,?,?,?,?,?,?,?, 'ok', ?) "
            "ON CONFLICT(task_id) DO UPDATE SET finished_at_ms=excluded.finished_at_ms,"
            "latency_exec_ms=excluded.latency_exec_ms,status='ok',result=excluded.result",
            (task_id, slot_key, result.get("group"), worker_node, pid,
             started_ms, finished_ms, latency_exec, json.dumps(result, ensure_ascii=False)),
        )
        self.conn.execute(
            "UPDATE slots SET status='done', finished_at_ms=?, latency_exec_ms=?, "
            "detail=? WHERE slot_key=?",
            (finished_ms, latency_exec, json.dumps(result, ensure_ascii=False), slot_key),
        )
        self.conn.commit()

    def record_slot_error(self, *, slot_key: str, task_id: str, error: str) -> None:
        self.conn.execute(
            "UPDATE slots SET status='error', error=? WHERE slot_key=?",
            (error[:500], slot_key),
        )
        self.conn.commit()

    # ---- manual tasks -------------------------------------------------------
    def insert_manual(self, *, task_id: str, seq: int, role: str, route: str,
                      kind: str, submitted_ms: int) -> None:
        self.conn.execute(
            "INSERT INTO manual_tasks(task_id,seq,role,route,kind,"
            "submitted_at_ms,status) VALUES(?,?,?,?,?,?,'submitted')",
            (task_id, seq, role, route, kind, submitted_ms),
        )
        self.conn.commit()

    def complete_manual(self, task_id: str, finished_ms: int,
                         result: dict) -> None:
        row = self.conn.execute(
            "SELECT submitted_at_ms FROM manual_tasks WHERE task_id=?",
            (task_id,),
        ).fetchone()
        latency = finished_ms - int(row["submitted_at_ms"]) if row else None
        self.conn.execute(
            "UPDATE manual_tasks SET status='done', result=?, finished_at_ms=?, "
            "latency_ms=? WHERE task_id=?",
            (json.dumps(result, ensure_ascii=False), finished_ms, latency, task_id),
        )
        self.conn.commit()

    def fail_manual(self, task_id: str, error: str) -> None:
        self.conn.execute(
            "UPDATE manual_tasks SET status='error', error=? WHERE task_id=?",
            (error[:500], task_id),
        )
        self.conn.commit()

    def get_manual(self, task_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM manual_tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        return dict(row) if row else None

    # ---- reads for verification / reporting --------------------------------
    def all_slots(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM slots ORDER BY scheduled_at_ms, group_name").fetchall()]

    def all_manual(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM manual_tasks ORDER BY submitted_at_ms").fetchall()]

    def task_run_count(self, slot_key: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) c FROM task_runs WHERE slot_key=?", (slot_key,)
        ).fetchone()
        return int(row["c"])

    def events(self, role: str | None = None) -> list[dict]:
        if role:
            rows = self.conn.execute(
                "SELECT * FROM events WHERE role=? ORDER BY id", (role,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM events ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def counts(self) -> dict[str, Any]:
        slot_status = {r["status"]: r["c"] for r in self.conn.execute(
            "SELECT status, COUNT(*) c FROM slots GROUP BY status")}
        manual_status = {r["status"]: r["c"] for r in self.conn.execute(
            "SELECT status, COUNT(*) c FROM manual_tasks GROUP BY status")}
        return {"slots": slot_status, "manual": manual_status}
