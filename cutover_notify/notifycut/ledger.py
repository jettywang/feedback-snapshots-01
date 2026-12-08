"""Durable notification ledger owned by the independent consumer.

SQLite with ``event_id`` as the primary key gives exactly-once recording even
when the queue and the outbox scan both deliver the same committed event.
The drill opens the same file read-mostly for the final reconciliation.
"""
import math
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS notifications (
    event_id              TEXT PRIMARY KEY,
    run_id                TEXT NOT NULL,
    credential            TEXT NOT NULL,
    alias                 TEXT NOT NULL,
    kind                  TEXT,
    phase                 TEXT,
    source                TEXT NOT NULL,
    committed_ts          REAL,
    delivered_ts          REAL NOT NULL,
    latency_ms            REAL
);
CREATE INDEX IF NOT EXISTS idx_notif_credential ON notifications(credential);
CREATE INDEX IF NOT EXISTS idx_notif_run_phase ON notifications(run_id, phase);
"""


class NotificationLedger:
    def __init__(self, path):
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        # WAL + NORMAL keeps per-message inserts cheap (no fsync per commit)
        # while remaining durable enough for the drill; the outbox tables in
        # PostgreSQL are the system of record regardless.
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def known_event_ids(self):
        rows = self.conn.execute("SELECT event_id FROM notifications").fetchall()
        return {row["event_id"] for row in rows}

    def add(self, *, event_id, run_id, credential, alias, kind, phase, source,
            committed_ts):
        delivered_ts = time.time()
        latency_ms = (
            (delivered_ts - committed_ts) * 1000.0 if committed_ts else None
        )
        with self.lock:
            cursor = self.conn.execute(
                """
                INSERT OR IGNORE INTO notifications
                  (event_id, run_id, credential, alias, kind, phase, source,
                   committed_ts, delivered_ts, latency_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (str(event_id), run_id, credential, alias, kind, phase, source,
                 committed_ts, delivered_ts, latency_ms),
            )
            self.conn.commit()
            return cursor.rowcount == 1

    def rows(self, run_id=None):
        if run_id is None:
            cur = self.conn.execute("SELECT * FROM notifications ORDER BY delivered_ts")
        else:
            cur = self.conn.execute(
                "SELECT * FROM notifications WHERE run_id=? ORDER BY delivered_ts",
                (run_id,),
            )
        return [dict(row) for row in cur.fetchall()]

    def count_phase(self, run_id, phase):
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM notifications WHERE run_id=? AND phase=?",
            (run_id, phase),
        ).fetchone()
        return row["n"]

    def close(self):
        with self.lock:
            self.conn.close()


def percentile(samples, percent):
    if not samples:
        return None
    values = sorted(samples)
    if len(values) == 1:
        return float(values[0])
    position = (len(values) - 1) * (percent / 100.0)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(values[lower])
    fraction = position - lower
    return float(values[lower] + (values[upper] - values[lower]) * fraction)


def latency_summary(samples_ms):
    if not samples_ms:
        return {"count": 0}
    return {
        "count": len(samples_ms),
        "min_ms": round(min(samples_ms), 3),
        "p50_ms": round(percentile(samples_ms, 50), 3),
        "p95_ms": round(percentile(samples_ms, 95), 3),
        "p99_ms": round(percentile(samples_ms, 99), 3),
        "max_ms": round(max(samples_ms), 3),
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 3),
    }
