"""Build the SOURCE database for the archive drill in a temporary library.

The source keeps its real constraints (composite PRIMARY KEYs). A separate
history table deliberately has no confirmable key at all.
"""

from __future__ import annotations

import argparse
import os

from common import connect_rw

SCHEMA = """
CREATE TABLE case_event (
    case_id    TEXT NOT NULL,
    event_seq  INTEGER NOT NULL,
    event_time TEXT NOT NULL,
    officer    TEXT NOT NULL,
    display_note TEXT NOT NULL,
    PRIMARY KEY (case_id, event_seq)
);

CREATE TABLE legacy_log (
    logged_at  TEXT NOT NULL,
    system     TEXT NOT NULL,
    entry_text TEXT NOT NULL
    -- deliberately no PRIMARY KEY and no UNIQUE constraint:
    -- the key cannot be confirmed, so this table is held for manual review.
);

CREATE TABLE access_grant (
    subject_id TEXT NOT NULL,
    resource   TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    scope      TEXT NOT NULL,
    PRIMARY KEY (subject_id, resource)
);
"""

CASE_EVENTS = [
    # Two rows share the EXACT same display content but are different rows
    # distinguished only by the composite key (case_id, event_seq). Their
    # insertion order (rowid) intentionally does not follow event_time, so a
    # copy ordered by display columns gets different row numbers than source.
    ("C-100", 3, "2026-12-01T08:00:00Z", "liu", "note identical"),
    ("C-100", 1, "2026-12-01T08:00:00Z", "liu", "note identical"),
    ("C-100", 2, "2026-12-01T08:30:00Z", "chen", "door forced open"),
    ("C-200", 1, "2026-12-02T10:00:00Z", "wang", "interview scheduled"),
    ("C-200", 2, "2026-12-02T10:00:00Z", "zhao", "interview scheduled"),
    ("C-200", 3, "2026-12-02T11:45:00Z", "zhao", "evidence bag sealed"),
]

LEGACY_LOG = [
    ("2026-11-20T07:00:00Z", "vms", "heartbeat ok"),
    ("2026-11-20T07:05:00Z", "vms", "heartbeat ok"),
    ("2026-11-20T07:10:00Z", "vms", "heartbeat ok"),
    ("2026-11-21T09:00:00Z", "crm", "batch import finished"),
    ("2026-11-21T09:00:00Z", "crm", "batch import finished"),
]

ACCESS_GRANTS = [
    ("u-001", "vault-a", "2026-12-03T08:00:00Z", "read"),
    ("u-002", "vault-a", "2026-12-03T08:05:00Z", "read"),
    ("u-003", "vault-b", "2026-12-03T08:10:00Z", "admin"),
    ("u-004", "vault-b", "2026-12-03T08:15:00Z", "read"),
    ("u-005", "vault-c", "2026-12-03T08:20:00Z", "read"),
]


def build(path: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    conn = connect_rw(path)
    try:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT INTO case_event "
            "(case_id, event_seq, event_time, officer, display_note) "
            "VALUES (?, ?, ?, ?, ?)",
            CASE_EVENTS,
        )
        conn.executemany(
            "INSERT INTO legacy_log (logged_at, system, entry_text) "
            "VALUES (?, ?, ?)",
            LEGACY_LOG,
        )
        conn.executemany(
            "INSERT INTO access_grant (subject_id, resource, granted_at, scope) "
            "VALUES (?, ?, ?, ?)",
            ACCESS_GRANTS,
        )
        conn.commit()
        # Prove the source constraints are alive.
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert integrity == "ok", integrity
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        assert fk == [], fk
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", help="output source database path")
    args = parser.parse_args()
    build(args.path)
    print(f"source built: {args.path}")


if __name__ == "__main__":
    main()
