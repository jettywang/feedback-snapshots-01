"""Shared helpers for the read-only review-copy archive drill.

Only the Python standard library is used so the drill is fully self
contained and repeatable on any machine with Python 3.10+.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = 1


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def q(ident: str) -> str:
    """Quote a SQL identifier (table / column name)."""
    return '"' + ident.replace('"', '""') + '"'


def connect_rw(path: str) -> sqlite3.Connection:
    # isolation_level=None -> explicit transaction control (manual BEGIN),
    # which the per-table copy/rollback logic relies on.
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def connect_ro(path: str) -> sqlite3.Connection:
    """Open a database strictly read-only via a file: URI."""
    uri = "file:" + path + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def base_tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()
    return [row[0] for row in rows]


def columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [row[1] for row in conn.execute(f"PRAGMA table_info({q(table)})")]


def _declared_primary_key(conn: sqlite3.Connection, table: str) -> list[str]:
    info = conn.execute(f"PRAGMA table_info({q(table)})").fetchall()
    pk_cols = [(row[5], row[1]) for row in info if row[5] > 0]
    return [name for _, name in sorted(pk_cols)]


def _unique_indexes(conn: sqlite3.Connection, table: str) -> list[list[str]]:
    candidates: list[list[str]] = []
    for idx in conn.execute(f"PRAGMA index_list({q(table)})").fetchall():
        # idx columns: seq, name, unique, origin, partial
        if not idx[2] or idx[4]:  # not unique, or partial index
            continue
        if idx[3] == "pk":  # primary key handled separately
            continue
        info = conn.execute(f"PRAGMA index_info({q(idx[1])})").fetchall()
        candidates.append([col[2] for col in sorted(info, key=lambda r: r[0])])
    candidates.sort(key=lambda cols: (len(cols), cols))
    return candidates


def _key_is_unambiguous(
    conn: sqlite3.Connection, table: str, key_cols: list[str]
) -> bool:
    """A usable key must be non-NULL and unique over the actual data."""
    col_list = ", ".join(q(col) for col in key_cols)
    null_clause = " OR ".join(f"{q(col)} IS NULL" for col in key_cols)
    if conn.execute(
        f"SELECT 1 FROM {q(table)} WHERE {null_clause} LIMIT 1"
    ).fetchone():
        return False
    dupes = conn.execute(
        f"SELECT 1 FROM {q(table)} GROUP BY {col_list} HAVING COUNT(*) > 1 LIMIT 1"
    ).fetchone()
    return dupes is None


def find_confirmed_key(
    conn: sqlite3.Connection, table: str
) -> tuple[list[str], str] | None:
    """Return (key columns, source) for a confirmable key, else None.

    Only keys backed by a declared PRIMARY KEY or UNIQUE constraint are
    accepted. Row order / rowid / copy row numbers are never treated as
    keys, and a candidate is rejected if the live data contains NULLs or
    duplicates on the key columns.
    """
    pk = _declared_primary_key(conn, table)
    if pk and _key_is_unambiguous(conn, table, pk):
        return pk, "PRIMARY KEY"
    for unique_cols in _unique_indexes(conn, table):
        if _key_is_unambiguous(conn, table, unique_cols):
            return unique_cols, "UNIQUE constraint"
    return None


def row_hash(row: dict[str, Any]) -> str:
    """Deterministic content hash of a row, independent of row order."""
    normalised: dict[str, Any] = {}
    for col, value in sorted(row.items()):
        if isinstance(value, bytes):
            value = {"__blob_hex__": value.hex()}
        normalised[col] = value
    payload = json.dumps(
        normalised, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
