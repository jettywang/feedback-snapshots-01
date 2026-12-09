"""Schema for the attachment credential registry, migration ledger and gate.

The same schema is created independently in BOTH PostgreSQL clusters.  Each
cluster's ``lo_attachments.oid`` is the *local* large-object handle of that
cluster only; OID numbers are never copied across clusters as identifiers.
"""

from __future__ import annotations

import psycopg

SCHEMA_VERSION = 1

DDL_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS lo_attachments (
        credential      text PRIMARY KEY,
        content_sha256  char(64) NOT NULL,
        content_len     bigint NOT NULL CHECK (content_len >= 0),
        oid             oid NOT NULL,
        cluster         text NOT NULL CHECK (cluster IN ('old', 'new')),
        state           text NOT NULL DEFAULT 'complete'
                        CHECK (state = 'complete'),
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_at      timestamptz NOT NULL DEFAULT now()
    )
    """,
    "CREATE INDEX IF NOT EXISTS lo_attachments_oid_idx ON lo_attachments (oid)",
    """
    CREATE TABLE IF NOT EXISTS lo_upload_sessions (
        upload_id       text PRIMARY KEY,
        credential      text NOT NULL,
        oid             oid,
        chunks          bigint NOT NULL DEFAULT 0,
        bytes_written   bigint NOT NULL DEFAULT 0,
        state           text NOT NULL CHECK (state IN ('uploading', 'complete', 'cancelled')),
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_at      timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS lo_migration_map (
        credential      text PRIMARY KEY,
        old_oid         oid NOT NULL,
        new_oid         oid NOT NULL,
        content_sha256  char(64) NOT NULL,
        content_len     bigint NOT NULL,
        status          text NOT NULL DEFAULT 'copied'
                        CHECK (status IN ('copied', 'verified', 'failed')),
        migrated_at     timestamptz NOT NULL DEFAULT now(),
        verified_at     timestamptz
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS lo_cutover_gate (
        id          smallint PRIMARY KEY CHECK (id = 1),
        authority   text NOT NULL CHECK (authority IN ('old', 'new')),
        epoch       bigint NOT NULL CHECK (epoch >= 0),
        updated_at  timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    INSERT INTO lo_cutover_gate (id, authority, epoch)
    VALUES (1, 'old', 0)
    ON CONFLICT (id) DO NOTHING
    """,
)


def ensure_schema(conn: psycopg.Connection) -> None:
    """Create all tables and the initial gate row on ``conn``."""
    for statement in DDL_STATEMENTS:
        conn.execute(statement)
    conn.commit()
