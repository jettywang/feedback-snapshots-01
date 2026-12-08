"""SQLAlchemy Core schema and canonical payload serialization.

Both PostgreSQL backends own an identical ``ledger`` schema.  Business
settlement rows and account balance updates are written inside the local
two-phase transaction that is prepared, while the coordination journal's
phase/decision records are committed in independent short transactions so the
coordinator's durable decision survives a process crash between prepare and
commit.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Sequence

from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Index,
    Integer,
    MetaData,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.engine import Engine

SCHEMA = "ledger"

metadata = MetaData(schema=SCHEMA)

settlement_flow = metadata.tables  # type: ignore[assignment]
# Define tables explicitly (Core Table objects).
from sqlalchemy import Table  # noqa: E402

settlement_flow = Table(
    "settlement_flow",
    metadata,
    Column("flow_id", String(64), primary_key=True),
    Column("batch_id", String(64), nullable=False),
    Column("side", String(8), nullable=False),
    Column("account", String(32), nullable=False),
    Column("amount", BigInteger, nullable=False),
    Column("seq", Integer, nullable=False),
    Column("digest", String(64), nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    UniqueConstraint("batch_id", "seq", name="uq_flow_batch_seq"),
    Index("ix_flow_batch", "batch_id"),
    Index("ix_flow_account", "account"),
    schema=SCHEMA,
)

account_balance = Table(
    "account_balance",
    metadata,
    Column("account", String(32), primary_key=True),
    Column("balance", BigInteger, nullable=False, server_default=text("0")),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(),
           onupdate=func.now()),
    schema=SCHEMA,
)

batch_journal = Table(
    "batch_journal",
    metadata,
    Column("batch_id", String(64), primary_key=True),
    Column("side", String(8), primary_key=True),
    Column("gid", String(128), nullable=False),
    Column("local_no", BigInteger),
    Column("digest", String(64), nullable=False),
    Column("payload_json", String, nullable=False),
    Column("phase", String(16), nullable=False),
    Column("decision", String(8), nullable=True),
    Column("owner", String(128), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now()),
    UniqueConstraint("gid", name="uq_journal_gid"),
    Index("ix_journal_phase", "phase"),
    schema=SCHEMA,
)

recovery_event = Table(
    "recovery_event",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("batch_id", String(64)),
    Column("side", String(8)),
    Column("gid", String(128)),
    Column("action", String(32), nullable=False),
    Column("detail", String),
    Column("created_at", DateTime(timezone=True), server_default=func.now()),
    Index("ix_event_batch", "batch_id"),
    schema=SCHEMA,
)


@dataclass(frozen=True)
class Flow:
    """One settlement line inside a batch."""

    flow_id: str
    account: str
    amount: int
    seq: int


def canonical_payload(flows: Sequence[Flow]) -> str:
    """Deterministic JSON representation of a batch's settlement lines."""

    ordered = sorted(flows, key=lambda f: f.seq)
    return json.dumps(
        [
            {
                "flow_id": f.flow_id,
                "account": f.account,
                "amount": int(f.amount),
                "seq": int(f.seq),
            }
            for f in ordered
        ],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def payload_digest(payload_json: str) -> str:
    return hashlib.sha256(payload_json.encode("utf-8")).hexdigest()


def ensure_schema(engine: Engine) -> None:
    """Create the ``ledger`` schema and all tables if missing (idempotent)."""

    with engine.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))
    metadata.create_all(engine, tables=[settlement_flow, account_balance,
                                        batch_journal, recovery_event])
