"""One PostgreSQL authority (old or new side) with SQLAlchemy/psycopg3."""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

import sqlalchemy as sa
from sqlalchemy import create_engine, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Engine

from . import models as M
from .identity import Side

log = logging.getLogger("ledger.backend")

MISSING_PREPARED_SQLSTATE = "42704"  # undefined_object: gid does not exist


class PreparedResolutionError(RuntimeError):
    pass


class LedgerBackend:
    """Wrapper around a SQLAlchemy engine for one of the two PG backends."""

    def __init__(
        self,
        side: Side | str,
        url: str,
        *,
        pool_size: int = 6,
        max_overflow: int = 10,
        pool_recycle: int = 300,
    ) -> None:
        self.side = Side(side) if not isinstance(side, Side) else side
        self.url = url
        self.engine: Engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_recycle=pool_recycle,
            future=True,
        )

    @classmethod
    def from_env(cls, side: Side | str, *, host: Optional[str] = None,
                 port: Optional[int] = None) -> "LedgerBackend":
        side_enum = Side(side)
        key = side_enum.value.upper()
        host = host or os.environ[f"LAB_{key}_HOST"]
        port = port or int(os.environ.get(f"LAB_{key}_PORT", "5432"))
        user = os.environ.get("LAB_USER", "lab")
        password = os.environ.get("LAB_PASSWORD", "lab")
        db = os.environ.get("LAB_DB", "lab")
        url = f"postgresql+psycopg://{user}:{password}@{host}:{port}/{db}"
        return cls(side_enum, url)

    def ensure_schema(self) -> None:
        M.ensure_schema(self.engine)

    def dispose(self) -> None:
        self.engine.dispose()

    # ------------------------------------------------------------------ journal

    def upsert_journal(
        self,
        *,
        batch_id: str,
        gid: str,
        digest: str,
        payload_json: str,
        phase: str,
        owner: str,
        local_no: Optional[int] = None,
        decision: Optional[str] = None,
    ) -> None:
        stmt = pg_insert(M.batch_journal).values(
            batch_id=batch_id,
            side=self.side.value,
            gid=gid,
            local_no=local_no,
            digest=digest,
            payload_json=payload_json,
            phase=phase,
            decision=decision,
            owner=owner,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["batch_id", "side"],
            set_={
                "gid": stmt.excluded.gid,
                "local_no": stmt.excluded.local_no,
                "digest": stmt.excluded.digest,
                "payload_json": stmt.excluded.payload_json,
                "phase": stmt.excluded.phase,
                "decision": stmt.excluded.decision,
                "owner": stmt.excluded.owner,
                "updated_at": sa.func.now(),
            },
        )
        with self.engine.begin() as conn:
            conn.execute(stmt)

    def update_decision(self, batch_id: str, decision: str, phase: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE ledger.batch_journal "
                    "SET decision = :decision, phase = :phase, "
                    "updated_at = now() "
                    "WHERE batch_id = :batch_id AND side = :side"
                ),
                {"decision": decision, "phase": phase, "batch_id": batch_id,
                 "side": self.side.value},
            )

    def list_journal(self) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT batch_id, side, gid, local_no, digest, "
                    "payload_json, phase, decision, owner, updated_at "
                    "FROM ledger.batch_journal ORDER BY batch_id"
                )
            ).mappings().all()
        return [dict(r) for r in rows]

    def journal_gid_map(self) -> dict[str, dict[str, Any]]:
        return {row["gid"]: row for row in self.list_journal()}

    # ----------------------------------------------------------- prepared xacts

    def list_prepared(self) -> list[dict[str, Any]]:
        """Snapshot of ``pg_prepared_xacts`` on this backend."""

        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT gid, prepared::text AS prepared_at, "
                    "owner, database AS db_name, transaction AS xid "
                    "FROM pg_prepared_xacts ORDER BY prepared"
                )
            ).mappings().all()
        return [dict(r) for r in rows]

    def prepared_gids(self) -> list[str]:
        return [row["gid"] for row in self.list_prepared()]

    def resolve_prepared(self, gid: str, *, commit: bool) -> str:
        """Resolve a prepared xact via SQLAlchemy's two-phase recovery API.

        Returns ``"resolved"`` or ``"already_gone"`` when a prior pass (or
        the coordinator's own delayed commit) already finalized the GID.
        """

        try:
            with self.engine.connect() as conn:
                if commit:
                    conn.commit_prepared(gid, recover=True)
                else:
                    conn.rollback_prepared(gid, recover=True)
            return "resolved"
        except sa.exc.DBAPIError as exc:
            if self._is_missing_prepared(exc):
                log.info("gid %s already finalized on %s", gid, self.side.value)
                return "already_gone"
            raise

    @staticmethod
    def _is_missing_prepared(exc: sa.exc.DBAPIError) -> bool:
        orig = getattr(exc, "orig", None)
        sqlstate = getattr(orig, "sqlstate", None)
        if sqlstate == MISSING_PREPARED_SQLSTATE:
            return True
        text_value = str(orig or exc).lower()
        return "prepared transaction with identifier" in text_value and (
            "does not exist" in text_value or "no such" in text_value
        )

    def record_event(
        self,
        action: str,
        *,
        batch_id: Optional[str] = None,
        gid: Optional[str] = None,
        detail: Optional[str] = None,
    ) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                M.recovery_event.insert().values(
                    batch_id=batch_id,
                    side=self.side.value,
                    gid=gid,
                    action=action,
                    detail=detail,
                )
            )

    # -------------------------------------------------------------- business read

    def insert_flows(self, conn: sa.Connection, batch_id: str,
                     digest: str, flows: SequenceLike) -> None:

        flow_rows = [
            {
                "flow_id": flow.flow_id,
                "batch_id": batch_id,
                "side": self.side.value,
                "account": flow.account,
                "amount": int(flow.amount),
                "seq": int(flow.seq),
                "digest": digest,
            }
            for flow in flows
        ]
        conn.execute(M.settlement_flow.insert(), flow_rows)

        # Aggregate the batch delta per account and acquire account row locks
        # in one global lexicographic order.  Concurrent batches across the
        # writer containers touch the same hot accounts; without a canonical
        # order their upserts can form an AB-BA lock cycle and PostgreSQL kills
        # a deadlock victim.  Same-order locking turns contention into waiting
        # rather than deadlock.
        deltas: dict[str, int] = {}
        for flow in flows:
            deltas[flow.account] = deltas.get(flow.account, 0) + int(flow.amount)
        for account in sorted(deltas):
            delta = deltas[account]
            stmt = pg_insert(M.account_balance).values(
                account=account, balance=delta
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["account"],
                set_={
                    "balance": M.account_balance.c.balance
                    + stmt.excluded.balance,
                    "updated_at": sa.func.now(),
                },
            )
            conn.execute(stmt)

    def fetch_flows(self, batch_id: str) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT flow_id, batch_id, side, account, amount, seq, digest "
                    "FROM ledger.settlement_flow WHERE batch_id = :b "
                    "ORDER BY seq"
                ),
                {"b": batch_id},
            ).mappings().all()
        return [dict(r) for r in rows]

    def flow_count(self, batch_id: str) -> int:
        with self.engine.connect() as conn:
            return int(
                conn.execute(
                    text(
                        "SELECT count(*) FROM ledger.settlement_flow "
                        "WHERE batch_id = :b"
                    ),
                    {"b": batch_id},
                ).scalar()
            )

    def all_balances(self) -> dict[str, int]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text("SELECT account, balance FROM ledger.account_balance ORDER BY account")
            ).all()
        return {account: int(balance) for account, balance in rows}

    def flow_sum_by_account(self) -> dict[str, int]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT account, COALESCE(sum(amount), 0) AS total "
                    "FROM ledger.settlement_flow GROUP BY account ORDER BY account"
                )
            ).all()
        return {account: int(total) for account, total in rows}

    def total_flow_rows(self) -> int:
        with self.engine.connect() as conn:
            return int(
                conn.execute(text("SELECT count(*) FROM ledger.settlement_flow")).scalar()
            )

    # ------------------------------------------------------------------- faults

    def terminate_backend_pid(self, pid: int) -> bool:
        with self.engine.begin() as conn:
            return bool(
                conn.execute(
                    text("SELECT pg_terminate_backend(:pid)"), {"pid": pid}
                ).scalar()
            )


SequenceLike = Any
