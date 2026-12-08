"""Dual-backend settlement coordinator.

Protocol for one settlement batch across the old and new PostgreSQL
authorities:

1. ``PLANNED`` journal rows (with the globally unique batch id, the
   side-qualified GID and the payload digest) are committed independently on
   both backends *before* any prepare.  This is the attribution anchor for
   recovery even if the process is killed mid-drill.
2. Each side writes its settlement lines and balance updates inside a SQLAlchemy
   two-phase transaction and runs ``PREPARE TRANSACTION`` with a GID that is
   unique across sides and runs (``LG_<SIDE>_<batch_id>`` unless a drill
   explicitly supplies a raw local GID).
3. Only after *both* sides are prepared does the coordinator durably record
   ``decision='COMMIT'`` on both journals.  This record is the single commit
   point: recovery commits every still-prepared participant for a batch that
   has it, and rolls every participant back otherwise.
4. Each side is finalized with ``COMMIT PREPARED``; the journal moves to
   ``DONE``.

A crash after step 2 / before step 3 is the "old prepared then new link
dropped" in-doubt case -> deterministic abort.  A crash after the step-3
decision and around step 4 is the "last confirmation lost" case ->
deterministic commit with idempotent reconciliation.
"""

from __future__ import annotations

import contextlib
import itertools
import logging
from dataclasses import dataclass, field
from typing import Optional, Sequence

from sqlalchemy.engine import Connection
from sqlalchemy.engine.base import TwoPhaseTransaction

from .backend import LedgerBackend
from .identity import LocalNumberSource, RunIdentity, Side, new_batch_id, qualified_gid
from .models import Flow, canonical_payload, payload_digest

log = logging.getLogger("ledger.coordinator")

PHASE_PLANNED = "PLANNED"
PHASE_PREPARED = "PREPARED"
PHASE_DECIDED = "DECIDED"
PHASE_RECOVERED = "RECOVERED"
PHASE_DONE = "DONE"

DECISION_COMMIT = "COMMIT"
DECISION_ABORT = "ABORT"


class InDoubtBatch(RuntimeError):
    """A batch whose finalization was interrupted; recovery must resolve it."""

    def __init__(self, batch_id: str, side: Side, gid: str, cause: BaseException):
        super().__init__(
            f"batch {batch_id} in doubt on {side.value} gid={gid}: {cause}"
        )
        self.batch_id = batch_id
        self.side = side
        self.gid = gid
        self.cause = cause


@dataclass
class BatchSpec:
    batch_id: str
    run: RunIdentity
    flows: list[Flow]
    payload_json: str
    digest: str
    owner: str
    gids: dict[Side, str] = field(default_factory=dict)
    local_nos: dict[Side, Optional[int]] = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        run: RunIdentity,
        flows: Sequence[Flow],
        *,
        batch_id: Optional[str] = None,
        seq: int = 0,
        gid_overrides: Optional[dict[Side, str]] = None,
        local_no_overrides: Optional[dict[Side, int]] = None,
    ) -> "BatchSpec":
        batch_id = batch_id or new_batch_id(run, seq)
        payload_json = canonical_payload(list(flows))
        digest = payload_digest(payload_json)
        owner = f"{run.experiment}:p{run.peer}:{run.instance}:{run.pid}"
        gids: dict[Side, str] = {}
        local_nos: dict[Side, Optional[int]] = {}
        for side in Side:
            if gid_overrides and side in gid_overrides:
                gids[side] = gid_overrides[side]
            else:
                gids[side] = qualified_gid(side, batch_id)
            local_nos[side] = (
                local_no_overrides[side]
                if local_no_overrides and side in local_no_overrides
                else None
            )
        return cls(
            batch_id=batch_id,
            run=run,
            flows=list(flows),
            payload_json=payload_json,
            digest=digest,
            owner=owner,
            gids=gids,
            local_nos=local_nos,
        )


@dataclass
class OpenPrepared:
    """A side two-phase transaction with rows written, not yet prepared."""

    backend: LedgerBackend
    side: Side
    conn: Connection
    tp: TwoPhaseTransaction
    gid: str
    local_no: Optional[int]
    backend_pid: int


@dataclass
class BatchOutcome:
    batch_id: str
    gids: dict[str, str]
    committed: bool
    flow_count: int
    digest: str


class DualBackendCoordinator:
    """Coordinate batches across the old and new LedgerBackends."""

    def __init__(
        self,
        old: LedgerBackend,
        new: LedgerBackend,
        run: Optional[RunIdentity] = None,
    ) -> None:
        self.backends: dict[Side, LedgerBackend] = {Side.OLD: old, Side.NEW: new}
        self.run = run or RunIdentity.from_env()
        self._seq = itertools.count(1)
        self._local_numbers: dict[Side, LocalNumberSource] = {
            side: LocalNumberSource(start=1000) for side in Side
        }

    def backend(self, side: Side) -> LedgerBackend:
        return self.backends[side]

    def next_seq(self) -> int:
        return next(self._seq)

    def owner(self) -> str:
        return f"{self.run.experiment}:p{self.run.peer}:{self.run.instance}:{self.run.pid}"

    # ----------------------------------------------------------- protocol steps

    def _assign_local_no(self, spec: BatchSpec, side: Side) -> int:
        local_no = spec.local_nos.get(side)
        if local_no is None:
            local_no = self._local_numbers[side].next()
            spec.local_nos[side] = local_no
        return local_no

    def plan_batch(self, spec: BatchSpec) -> None:
        """Durably record intent on both authorities (phase PLANNED)."""

        for side in Side:
            self._assign_local_no(spec, side)
            self.backend(side).upsert_journal(
                batch_id=spec.batch_id,
                gid=spec.gids[side],
                digest=spec.digest,
                payload_json=spec.payload_json,
                phase=PHASE_PLANNED,
                owner=spec.owner,
                local_no=spec.local_nos[side],
                decision=None,
            )

    def open_side(self, spec: BatchSpec, side: Side) -> OpenPrepared:
        """Open a local two-phase tx and write rows (before PREPARE)."""

        backend = self.backend(side)
        gid = spec.gids[side]
        local_no = self._assign_local_no(spec, side)
        conn = backend.engine.connect()
        try:
            tp = conn.begin_twophase(xid=gid)
            backend.insert_flows(conn, spec.batch_id, spec.digest, spec.flows)
            dbapi_conn = conn.connection.dbapi_connection
            backend_pid = int(dbapi_conn.info.backend_pid)
            return OpenPrepared(
                backend=backend,
                side=side,
                conn=conn,
                tp=tp,
                gid=gid,
                local_no=local_no,
                backend_pid=backend_pid,
            )
        except BaseException:
            conn.close()
            raise

    def mark_prepared(self, spec: BatchSpec, opened: OpenPrepared) -> None:
        """Record phase PREPARED in the journal after a successful PREPARE."""

        opened.backend.upsert_journal(
            batch_id=spec.batch_id,
            gid=opened.gid,
            digest=spec.digest,
            payload_json=spec.payload_json,
            phase=PHASE_PREPARED,
            owner=spec.owner,
            local_no=opened.local_no,
            decision=None,
        )

    def prepare_side(self, spec: BatchSpec, side: Side) -> OpenPrepared:
        """Open + PREPARE + journal PREPARED for one side."""

        opened = self.open_side(spec, side)
        opened.tp.prepare()
        self.mark_prepared(spec, opened)
        return opened

    def mark_decision(
        self, spec: BatchSpec, decision: str = DECISION_COMMIT,
        phase: str = PHASE_DECIDED,
    ) -> None:
        """Persist the global coordinator decision on both authorities."""

        for side in Side:
            self.backend(side).upsert_journal(
                batch_id=spec.batch_id,
                gid=spec.gids[side],
                digest=spec.digest,
                payload_json=spec.payload_json,
                phase=phase,
                owner=spec.owner,
                local_no=spec.local_nos.get(side),
                decision=decision,
            )

    def mark_done(self, spec: BatchSpec) -> None:
        for side in Side:
            with contextlib.suppress(Exception):
                self.backend(side).update_decision(
                    spec.batch_id, DECISION_COMMIT, PHASE_DONE
                )

    @staticmethod
    def commit_open(opened: OpenPrepared) -> None:
        """Finalize a prepared side with COMMIT PREPARED on its connection."""

        try:
            opened.tp.commit()
        finally:
            with contextlib.suppress(Exception):
                opened.conn.close()

    @staticmethod
    def rollback_open(opened: OpenPrepared) -> None:
        """Finalize a transaction with ROLLBACK (PREPARED when prepared)."""

        try:
            opened.tp.rollback()
        finally:
            with contextlib.suppress(Exception):
                opened.conn.close()

    # ------------------------------------------------------------- high-level API

    def submit(
        self,
        flows: Sequence[Flow],
        *,
        batch_id: Optional[str] = None,
        seq: Optional[int] = None,
        gid_overrides: Optional[dict[Side, str]] = None,
        local_no_overrides: Optional[dict[Side, int]] = None,
    ) -> BatchOutcome:
        """Run a normal dual-backend batch to a fully committed outcome.

        Prepare failures trigger best-effort abort of prepared sides.  A
        failure during the final commit phase after the durable COMMIT
        decision raises :class:`InDoubtBatch`; :mod:`ledger.recovery` resolves
        it deterministically.
        """

        if seq is None:
            seq = self.next_seq()
        spec = BatchSpec.build(
            self.run,
            flows,
            batch_id=batch_id,
            seq=seq,
            gid_overrides=gid_overrides,
            local_no_overrides=local_no_overrides,
        )
        self.plan_batch(spec)

        opened: dict[Side, OpenPrepared] = {}
        try:
            for side in Side:
                opened[side] = self.prepare_side(spec, side)
        except BaseException as exc:
            for handle in opened.values():
                with contextlib.suppress(Exception):
                    self.rollback_open(handle)
            with contextlib.suppress(Exception):
                self.mark_decision(spec, DECISION_ABORT, PHASE_DONE)
            raise RuntimeError(f"batch {spec.batch_id} prepare failed: {exc}") from exc

        # All participants prepared: this durable record is the commit point.
        self.mark_decision(spec, DECISION_COMMIT, PHASE_DECIDED)

        commit_error: Optional[BaseException] = None
        failed_side: Side = Side.OLD
        for side in Side:
            try:
                self.commit_open(opened[side])
            except BaseException as exc:  # reply lost / connection dropped
                commit_error = exc
                failed_side = side
                with contextlib.suppress(Exception):
                    opened[side].conn.close()
                break
        if commit_error is not None:
            for side, handle in opened.items():
                if side != failed_side:
                    with contextlib.suppress(Exception):
                        handle.conn.close()
            raise InDoubtBatch(
                spec.batch_id, failed_side, spec.gids[failed_side], commit_error
            ) from commit_error

        self.mark_done(spec)
        return BatchOutcome(
            batch_id=spec.batch_id,
            gids={side.value: spec.gids[side] for side in Side},
            committed=True,
            flow_count=len(spec.flows),
            digest=spec.digest,
        )
