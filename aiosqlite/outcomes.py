# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Queryable transaction outcomes and crash-recovery reconciliation.

The failure mode this module addresses is specific to aiosqlite's worker
thread model:

* A caller wraps ``await db.commit()`` in a timeout or cancels the waiting
  task.  The asyncio future the caller awaited is cancelled, but the commit
  function already queued on the single worker thread keeps running and may
  still durably commit the transaction.
* The application therefore reports the request as "not happened" even though
  the data is on disk.  A blind retry then replays a confirmed business group
  (and can overwrite a neighbouring request's writes).
* After an abnormal exit with an uncheckpointed WAL, SQLite itself recovers
  every *committed* transaction and discards the incomplete tail.  What is
  missing is a durable, queryable record that aligns each logical request with
  the actual transaction terminal state.

:class:`OutcomeLedger` records one receipt row in the **same transaction** as
the business group.  A receipt becomes visible atomically with the group's
writes, so a durable ``committed`` receipt is proof that the whole group
committed.  An optional intent row is committed ahead of the group; an intent
left ``pending`` after a restart is evidence of a group that never reached a
commit and therefore has no success state.

The three results the scenario requires are represented as distinct states:

* :attr:`TxState.WAIT_CANCELLED` - the caller's wait was cancelled/timed out;
  the transaction verdict is still being resolved and can be queried;
* :attr:`TxState.COMMITTED` - the group completed durably (runtime outcome or
  a receipt recovered after reopen);
* :attr:`TxState.NOT_COMMITTED` - the whole group never committed (pending
  intent / no receipt after crash, explicit rollback or failed boundary).

Retrying a request id that already has a committed receipt returns the
original result and never executes the group again, so recovered confirmed
business is not replayed and unrelated persisted writes cannot be touched.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Optional, Sequence, Union

from .core import CommitState, Connection, connect as aiosqlite_connect

__all__ = [
    "TxState",
    "TxReceipt",
    "Reconciliation",
    "WriteHandle",
    "OutcomeLedger",
    "TransactionLedger",
    "connect_ledger",
    "reconcile_path",
    "RECEIPTS_TABLE",
    "INTENTS_TABLE",
]

RECEIPTS_TABLE = "aiosqlite_txn_receipts"
INTENTS_TABLE = "aiosqlite_txn_intents"

#: A group step is either ``(sql, parameters)`` or an async callable that
#: receives the ledger's :class:`~aiosqlite.Connection`.
Step = Union[tuple[str, Sequence[Any]], Callable[[Connection], Awaitable[None]]]


class TxState(str, Enum):
    """Distinct, queryable terminal result of one logical write request."""

    #: The group is queued or running; no terminal verdict yet.
    WAITING = "waiting"
    #: The awaiting caller cancelled/timed out before the verdict was observed.
    #: This is a *wait* result, not a transaction verdict.
    WAIT_CANCELLED = "wait_cancelled"
    #: The transaction committed durably (receipt or tracked worker outcome).
    COMMITTED = "committed"
    #: The whole group never committed: crash tail, pending intent, or absent
    #: receipt after reconciliation.  The group has no success status.
    NOT_COMMITTED = "not_committed"
    #: The transaction was explicitly rolled back or its commit boundary failed.
    ROLLED_BACK = "rolled_back"
    #: No durable evidence exists for the request id.
    UNKNOWN = "unknown"


@dataclass
class TxReceipt:
    """One queryable outcome for a business request id."""

    request_id: str
    state: TxState
    group_id: Optional[str] = None
    payload_hash: Optional[str] = None
    replayed: bool = False
    applied: bool = True
    detail: str = ""
    created_at: Optional[float] = None
    committed_at: Optional[float] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "state": self.state.value,
            "group_id": self.group_id,
            "payload_hash": self.payload_hash,
            "replayed": self.replayed,
            "applied": self.applied,
            "detail": self.detail,
            "created_at": self.created_at,
            "committed_at": self.committed_at,
        }


@dataclass
class Reconciliation:
    """Authoritative per-request view after (re)opening a database."""

    db_path: str
    committed: list[TxReceipt] = field(default_factory=list)
    pending: list[TxReceipt] = field(default_factory=list)
    rolled_back: list[TxReceipt] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    def state_for(self, request_id: str) -> TxState:
        if any(r.request_id == request_id for r in self.committed):
            return TxState.COMMITTED
        if any(r.request_id == request_id for r in self.pending):
            return TxState.NOT_COMMITTED
        if any(r.request_id == request_id for r in self.rolled_back):
            return TxState.ROLLED_BACK
        return TxState.UNKNOWN

    def report(self) -> dict[str, Any]:
        return {
            "db_path": self.db_path,
            "committed": [r.as_dict() for r in self.committed],
            "not_committed": [r.as_dict() for r in self.pending],
            "rolled_back": [r.as_dict() for r in self.rolled_back],
            "missing": list(self.missing),
        }


def _hash_payload(payload: Any) -> Optional[str]:
    if payload is None:
        return None
    try:
        encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    except (TypeError, ValueError):
        encoded = repr(payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class WriteHandle:
    """Handle to a ledger write whose waiting coroutine may be cancelled.

    The underlying pipeline runs as an independent asyncio task; cancelling
    :meth:`wait` (or wrapping it in ``asyncio.wait_for``) only cancels the
    wait, never the commit.  The handle keeps the observable state so the
    caller can query the real terminal outcome afterwards.
    """

    def __init__(self, ledger: "OutcomeLedger", request_id: str, group_id: Optional[str]):
        self.ledger = ledger
        self.request_id = request_id
        self.group_id = group_id
        self.state: TxState = TxState.WAITING
        self.wait_cancelled = False
        self.result: Optional[TxReceipt] = None
        self.error: Optional[BaseException] = None
        self.task: Optional[asyncio.Task] = None
        self._done: asyncio.Future = asyncio.get_running_loop().create_future()

    async def wait(self, timeout: Optional[float] = None) -> TxReceipt:
        """Wait for the write to settle.  Cancellation of this wait is recorded."""
        try:
            return await asyncio.wait_for(asyncio.shield(self._done), timeout)
        except asyncio.TimeoutError:
            self._mark_wait_cancelled()
            raise
        except asyncio.CancelledError:
            # The caller's task was cancelled (e.g. an outer wait_for timeout).
            # The pipeline task and the worker commit are unaffected because
            # the completion future is shielded.
            self._mark_wait_cancelled()
            raise

    def _mark_wait_cancelled(self) -> None:
        self.wait_cancelled = True
        if self.state is TxState.WAITING:
            self.state = TxState.WAIT_CANCELLED

    def peek_state(self) -> TxState:
        """Read the in-memory state without queuing anything on the worker.

        Safe to call while the commit boundary itself is blocked; it only
        reads the handle and the thread-safe commit outcome registry.
        """
        if self.task is not None and self.task.done() and not self.task.cancelled():
            return self.state
        outcome = self.ledger.db.get_commit_outcome(f"ledger:{self.request_id}")
        if outcome is not None:
            if outcome.state is CommitState.COMMITTED:
                return TxState.COMMITTED
            if outcome.state is CommitState.FAILED:
                return TxState.ROLLED_BACK
        if self.wait_cancelled:
            return TxState.WAIT_CANCELLED
        return TxState.WAITING

    def _complete(self, receipt: TxReceipt) -> None:
        self.state = receipt.state
        self.result = receipt
        if not self._done.done():
            self._done.set_result(receipt)

    def _fail(self, exc: BaseException, state: TxState) -> None:
        self.error = exc
        self.state = state
        if not self._done.done():
            self._done.set_exception(exc)


class OutcomeLedger:
    """Durable idempotent transaction-outcome ledger over one aiosqlite connection.

    Use :meth:`open` to create and initialise a ledger backed by a file (or
    ``:memory:``) database::

        ledger = await OutcomeLedger.open("app.db")
        try:
            receipt = await ledger.write(
                "order-123",
                [("update stock set qty = qty - 1 where sku = ?", ("A1",))],
                group_id="order-123-group",
                payload={"sku": "A1"},
            )
        finally:
            await ledger.close()

    The same ledger connection serialises every group through aiosqlite's
    worker thread.  A second independent :class:`~aiosqlite.Connection` to the
    same file remains fully usable for unrelated requests.
    """

    def __init__(
        self,
        db: Connection,
        *,
        db_path: Union[str, Path] = ":memory:",
        durable_intents: bool = True,
    ) -> None:
        self._db = db
        self.db_path = db_path
        self.durable_intents = durable_intents
        self._handles: dict[str, WriteHandle] = {}
        self._closed = False

    # -- construction -------------------------------------------------------

    @classmethod
    async def open(
        cls,
        database: Union[str, Path],
        *,
        durable_intents: bool = True,
        wal: bool = True,
        busy_timeout_ms: int = 5000,
        **connect_kwargs: Any,
    ) -> "OutcomeLedger":
        """Open (or create) the database and initialise the outcome tables."""
        db = aiosqlite_connect(database, **connect_kwargs)
        await db
        if wal and isinstance(database, str) and database != ":memory:":
            await db.execute("pragma journal_mode=WAL")
        if busy_timeout_ms:
            await db.execute(f"pragma busy_timeout={int(busy_timeout_ms)}")
        ledger = cls(db, db_path=database, durable_intents=durable_intents)
        await ledger.setup()
        return ledger

    async def setup(self) -> None:
        """Create the receipt and intent tables if they do not exist."""
        await self._db.execute(
            f"""
            create table if not exists {RECEIPTS_TABLE} (
                request_id   text primary key,
                group_id     text,
                state        text not null,
                payload_hash text,
                detail       text,
                created_at   real not null,
                committed_at real not null
            )
            """
        )
        if self.durable_intents:
            await self._db.execute(
                f"""
                create table if not exists {INTENTS_TABLE} (
                    request_id   text primary key,
                    group_id     text,
                    state        text not null,
                    payload_hash text,
                    created_at   real not null,
                    updated_at   real not null
                )
                """
            )
        await self._db.commit()

    @property
    def db(self) -> Connection:
        """The underlying aiosqlite connection (coordinate SQL through the ledger)."""
        return self._db

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._db.close()

    async def __aenter__(self) -> "OutcomeLedger":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    # -- durable reads ------------------------------------------------------

    async def _fetch_receipt_row(self, request_id: str) -> Optional[sqlite3.Row]:
        rows = list(
            await self._db.execute_fetchall(
                f"select request_id, group_id, state, payload_hash, detail, "
                f"created_at, committed_at from {RECEIPTS_TABLE} where request_id = ?",
                (request_id,),
            )
        )
        return rows[0] if rows else None

    async def get_receipt(self, request_id: str) -> Optional[TxReceipt]:
        row = await self._fetch_receipt_row(request_id)
        if row is None:
            return None
        return TxReceipt(
            request_id=row[0],
            state=TxState.COMMITTED,
            group_id=row[1],
            payload_hash=row[3],
            detail=row[4] or "",
            created_at=row[5],
            committed_at=row[6],
        )

    async def _fetch_intent_state(self, request_id: str) -> Optional[str]:
        if not self.durable_intents:
            return None
        rows = list(
            await self._db.execute_fetchall(
                f"select state from {INTENTS_TABLE} where request_id = ?",
                (request_id,),
            )
        )
        return str(rows[0][0]) if rows else None

    # -- write path ---------------------------------------------------------

    def submit(
        self,
        request_id: str,
        steps: Optional[Iterable[Step]] = None,
        *,
        group_id: Optional[str] = None,
        payload: Any = None,
    ) -> WriteHandle:
        """Start a tracked group write without waiting for its completion.

        Returns a :class:`WriteHandle`; the pipeline runs as an independent
        task so cancelling the handle wait cannot abort the worker commit.
        """
        handle = WriteHandle(self, request_id, group_id)
        task = asyncio.create_task(
            self._pipeline(
                handle,
                request_id,
                list(steps or []),
                group_id,
                _hash_payload(payload),
            )
        )
        task.add_done_callback(_consume_task_exception)
        handle.task = task
        self._handles[request_id] = handle
        return handle

    async def write(
        self,
        request_id: str,
        steps: Optional[Iterable[Step]] = None,
        *,
        group_id: Optional[str] = None,
        payload: Any = None,
        timeout: Optional[float] = None,
    ) -> TxReceipt:
        """Execute a whole group atomically with its durable receipt.

        If ``request_id`` already has a committed receipt (including after a
        reopen following a crash), the group is **not** executed again: the
        original receipt is returned with ``replayed=True``.
        """
        handle = self.submit(request_id, steps, group_id=group_id, payload=payload)
        return await handle.wait(timeout)

    async def _run_steps(self, steps: Sequence[Step]) -> None:
        for step in steps:
            if callable(step):
                await step(self._db)
            else:
                sql, parameters = step
                await self._db.execute(sql, list(parameters or []))

    async def _mark_intent(
        self,
        request_id: str,
        group_id: Optional[str],
        payload_hash: Optional[str],
        state: str,
        now: float,
    ) -> None:
        await self._db.execute(
            f"""
            insert into {INTENTS_TABLE}
                (request_id, group_id, state, payload_hash, created_at, updated_at)
            values (?, ?, ?, ?, ?, ?)
            on conflict(request_id) do update set
                group_id = excluded.group_id,
                state = excluded.state,
                payload_hash = excluded.payload_hash,
                updated_at = excluded.updated_at
            """,
            (request_id, group_id, state, payload_hash, now, now),
        )

    async def _pipeline(
        self,
        handle: WriteHandle,
        request_id: str,
        steps: list[Step],
        group_id: Optional[str],
        payload_hash: Optional[str],
    ) -> TxReceipt:
        now = time.time()
        try:
            # Confirmed before we start: never replay recovered business.
            existing = await self.get_receipt(request_id)
            if existing is not None:
                existing.replayed = True
                existing.applied = False
                handle._complete(existing)
                return existing

            # Durable intent in its own short transaction.  If the process dies
            # before the group commit this row stays 'pending' and reconciles
            # to NOT_COMMITTED; it is never a success status.
            if self.durable_intents:
                await self._mark_intent(request_id, group_id, payload_hash, "pending", now)
                await self._db.commit()

            # The whole business group and the receipt/intent transition share
            # one transaction, committed by the tracked boundary below.
            await self._run_steps(steps)
            await self._db.execute(
                f"""
                insert into {RECEIPTS_TABLE}
                    (request_id, group_id, state, payload_hash, detail,
                     created_at, committed_at)
                values (?, ?, 'committed', ?, ?, ?, ?)
                """,
                (request_id, group_id, payload_hash, "committed", now, time.time()),
            )
            if self.durable_intents:
                await self._db.execute(
                    f"update {INTENTS_TABLE} set state = 'committed', updated_at = ? "
                    f"where request_id = ?",
                    (time.time(), request_id),
                )

            await self._db.commit(receipt_id=f"ledger:{request_id}")

            receipt = TxReceipt(
                request_id=request_id,
                state=TxState.COMMITTED,
                group_id=group_id,
                payload_hash=payload_hash,
                replayed=False,
                applied=True,
                detail="committed",
                created_at=now,
                committed_at=time.time(),
            )
            handle._complete(receipt)
            return receipt
        except BaseException as exc:  # noqa B036 - normalize into the handle
            try:
                await self._db.rollback()
            except Exception:  # noqa BLE001 - connection may already be gone
                pass
            if self.durable_intents:
                try:
                    await self._mark_intent(
                        request_id, group_id, payload_hash, "rolled_back", time.time()
                    )
                    await self._db.commit()
                except Exception:  # noqa BLE001 - best-effort bookkeeping
                    pass
            state = (
                TxState.ROLLED_BACK
                if isinstance(exc, sqlite3.Error)
                else TxState.NOT_COMMITTED
            )
            handle._fail(exc, state)
            raise

    # -- observation / recovery --------------------------------------------

    async def state(self, request_id: str) -> TxState:
        """Return the current queryable state of a request id.

        Authoritative order: durable receipt, finished/in-flight runtime
        handle and tracked worker commit, durable intent journal, then
        ``unknown``.
        """
        receipt = await self.get_receipt(request_id)
        if receipt is not None:
            return TxState.COMMITTED

        handle = self._handles.get(request_id)
        if handle is not None:
            if handle.task is not None and handle.task.done() and not handle.task.cancelled():
                return handle.state
            outcome = self._db.get_commit_outcome(f"ledger:{request_id}")
            if outcome is not None:
                if outcome.state is CommitState.COMMITTED:
                    return TxState.COMMITTED
                if outcome.state is CommitState.FAILED:
                    return TxState.ROLLED_BACK
            if handle.wait_cancelled:
                return TxState.WAIT_CANCELLED
            return TxState.WAITING

        intent = await self._fetch_intent_state(request_id)
        if intent == "pending":
            return TxState.NOT_COMMITTED
        if intent == "committed":
            return TxState.COMMITTED
        if intent == "rolled_back":
            return TxState.ROLLED_BACK
        return TxState.UNKNOWN

    def handle(self, request_id: str) -> Optional[WriteHandle]:
        return self._handles.get(request_id)

    def peek_state(self, request_id: str) -> TxState:
        """Return the in-memory state without issuing a query on the worker.

        Use this from a cancellation/timeout window while the tracked commit
        may still be blocked on the worker thread; :meth:`state` is the
        durable, queueing reconciliation call for settled/reopened views.
        """
        handle = self._handles.get(request_id)
        if handle is not None:
            return handle.peek_state()
        outcome = self._db.get_commit_outcome(f"ledger:{request_id}")
        if outcome is not None:
            if outcome.state is CommitState.COMMITTED:
                return TxState.COMMITTED
            if outcome.state is CommitState.FAILED:
                return TxState.ROLLED_BACK
        return TxState.UNKNOWN

    async def reconcile(self, attempted: Iterable[str] = ()) -> Reconciliation:
        """Classify every known receipt/intent plus the caller-supplied ids."""
        attempted_ids = list(dict.fromkeys(attempted))
        receipt_rows = await self._db.execute_fetchall(
            f"select request_id, group_id, payload_hash, detail, created_at, "
            f"committed_at from {RECEIPTS_TABLE} order by committed_at"
        )
        receipts = {
            row[0]: TxReceipt(
                request_id=row[0],
                state=TxState.COMMITTED,
                group_id=row[1],
                payload_hash=row[2],
                detail=row[3] or "",
                created_at=row[4],
                committed_at=row[5],
            )
            for row in receipt_rows
        }

        intents: dict[str, str] = {}
        if self.durable_intents:
            intent_rows = await self._db.execute_fetchall(
                f"select request_id, state from {INTENTS_TABLE}"
            )
            intents = {row[0]: str(row[1]) for row in intent_rows}

        report = Reconciliation(db_path=str(self.db_path))
        report.committed.extend(receipts.values())

        for request_id, intent_state in intents.items():
            if request_id in receipts:
                continue
            if intent_state == "pending":
                report.pending.append(
                    TxReceipt(
                        request_id,
                        TxState.NOT_COMMITTED,
                        detail="pending intent without commit",
                    )
                )
            elif intent_state == "rolled_back":
                report.rolled_back.append(
                    TxReceipt(
                        request_id,
                        TxState.ROLLED_BACK,
                        detail="intent marked rolled back",
                    )
                )

        known = set(receipts) | set(intents)
        report.missing = [
            request_id for request_id in attempted_ids if request_id not in known
        ]
        return report


def _consume_task_exception(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()


async def reconcile_path(
    path: Union[str, Path],
    attempted: Iterable[str] = (),
    *,
    durable_intents: bool = True,
    **open_kwargs: Any,
) -> Reconciliation:
    """Open a database in a fresh connection, reconcile, and close it."""
    ledger = await OutcomeLedger.open(
        path, durable_intents=durable_intents, **open_kwargs
    )
    try:
        return await ledger.reconcile(attempted)
    finally:
        await ledger.close()


# Compatibility alias for callers that prefer the "Transaction" naming.
TransactionLedger = OutcomeLedger


async def connect_ledger(
    database: Union[str, Path],
    *,
    durable_intents: bool = True,
    wal: bool = True,
    **connect_kwargs: Any,
) -> OutcomeLedger:
    """Create and initialise an :class:`OutcomeLedger` (see :meth:`OutcomeLedger.open`)."""
    return await OutcomeLedger.open(
        database,
        durable_intents=durable_intents,
        wal=wal,
        **connect_kwargs,
    )
