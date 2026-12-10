"""APSW WAL-notification-safe write service.

Design summary
--------------
Every business request carries a stable client-generated ``request_id`` and is
booked through a single atomic business transaction that updates the request
ledger, inserts the unique booking entry and updates the account balance.

A short-lived *intent* row (``ACCEPTED``) is committed first.  The business
transaction then moves the row to ``COMMITTED_PENDING_NOTIFY`` together with
the booking, so the row state and the money movement can never disagree:

* business commit visible + ``COMMITTED_PENDING_NOTIFY``  -> committed; the
  WAL hook notification outcome decides ``COMMITTED_NOTIFIED`` vs
  ``COMMITTED_NOTIFY_FAILED``;
* intent still ``ACCEPTED`` and no booking entry          ->
  ``NOT_COMMITTED`` (the business transaction was rolled back or the process
  died before it committed).

After the commit attempt the service observes the durable result through an
independent reader connection.  A raising WAL hook is therefore never mistaken
for a failed write: SQLite invokes the hook after the commit has already
happened and only turns ``COMMIT`` into an error.

Retries reuse the same ``request_id``.  Existing terminal rows are returned
as-is (``deduped=True``) and the unique ``wn_entry.request_id`` constraint is
the hard guarantee that a retried or recovered request is booked at most once.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import apsw

from .notifiers import InMemoryNotifier, Notifier, NotificationError
from .state import (
    ACCEPTED,
    COMMITTED_NOTIFIED,
    COMMITTED_NOTIFY_FAILED,
    COMMITTED_PENDING_NOTIFY,
    NOT_COMMITTED,
    NOTIFY_DELIVERED,
    NOTIFY_FAILED,
    NOTIFY_SKIPPED,
    TERMINAL_STATES,
    NotificationEvent,
    RecoveryReport,
    RequestView,
    WriteResult,
)

#: Crash-drill callback phases.  The callback receives (phase, request_id).
CRASH_BEFORE_COMMIT = "before_commit"
CRASH_AFTER_COMMIT = "after_commit"
CrashHook = Callable[[str, str], None]

_REQUEST_COLUMNS = (
    "request_id", "biz_key", "op", "amount", "status", "created_at", "updated_at",
    "committed_at", "finalized_at", "wal_frames", "notify_state", "notify_attempts",
    "notify_error", "notify_delivered_at",
)

_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS wn_request (
        request_id          TEXT PRIMARY KEY,
        biz_key             TEXT NOT NULL,
        op                  TEXT NOT NULL DEFAULT 'credit',
        amount              INTEGER NOT NULL CHECK (amount > 0),
        status              TEXT NOT NULL,
        created_at          REAL NOT NULL,
        updated_at          REAL NOT NULL,
        committed_at        REAL,
        finalized_at        REAL,
        wal_frames          INTEGER,
        notify_state        TEXT NOT NULL DEFAULT 'PENDING',
        notify_attempts     INTEGER NOT NULL DEFAULT 0,
        notify_error        TEXT,
        notify_delivered_at REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS wn_entry (
        entry_id   INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL UNIQUE,
        biz_key    TEXT NOT NULL,
        amount     INTEGER NOT NULL CHECK (amount > 0),
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS wn_account (
        biz_key TEXT PRIMARY KEY,
        balance INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS wn_notify_delivery (
        request_id  TEXT PRIMARY KEY,
        attempts    INTEGER NOT NULL DEFAULT 0,
        last_state  TEXT NOT NULL,
        last_error  TEXT,
        updated_at  REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_wn_entry_biz ON wn_entry(biz_key)",
)


@dataclass(frozen=True)
class WalBoundary:
    """Physical WAL/file boundary evidence for a database."""

    db_path: str
    journal_mode: str
    db_bytes: int | None
    wal_path: str
    wal_bytes: int | None
    shm_path: str
    shm_bytes: int | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "db_path": self.db_path,
            "journal_mode": self.journal_mode,
            "db_bytes": self.db_bytes,
            "wal_path": self.wal_path,
            "wal_bytes": self.wal_bytes,
            "shm_path": self.shm_path,
            "shm_bytes": self.shm_bytes,
        }


@dataclass
class _HookContext:
    request_id: str
    biz_key: str
    amount: int


def _file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _error_text(exc: BaseException | None) -> str | None:
    if exc is None:
        return None
    return f"{type(exc).__name__}: {exc}"[:500]


class WriteService:
    """Durable, idempotent write service with WAL-notification state tracking.

    One instance owns one writer connection and one observer connection.
    Submit calls on a single instance are serialized by an internal lock; for
    multi-process or multi-thread fan-out use one instance per thread/process
    (SQLite serializes the writers via ``BEGIN IMMEDIATE`` and the database
    locks).
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        notifier: Notifier | None = None,
        auto_recover: bool = True,
        busy_timeout_ms: int = 5000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = str(db_path)
        self.notifier: Notifier = notifier or InMemoryNotifier()
        self._clock = clock
        self._lock = threading.RLock()
        self._closed = False
        self._hook_ctx: _HookContext | None = None
        self._hook_error: BaseException | None = None
        self._hook_frames = 0

        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = apsw.Connection(self.db_path)
        self._conn.setbusytimeout(busy_timeout_ms)
        journal_mode = self._conn.pragma("journal_mode", "wal")
        self._journal_mode = str(journal_mode)
        if self._journal_mode != "wal":  # pragma returns the resulting mode
            raise RuntimeError(f"WAL mode could not be enabled (got {journal_mode!r})")

        # Independent observer: only ever sees committed data, which is what
        # reconciliation must trust instead of the exception from COMMIT.
        self._ro = apsw.Connection(self.db_path)
        self._ro.setbusytimeout(busy_timeout_ms)

        for statement in _SCHEMA_STATEMENTS:
            self._conn.execute(statement)
        self._conn.set_wal_hook(self._wal_hook)

        self.recovery_report = RecoveryReport()
        if auto_recover:
            self.recovery_report = self.recover()

    # ------------------------------------------------------------------ hooks
    def _wal_hook(self, conn: apsw.Connection, dbname: str, nframes: int) -> int:
        """APSW WAL hook.  Runs just after a commit; failures propagate."""

        context = self._hook_ctx
        if context is None:
            # Commits made by the service itself (intent/finalize) have no
            # business notification pending.
            return 0
        self._hook_frames = int(nframes)
        event = NotificationEvent(
            request_id=context.request_id,
            biz_key=context.biz_key,
            amount=context.amount,
            dbname=dbname or "main",
            wal_frames=int(nframes),
            at=self._clock(),
        )
        try:
            self.notifier.notify(event)
        except Exception as exc:  # noqa: BLE001 - must surface the hook fault
            self._hook_error = exc
            raise
        return 0

    # ------------------------------------------------------------- public API
    def submit(
        self,
        request_id: str,
        biz_key: str,
        amount: int,
        *,
        crash: CrashHook | None = None,
    ) -> WriteResult:
        """Submit one idempotent business write and return its final state."""

        if not isinstance(request_id, str) or not request_id:
            raise ValueError("request_id must be a non-empty string")
        if not isinstance(biz_key, str) or not biz_key:
            raise ValueError("biz_key must be a non-empty string")
        amount = int(amount)
        if amount <= 0:
            raise ValueError("amount must be a positive integer")

        with self._lock:
            if self._closed:
                raise RuntimeError("WriteService is closed")
            return self._submit_locked(request_id, biz_key, amount, crash)

    def status(self, request_id: str) -> RequestView | None:
        """Return the durable status view for a request, or ``None`` if unknown."""

        with self._lock:
            row = self._fetch_request(self._ro, request_id)
            if row is None:
                return None
            entry_count = int(
                self._ro.execute(
                    "SELECT COUNT(*) FROM wn_entry WHERE request_id = ?", (request_id,)
                ).fetchone()[0]
            )
            return self._view_from_row(row, entry_count, self.account_balance(row["biz_key"]))

    def account_balance(self, biz_key: str) -> int:
        row = self._ro.execute(
            "SELECT balance FROM wn_account WHERE biz_key = ?", (biz_key,)
        ).fetchone()
        return int(row[0]) if row else 0

    def entries(
        self, *, request_id: str | None = None, biz_key: str | None = None
    ) -> list[dict[str, Any]]:
        sql = "SELECT entry_id, request_id, biz_key, amount, created_at FROM wn_entry"
        clauses: list[str] = []
        bindings: list[Any] = []
        if request_id is not None:
            clauses.append("request_id = ?")
            bindings.append(request_id)
        if biz_key is not None:
            clauses.append("biz_key = ?")
            bindings.append(biz_key)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY entry_id"
        return [
            {
                "entry_id": eid,
                "request_id": rid,
                "biz_key": bk,
                "amount": amt,
                "created_at": ts,
            }
            for eid, rid, bk, amt, ts in self._ro.execute(sql, bindings)
        ]

    def list_requests(self) -> list[dict[str, Any]]:
        return [dict(zip(_REQUEST_COLUMNS, row)) for row in self._ro.execute(
            f"SELECT {', '.join(_REQUEST_COLUMNS)} FROM wn_request ORDER BY created_at, request_id"
        )]

    def recover(self) -> RecoveryReport:
        """Reconcile every non-terminal request after (re)opening the database.

        ``ACCEPTED`` rows without a booking are classified ``NOT_COMMITTED``;
        ``COMMITTED_PENDING_NOTIFY`` rows are committed and get an idempotent
        notification redelivery before reaching their terminal state.
        """

        with self._lock:
            if self._closed:
                raise RuntimeError("WriteService is closed")
            report = RecoveryReport()
            rows = self._conn.execute(
                f"SELECT request_id, status FROM wn_request"
            ).fetchall()
            for request_id, status in rows:
                if status in TERMINAL_STATES:
                    report.already_terminal += 1
                    continue
                row = self._fetch_request(self._ro, request_id)
                if row is None:
                    continue
                if status == ACCEPTED:
                    has_entry = self._ro.execute(
                        "SELECT 1 FROM wn_entry WHERE request_id = ? LIMIT 1",
                        (request_id,),
                    ).fetchone()
                    if has_entry is None:
                        self._mark_not_committed(
                            request_id,
                            NotificationError(
                                "process ended before the business transaction committed; "
                                "no booking entry is durable"
                            ),
                        )
                        report.reconciled_not_committed.append(request_id)
                    else:  # defensive: atomicity makes this unreachable
                        result = self._finalize_committed(
                            row, hook_error=None, recovered=True, deliver_now=True, applied=False
                        )
                        report.reconciled_committed.append((request_id, result.state))
                elif status == COMMITTED_PENDING_NOTIFY:
                    result = self._finalize_committed(
                        row, hook_error=None, recovered=True, deliver_now=True, applied=False
                    )
                    report.reconciled_committed.append((request_id, result.state))
            self.recovery_report = report
            return report

    def retry_notification(self, request_id: str) -> RequestView:
        """Redeliver the notification for a committed request without re-booking."""

        with self._lock:
            row = self._fetch_request(self._ro, request_id)
            if row is None:
                raise KeyError(f"unknown request {request_id!r}")
            if row["status"] not in (
                COMMITTED_PENDING_NOTIFY,
                COMMITTED_NOTIFIED,
                COMMITTED_NOTIFY_FAILED,
            ):
                raise RuntimeError(
                    f"request {request_id} is {row['status']} and has no committed notification"
                )
            event = NotificationEvent(
                request_id=request_id,
                biz_key=row["biz_key"],
                amount=row["amount"],
                wal_frames=row["wal_frames"] or 0,
                at=self._clock(),
            )
            error: BaseException | None = None
            try:
                self.notifier.notify(event)
            except Exception as exc:  # noqa: BLE001 - recorded as notification failure
                error = exc
            now = self._clock()
            notify_state = NOTIFY_DELIVERED if error is None else NOTIFY_FAILED
            error_text = _error_text(error)
            self._conn.execute("BEGIN")
            self._conn.execute(
                """
                UPDATE wn_request
                   SET notify_state = ?,
                       notify_error = ?,
                       notify_attempts = notify_attempts + 1,
                       notify_delivered_at = COALESCE(notify_delivered_at, ?),
                       updated_at = ?
                 WHERE request_id = ?
                """,
                (notify_state, error_text, now if error is None else None, now, request_id),
            )
            self._upsert_delivery(request_id, notify_state, error_text, now)
            self._conn.execute("COMMIT")
            view = self.status(request_id)
            assert view is not None
            return view

    def checkpoint(self, mode: int = apsw.SQLITE_CHECKPOINT_PASSIVE) -> tuple[int, int]:
        """Run a WAL checkpoint; returns ``(wal_frames, frames_checkpointed)``."""

        with self._lock:
            return self._conn.wal_checkpoint(None, mode)

    def wal_boundary(self) -> WalBoundary:
        db = Path(self.db_path)
        wal = Path(str(db) + "-wal")
        shm = Path(str(db) + "-shm")
        return WalBoundary(
            db_path=str(db),
            journal_mode=self._journal_mode,
            db_bytes=_file_size(db),
            wal_path=str(wal),
            wal_bytes=_file_size(wal),
            shm_path=str(shm),
            shm_bytes=_file_size(shm),
        )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.set_wal_hook(None)
            except Exception:
                pass
            for connection in (self._ro, self._conn):
                try:
                    connection.close()
                except Exception:
                    pass

    def __enter__(self) -> "WriteService":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # ------------------------------------------------------------- internals
    def _submit_locked(
        self,
        request_id: str,
        biz_key: str,
        amount: int,
        crash: CrashHook | None,
    ) -> WriteResult:
        conn = self._conn
        now = self._clock()

        existing = self._fetch_request(self._ro, request_id)
        if existing is not None and existing["status"] in TERMINAL_STATES:
            if existing["status"] in (COMMITTED_NOTIFIED, COMMITTED_NOTIFY_FAILED):
                return self._result_from_row(existing, deduped=True)
            # NOT_COMMITTED is retryable: fall through and reuse the row.

        # 1) Durable intent in its own short transaction.  OR IGNORE makes a
        #    racing duplicate intent harmless; the in-transaction check below
        #    is the authoritative idempotency gate.
        conn.execute(
            """
            INSERT OR IGNORE INTO wn_request
                (request_id, biz_key, op, amount, status, created_at, updated_at, notify_state)
            VALUES (?, ?, 'credit', ?, ?, ?, ?, 'PENDING')
            """,
            (request_id, biz_key, amount, ACCEPTED, now, now),
        )
        if existing is not None and existing["status"] == NOT_COMMITTED:
            conn.execute(
                "UPDATE wn_request SET biz_key = ?, amount = ?, status = ?, "
                "notify_state = 'PENDING', notify_error = NULL, updated_at = ? "
                "WHERE request_id = ?",
                (biz_key, amount, ACCEPTED, self._clock(), request_id),
            )

        # 2) Atomic business transaction: ledger marker + booking + balance.
        self._hook_ctx = _HookContext(request_id, biz_key, amount)
        self._hook_error = None
        self._hook_frames = 0
        commit_error: BaseException | None = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            in_tx_row = conn.execute(
                "SELECT status FROM wn_request WHERE request_id = ?", (request_id,)
            ).fetchone()
            if in_tx_row is not None and in_tx_row[0] in (
                COMMITTED_NOTIFIED,
                COMMITTED_NOTIFY_FAILED,
            ):
                # A concurrent process/request already booked this id.
                conn.execute("ROLLBACK")
                self._hook_ctx = None
                row = self._fetch_request(self._ro, request_id)
                return self._result_from_row(row, deduped=True)

            conn.execute(
                """
                UPDATE wn_request
                   SET status = ?, committed_at = ?, updated_at = ?
                 WHERE request_id = ?
                """,
                (COMMITTED_PENDING_NOTIFY, self._clock(), self._clock(), request_id),
            )
            conn.execute(
                """
                INSERT INTO wn_entry (request_id, biz_key, amount, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (request_id, biz_key, amount, self._clock()),
            )
            conn.execute(
                """
                INSERT INTO wn_account (biz_key, balance) VALUES (?, ?)
                ON CONFLICT (biz_key) DO UPDATE SET balance = balance + excluded.balance
                """,
                (biz_key, amount),
            )

            if crash is not None:
                crash(CRASH_BEFORE_COMMIT, request_id)  # may hard-exit the process

            conn.execute("COMMIT")  # SQLite runs the WAL hook after the commit
        except Exception as exc:  # noqa: BLE001 - reconciled by durable state
            commit_error = exc
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except Exception:
                pass
        finally:
            self._hook_ctx = None

        if crash is not None:
            # Crash point after the commit has become durable but before the
            # service finalizes the notification state.  A drill hook may
            # os._exit here; an in-process hook may raise.
            crash(CRASH_AFTER_COMMIT, request_id)

        # 3) Reconcile against the independent observer's durable view.
        row = self._fetch_request(self._ro, request_id)
        if row is None or row["status"] == ACCEPTED:
            return self._resolve_not_committed(
                request_id, biz_key, amount, commit_error or self._hook_error
            )
        if row["status"] == COMMITTED_PENDING_NOTIFY:
            hook_error = self._hook_error
            return self._finalize_committed(
                row,
                hook_error=hook_error if hook_error is not None else commit_error,
                recovered=False,
                deliver_now=False,
                applied=True,
            )
        # Another finisher (e.g. a concurrent recovery) reached a terminal state.
        return self._result_from_row(row, deduped=True)

    def _resolve_not_committed(
        self,
        request_id: str,
        biz_key: str,
        amount: int,
        error: BaseException | None,
    ) -> WriteResult:
        error_text = _error_text(error) or "business transaction did not commit"
        now = self._clock()
        self._conn.execute(
            """
            UPDATE wn_request
               SET status = ?, notify_state = ?, notify_error = ?,
                   finalized_at = ?, updated_at = ?
             WHERE request_id = ?
            """,
            (NOT_COMMITTED, NOTIFY_SKIPPED, error_text, now, now, request_id),
        )
        return WriteResult(
            request_id=request_id,
            state=NOT_COMMITTED,
            applied=False,
            deduped=False,
            biz_key=biz_key,
            amount=amount,
            balance_after=self.account_balance(biz_key),
            notify_state=NOTIFY_SKIPPED,
            notification_error=error_text,
            detail="no durable booking; retrying with the same request_id is safe",
        )

    def _finalize_committed(
        self,
        row: dict[str, Any],
        *,
        hook_error: BaseException | None,
        recovered: bool,
        deliver_now: bool,
        applied: bool,
    ) -> WriteResult:
        request_id = row["request_id"]
        error: BaseException | None = hook_error
        if deliver_now:
            event = NotificationEvent(
                request_id=request_id,
                biz_key=row["biz_key"],
                amount=row["amount"],
                wal_frames=row["wal_frames"] or 0,
                at=self._clock(),
            )
            try:
                self.notifier.notify(event)
                error = None
            except Exception as exc:  # noqa: BLE001 - recorded below
                error = exc

        error_text = _error_text(error)
        final_status = COMMITTED_NOTIFIED if error is None else COMMITTED_NOTIFY_FAILED
        notify_state = NOTIFY_DELIVERED if error is None else NOTIFY_FAILED
        now = self._clock()

        self._conn.execute("BEGIN")
        self._conn.execute(
            """
            UPDATE wn_request
               SET status = ?,
                   notify_state = ?,
                   notify_error = ?,
                   notify_attempts = notify_attempts + 1,
                   finalized_at = ?,
                   wal_frames = COALESCE(wal_frames, ?),
                   updated_at = ?
             WHERE request_id = ?
            """,
            (
                final_status,
                notify_state,
                error_text,
                now,
                self._hook_frames if not recovered and self._hook_frames else row["wal_frames"],
                now,
                request_id,
            ),
        )
        self._upsert_delivery(request_id, notify_state, error_text, now)
        self._conn.execute("COMMIT")

        view = self.status(request_id)
        assert view is not None
        return WriteResult(
            request_id=request_id,
            state=final_status,
            applied=applied,
            deduped=False,
            recovered=recovered,
            biz_key=view.biz_key,
            amount=view.amount,
            balance_after=view.balance_after,
            notify_state=view.notify_state,
            notify_attempts=view.notify_attempts,
            notification_error=view.notify_error,
            wal_frames=view.wal_frames,
            detail=(
                "committed; WAL notification delivered"
                if final_status == COMMITTED_NOTIFIED
                else "committed but WAL notification failed; booking is durable and must not be re-applied"
            ),
        )

    def _upsert_delivery(
        self, request_id: str, state: str, error_text: str | None, now: float
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO wn_notify_delivery (request_id, attempts, last_state, last_error, updated_at)
            VALUES (?, 1, ?, ?, ?)
            ON CONFLICT (request_id) DO UPDATE SET
                attempts = wn_notify_delivery.attempts + 1,
                last_state = excluded.last_state,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at
            """,
            (request_id, state, error_text, now),
        )

    def _mark_not_committed(self, request_id: str, error: BaseException) -> None:
        now = self._clock()
        self._conn.execute(
            """
            UPDATE wn_request
               SET status = ?, notify_state = ?, notify_error = ?,
                   finalized_at = ?, updated_at = ?
             WHERE request_id = ?
            """,
            (NOT_COMMITTED, NOTIFY_SKIPPED, _error_text(error), now, now, request_id),
        )

    def _fetch_request(self, connection: apsw.Connection, request_id: str) -> dict[str, Any] | None:
        row = connection.execute(
            f"SELECT {', '.join(_REQUEST_COLUMNS)} FROM wn_request WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        return dict(zip(_REQUEST_COLUMNS, row)) if row is not None else None

    def _view_from_row(
        self, row: dict[str, Any], entry_count: int, balance_after: int | None
    ) -> RequestView:
        return RequestView(
            request_id=row["request_id"],
            biz_key=row["biz_key"],
            op=row["op"],
            amount=row["amount"],
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            committed_at=row["committed_at"],
            finalized_at=row["finalized_at"],
            wal_frames=row["wal_frames"],
            notify_state=row["notify_state"],
            notify_attempts=row["notify_attempts"],
            notify_error=row["notify_error"],
            notify_delivered_at=row["notify_delivered_at"],
            entry_count=entry_count,
            balance_after=balance_after,
        )

    def _result_from_row(self, row: dict[str, Any], *, deduped: bool) -> WriteResult:
        view = self._view_from_row(
            row,
            int(
                self._ro.execute(
                    "SELECT COUNT(*) FROM wn_entry WHERE request_id = ?", (row["request_id"],)
                ).fetchone()[0]
            ),
            self.account_balance(row["biz_key"]),
        )
        return WriteResult(
            request_id=view.request_id,
            state=view.status if view.status in TERMINAL_STATES else COMMITTED_NOTIFY_FAILED,
            applied=False,
            deduped=deduped,
            recovered=False,
            biz_key=view.biz_key,
            amount=view.amount,
            balance_after=view.balance_after,
            notify_state=view.notify_state,
            notify_attempts=view.notify_attempts,
            notification_error=view.notify_error,
            wal_frames=view.wal_frames,
            detail="existing durable request returned without re-applying the booking",
        )


def open_service(db_path: str | Path, **kwargs: Any) -> WriteService:
    """Convenience constructor for :class:`WriteService`."""

    return WriteService(db_path, **kwargs)


# Re-exported for callers that want to catch notification faults uniformly.
__all__ = [
    "WriteService",
    "open_service",
    "WalBoundary",
    "CrashHook",
    "CRASH_BEFORE_COMMIT",
    "CRASH_AFTER_COMMIT",
    "NotificationError",
]
