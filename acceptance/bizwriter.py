"""Truth-first pipeline batch writer for the dual-PostgreSQL cutover acceptance.

Root mechanism exercised here (see acceptance/README.md):

* Psycopg pipeline mode queues extended-protocol statements and only regains
  results at a ``sync()`` boundary. Between two Sync points the server runs the
  stream as one implicit transaction: a constraint error in the middle aborts
  the whole segment. Rows earlier in the segment can already show
  ``COMMAND_OK``/``rowcount=1`` from their Execute while being rolled back when
  the boundary sync finishes; statements after the failure receive a synthetic
  ``PIPELINE_ABORTED`` result and are skipped.
* A receipt written from ``execute()`` returning, from a cursor rowcount, or
  from a batch index therefore does NOT describe the row's state in the target
  database. This module makes the target database the source of truth:

  1. fast pipeline path for throughput;
  2. authoritative reconciliation by business key after every batch;
  3. individual, autocommit, idempotent re-attempts for every missing key so the
     exact per-business outcome (committed / failed / not_executed) is known;
  4. fresh connections after a lost connection and key-based replay instead
     of index-based resends.

The three receipt statuses are exactly the acceptance vocabulary:
``committed``, ``failed`` (a definitive constraint rejection),
``not_executed`` (never durably executed / still unresolved).
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import psycopg
from psycopg import pq

COMMITTED = "committed"
FAILED = "failed"
NOT_EXECUTED = "not_executed"

# SQLSTATE classes that are definitive data rejections (replaying the same
# row can never succeed). Everything else is treated as transient/unknown.
CONSTRAINT_SQLSTATES = {
    "23502",  # not_null_violation
    "23503",  # foreign_key_violation
    "23505",  # unique_violation
    "23514",  # check_violation
    "23P01",  # exclusion_violation
    "23001",  # restrict_violation
}

INSERT_SQL = """
INSERT INTO {table}
    (biz_no, project, window_tag, seq, line, status, payload, run_tag)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
"""

INSERT_IDEMPOTENT_SQL = """
INSERT INTO {table}
    (biz_no, project, window_tag, seq, line, status, payload, run_tag)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (biz_no) DO NOTHING
"""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS {table} (
    biz_no text PRIMARY KEY,
    project text NOT NULL,
    window_tag text NOT NULL,
    seq bigint NOT NULL,
    line text NOT NULL,
    status text NOT NULL DEFAULT 'ok'
        CHECK (status IN ('ok', 'normal')),
    payload text NOT NULL DEFAULT '{{}}',
    run_tag text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS {table}_run_window ON {table} (run_tag, window_tag);
CREATE INDEX IF NOT EXISTS {table}_project ON {table} (project);
"""


@dataclass(frozen=True)
class BizRecord:
    biz_no: str
    project: str
    window: str
    seq: int
    line: str = "batch"
    status: str = "ok"
    payload: dict[str, Any] | str = field(default_factory=dict)

    def insert_values(self, run_tag: str) -> tuple:
        payload = self.payload
        if not isinstance(payload, str):
            payload = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        return (
            self.biz_no,
            self.project,
            self.window,
            int(self.seq),
            self.line,
            self.status,
            payload,
            run_tag,
        )


class ReceiptLog:
    """Append-only JSONL receipt store, safe for the load thread / killer."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, receipt: dict[str, Any]) -> None:
        line = json.dumps(receipt, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def load_all(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


def endpoint_kwargs(side: str) -> dict[str, Any]:
    return dict(
        host=os.environ[f"LAB_{side.upper()}_HOST"],
        port=int(os.environ[f"LAB_{side.upper()}_PORT"]),
        user=os.environ["LAB_USER"],
        password=os.environ["LAB_PASSWORD"],
        dbname=os.environ["LAB_DB"],
        connect_timeout=10,
    )


def connect_side(side: str, *, autocommit: bool = True, application_name: str = "") -> psycopg.Connection:
    kwargs = endpoint_kwargs(side)
    if application_name:
        kwargs["application_name"] = application_name
    return psycopg.connect(**kwargs, autocommit=autocommit)


def cursor_signal(cur: psycopg.Cursor) -> dict[str, Any]:
    res = cur.pgresult
    if res is None:
        return {"cursor_status": "NO_RESULT_ATTACHED", "rowcount": cur.rowcount}
    status = pq.ExecStatus(res.status).name
    sqlstate = None
    try:
        raw = res.error_field(pq.DiagnosticField.SQLSTATE)
        if isinstance(raw, bytes):
            sqlstate = raw.decode()
    except Exception:  # noqa: BLE001 - diagnostic only
        sqlstate = None
    return {"cursor_status": status, "sqlstate": sqlstate, "rowcount": cur.rowcount}


def kill_backend_later(
    side: str,
    pid: int,
    delay: float,
    evidence: dict[str, Any],
    *,
    key: str = "kill",
) -> threading.Thread:
    """Open a control connection after ``delay`` and terminate ``pid``.

    Runs in a daemon thread so the victim batch can be in flight (or waiting at
    its sync boundary) when the server-side backend is terminated.
    """

    def worker() -> None:
        time.sleep(max(0.0, delay))
        ctrl = None
        try:
            ctrl = connect_side(side, application_name="fault-injector")
            returned = ctrl.execute(
                "SELECT pg_terminate_backend(%s)", (int(pid),)
            ).fetchone()[0]
            evidence[key] = {
                "side": side,
                "pid": int(pid),
                "delay_s": delay,
                "terminate_returned": bool(returned),
                "at_monotonic": round(time.monotonic(), 3),
            }
        except BaseException as exc:  # noqa: BLE001 - recorded as evidence
            evidence[key] = {"side": side, "pid": int(pid), "delay_s": delay,
                             "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
        finally:
            if ctrl is not None:
                try:
                    ctrl.close()
                except Exception:  # noqa: BLE001
                    pass

    thread = threading.Thread(target=worker, name=f"kill-{side}-{pid}", daemon=True)
    thread.start()
    return thread


class RobustWriter:
    """Pipeline writer whose receipts are reconciled against the target DB."""

    def __init__(
        self,
        side: str,
        table: str = "biz_records",
        run_tag: str | None = None,
        receipt_log: ReceiptLog | None = None,
        *,
        autocommit: bool = True,
    ):
        self.side = side
        self.table = table
        self.run_tag = run_tag or os.environ.get("LAB_EXPERIMENT", "local")
        self.receipt_log = receipt_log
        self.autocommit = autocommit
        self.conn: psycopg.Connection | None = None
        self._lock = threading.Lock()

    # -- connection management -------------------------------------------------

    def connect(self) -> "RobustWriter":
        self.close()
        self.conn = connect_side(
            self.side,
            autocommit=self.autocommit,
            application_name=f"bizwriter-{self.side}-{os.getpid()}",
        )
        return self

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:  # noqa: BLE001
                pass
            self.conn = None

    def switch_side(self, side: str) -> "RobustWriter":
        self.side = side
        return self.connect()

    @property
    def backend_pid(self) -> int:
        assert self.conn is not None
        return int(self.conn.info.backend_pid)

    @property
    def connection_bad(self) -> bool:
        if self.conn is None:
            return True
        try:
            return bool(self.conn.closed) or self.conn.pgconn.status == pq.ConnStatus.BAD
        except Exception:  # noqa: BLE001
            return True

    def ensure_schema(self) -> None:
        assert self.conn is not None
        self.conn.execute(SCHEMA_SQL.format(table=self.table))

    # -- low level pipeline fast path -----------------------------------------

    def pipeline_fast(
        self, records: list[BizRecord]
    ) -> tuple[list[psycopg.Cursor], BaseException | None]:
        """Enqueue one insert per record in a single pipeline segment and sync.

        Returns the per-record cursors and the first exception surfaced at the
        sync/exit boundary (if any). Cursor signals are evidence only; they are
        never treated as commit proof.
        """
        assert self.conn is not None
        cursors: list[psycopg.Cursor] = []
        first_exc: BaseException | None = None
        sql = INSERT_SQL.format(table=self.table)
        try:
            with self.conn.pipeline() as pipe:
                for rec in records:
                    cur = self.conn.cursor()
                    cur.execute(sql, rec.insert_values(self.run_tag))
                    cursors.append(cur)
                try:
                    pipe.sync()
                except BaseException as exc:  # noqa: BLE001 - observed, settled later
                    first_exc = exc
        except BaseException as exc:  # noqa: BLE001 - enter/exit level failure
            if first_exc is None:
                first_exc = exc
        return cursors, first_exc

    def reconcile_existing(self, keys: list[str]) -> set[str]:
        assert self.conn is not None
        if not keys:
            return set()
        rows = self.conn.execute(
            f"SELECT biz_no FROM {self.table} WHERE biz_no = ANY(%s)", (keys,)
        ).fetchall()
        return {row[0] for row in rows}

    def _individual_attempt(self, rec: BizRecord) -> dict[str, Any]:
        """One autocommit idempotent insert; exact per-key outcome."""
        assert self.conn is not None
        sql = INSERT_IDEMPOTENT_SQL.format(table=self.table)
        try:
            cur = self.conn.execute(sql, rec.insert_values(self.run_tag))
            return {
                "outcome": "inserted" if cur.rowcount == 1 else "conflict",
                "sqlstate": None,
                "error": None,
            }
        except psycopg.errors.Error as exc:
            sqlstate = getattr(exc, "sqlstate", None)
            return {
                "outcome": "constraint_failed" if sqlstate in CONSTRAINT_SQLSTATES else "db_error",
                "sqlstate": sqlstate,
                "error": f"{type(exc).__name__}: {str(exc)[:300]}",
            }
        except (psycopg.OperationalError, psycopg.InterfaceError, OSError) as exc:
            return {
                "outcome": "conn_error",
                "sqlstate": None,
                "error": f"{type(exc).__name__}: {str(exc)[:300]}",
            }

    def _make_receipt(
        self,
        rec: BizRecord,
        status: str,
        *,
        batch_id: str,
        verified: bool | None = None,
        recovered: bool = False,
        cursor: dict[str, Any] | None = None,
        failure: dict[str, Any] | None = None,
        note: str = "",
        target: str | None = None,
    ) -> dict[str, Any]:
        receipt: dict[str, Any] = {
            "biz_no": rec.biz_no,
            "project": rec.project,
            "window": rec.window,
            "seq": rec.seq,
            "line": rec.line,
            "run_tag": self.run_tag,
            "target": target or self.side,
            "status": status,
            "batch_id": batch_id,
            "recovered": recovered,
            "verified_in_target": verified,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S.%fZ", time.gmtime()),
        }
        if cursor is not None:
            receipt["cursor_signal"] = cursor
        if failure is not None:
            receipt["failure"] = failure
        if note:
            receipt["note"] = note
        return receipt

    # -- the main truthful batch API ------------------------------------------

    def commit_batch(
        self,
        records: list[BizRecord],
        *,
        kill: tuple[float, int] | None = None,
        kill_evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Write a batch and return a BatchOutcome with one receipt per key.

        The batch is first sent through the fast pipeline path. Whatever the
        pipeline reports, the target DB is reconciled by business key; missing
        keys are re-attempted individually (with reconnect retries) so every
        business number ends with a receipt that matches its real state.
        """
        assert self.conn is not None
        batch_id = uuid.uuid4().hex[:16]
        evidence = kill_evidence if kill_evidence is not None else {}
        killer_thread: threading.Thread | None = None
        if kill is not None:
            delay, _round = kill
            try:
                pid = self.backend_pid
            except Exception:  # noqa: BLE001
                pid = -1
            killer_thread = kill_backend_later(self.side, pid, delay, evidence, key=f"kill-{batch_id}")

        cursors, fast_exc = self.pipeline_fast(records)
        if killer_thread is not None:
            killer_thread.join(timeout=10)

        fast_info: dict[str, Any] = {}
        if fast_exc is not None:
            fast_info = {
                "type": type(fast_exc).__name__,
                "sqlstate": getattr(fast_exc, "sqlstate", None),
                "message": str(fast_exc)[:400],
            }
        cursor_signals = [cursor_signal(cur) for cur in cursors]
        connection_bad = self.connection_bad

        # Authoritative reconciliation immediately after the segment boundary.
        present_after_fast: set[str] = set()
        recon_error: str | None = None
        if not connection_bad:
            try:
                present_after_fast = self.reconcile_existing([r.biz_no for r in records])
            except BaseException as exc:  # noqa: BLE001
                recon_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                connection_bad = self.connection_bad

        receipts: list[dict[str, Any]] = []
        pending: list[BizRecord] = []
        for rec, signal in zip(records, cursor_signals):
            if rec.biz_no in present_after_fast:
                receipts.append(
                    self._make_receipt(
                        rec, COMMITTED, batch_id=batch_id, verified=True,
                        recovered=False, cursor=signal,
                        note="confirmed present after pipeline boundary",
                    )
                )
            else:
                pending.append(rec)

        # Recover every missing key with exact per-key semantics.
        unresolved: list[BizRecord] = []
        for rec in pending:
            attempt: dict[str, Any] | None = None
            for attempt_index in range(3):
                if self.connection_bad:
                    try:
                        self.connect()
                    except BaseException as exc:  # noqa: BLE001
                        attempt = {"outcome": "conn_error", "sqlstate": None,
                                   "error": f"reconnect failed: {type(exc).__name__} {exc}"}
                        time.sleep(0.2 * (attempt_index + 1))
                        continue
                attempt = self._individual_attempt(rec)
                if attempt["outcome"] == "conn_error":
                    try:
                        self.connect()
                    except Exception:  # noqa: BLE001
                        pass
                    time.sleep(0.2 * (attempt_index + 1))
                    continue
                break

            signal = cursor_signals[records.index(rec)] if rec in records else None
            if attempt is None:
                unresolved.append(rec)
                receipts.append(
                    self._make_receipt(
                        rec, NOT_EXECUTED, batch_id=batch_id, verified=False,
                        cursor=signal, note="no recovery attempt result",
                    )
                )
            elif attempt["outcome"] in ("inserted", "conflict"):
                receipts.append(
                    self._make_receipt(
                        rec, COMMITTED, batch_id=batch_id, verified=None,
                        recovered=True, cursor=signal,
                        note="replayed individually after pipeline segment uncertainty",
                    )
                )
            elif attempt["outcome"] == "constraint_failed":
                receipts.append(
                    self._make_receipt(
                        rec, FAILED, batch_id=batch_id, verified=False,
                        cursor=signal, failure=attempt,
                        note="definitive constraint rejection; row never written",
                    )
                )
            else:
                # Non-constraint database error: keep trying once more via the
                # outer reconnect loop semantics; record as not_executed if it
                # persists so the verifier can flag it.
                unresolved.append(rec)
                receipts.append(
                    self._make_receipt(
                        rec, NOT_EXECUTED, batch_id=batch_id, verified=False,
                        cursor=signal, failure=attempt,
                        note="recovery did not reach a definitive state",
                    )
                )

        # Final authoritative verification of every receipt.
        final_present: set[str] = set()
        if not self.connection_bad:
            try:
                final_present = self.reconcile_existing([r.biz_no for r in records])
            except BaseException:  # noqa: BLE001
                final_present = set()
        for receipt in receipts:
            key = receipt["biz_no"]
            if receipt["status"] == COMMITTED:
                receipt["verified_in_target"] = key in final_present
                if key not in final_present:
                    # Recovery reported success but the row is absent: downgrade
                    # to not_executed so the ledger never overstates.
                    receipt["status"] = NOT_EXECUTED
                    receipt["note"] = (receipt.get("note", "") + " | final verify missing").strip(" |")
            elif receipt["status"] == FAILED:
                receipt["verified_in_target"] = key not in final_present
            else:
                receipt["verified_in_target"] = key in final_present
                if key in final_present:
                    receipt["status"] = COMMITTED
                    receipt["verified_in_target"] = True
                    receipt["recovered"] = True

        if self.receipt_log is not None:
            for receipt in receipts:
                self.receipt_log.append(receipt)

        outcome = {
            "batch_id": batch_id,
            "side": self.side,
            "table": self.table,
            "count": len(records),
            "fast_exc": fast_info,
            "connection_bad_after_fast": connection_bad,
            "reconcile_error": recon_error,
            "present_after_fast": len(present_after_fast),
            "pending_after_fast": len(pending),
            "unresolved": len(unresolved),
            "kill": evidence.get(f"kill-{batch_id}"),
            "status_counts": {
                status: sum(1 for r in receipts if r["status"] == status)
                for status in (COMMITTED, FAILED, NOT_EXECUTED)
            },
            "receipts": receipts,
        }
        return outcome

    # -- throughput benchmark --------------------------------------------------

    def bench_round(
        self,
        *,
        window: str,
        round_seconds: float,
        batch_size: int = 256,
        project: str = "bench",
        key_prefix: str = "",
        seq_start: int = 0,
        round_index: int = 0,
    ) -> tuple[dict[str, Any], int]:
        """One time-boxed max-throughput pipeline round; TPS from DB count."""
        assert self.conn is not None
        tag = self.run_tag
        seq = seq_start
        sent = 0
        fast_error = None
        t0 = time.monotonic()
        deadline = t0 + round_seconds
        while time.monotonic() < deadline:
            records = []
            for _ in range(batch_size):
                seq += 1
                biz_no = f"{key_prefix}{tag}-{window}-{seq}"
                records.append(
                    BizRecord(
                        biz_no=biz_no, project=project, window=window,
                        seq=seq, line=f"bench-{self.side}",
                        payload={"round": round_index, "i": seq},
                    )
                )
            _cursors, exc = self.pipeline_fast(records)
            if exc is not None:
                fast_error = f"{type(exc).__name__}: {str(exc)[:160]}"
                # Fall back to the reconciled writer so a transient fault is
                # counted honestly rather than silently dropped.
                self.commit_batch(records)
            sent += len(records)
        elapsed = max(time.monotonic() - t0, 1e-6)
        db_count = int(
            self.conn.execute(
                f"SELECT count(*) FROM {self.table} WHERE run_tag=%s AND window_tag=%s",
                (tag, window),
            ).fetchone()[0]
        )
        return (
            {
                "round": round_index,
                "window": window,
                "seconds": round(elapsed, 3),
                "rows_sent": sent,
                "db_count": db_count,
                "tps": round(db_count / elapsed, 1),
                "fast_error": fast_error,
            },
            seq,
        )

    def run_benchmark(
        self,
        *,
        window_prefix: str,
        rounds: int = 3,
        round_seconds: float = 4.0,
        batch_size: int = 256,
        project: str = "bench",
        key_prefix: str = "",
        warmup_seconds: float = 0.0,
    ) -> list[dict[str, Any]]:
        """Time-boxed max-throughput pipeline rounds; TPS from DB counts.

        An optional warm-up round is sent but not reported, so the first
        measured round is not biased by plan/cache/checkpoint warm-up.
        """
        results: list[dict[str, Any]] = []
        seq = 0
        if warmup_seconds > 0:
            _warm, seq = self.bench_round(
                window=f"{window_prefix}-warmup", round_seconds=warmup_seconds,
                batch_size=batch_size, project=project, key_prefix=key_prefix,
                seq_start=seq, round_index=-1,
            )
        for round_index in range(rounds):
            result, seq = self.bench_round(
                window=f"{window_prefix}-r{round_index}", round_seconds=round_seconds,
                batch_size=batch_size, project=project, key_prefix=key_prefix,
                seq_start=seq, round_index=round_index,
            )
            results.append(result)
        return results

    # -- cutover migration -----------------------------------------------------

    def copy_all_rows_to(self, dst: "RobustWriter", *, chunk: int = 500) -> dict[str, Any]:
        """Idempotently copy every row of this table into ``dst`` by biz key."""
        assert self.conn is not None and dst.conn is not None
        rows = self.conn.execute(
            f"SELECT biz_no, project, window_tag, seq, line, status, payload, run_tag "
            f"FROM {self.table} ORDER BY biz_no"
        ).fetchall()
        columns = "(biz_no, project, window_tag, seq, line, status, payload, run_tag)"
        copied = 0
        for start in range(0, len(rows), chunk):
            part = rows[start : start + chunk]
            with dst.conn.pipeline() as pipe:
                for row in part:
                    dst.conn.execute(
                        f"INSERT INTO {dst.table} {columns} VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                        f"ON CONFLICT (biz_no) DO NOTHING",
                        row,
                    )
                pipe.sync()
            copied += len(part)
        dst_count = int(
            dst.conn.execute(f"SELECT count(*) FROM {dst.table}").fetchone()[0]
        )
        src_count = len(rows)
        return {"source_rows": src_count, "copied_statements": copied, "dst_count": dst_count}


def median_tps(rounds: Iterable[dict[str, Any]]) -> float:
    values = sorted(float(r["tps"]) for r in rounds if not r.get("fast_error"))
    if not values:
        values = sorted(float(r["tps"]) for r in rounds)
    if not values:
        return 0.0
    mid = len(values) // 2
    if len(values) % 2:
        return values[mid]
    return (values[mid - 1] + values[mid]) / 2.0
