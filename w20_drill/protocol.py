"""Core shadow-summary protocol and APSW virtual tables for SS-261208-W20.

Logical-point protocol (safe implementation)
----------------------------------------------

The base table ``rec`` is the single source of truth.  Aggregate summaries are
maintained as *shadow state* and published through a monotonic confirmation
ledger.  A logical point ``seq`` is one verified pairing of base data and
summary state:

1. An applying transaction (outer ``BEGIN`` + ``SAVEPOINT w20_sp`` in the drill)
   mutates ``rec``, writes a complete candidate shadow snapshot into
   ``sum_prop(seq, ...)`` and inserts a ``point_log`` row with
   ``state='proposed'`` plus canonical digests.  The fault injector may exit the
   process at any point around the shadow update.
2. The confirmation transaction verifies the proposal against the current
   authoritative aggregates and, in one atomic transaction, copies the
   candidate into ``sum_pub`` (the table the healthy virtual table reads),
   advances ``rcv_meta.published_seq`` / ``confirmed_points`` and marks the
   ledger row ``confirmed``.
3. On reopen, :meth:`RecoveryStore.recover` performs the same verification for
   any leftover proposal.  A matching candidate is promoted; a half/stale
   candidate (for example a crash between apply and confirm followed by a
   parallel committed write) is discarded and the shadow is rebuilt from
   ``rec`` into a fresh verified point.

The virtual table only ever reads ``sum_pub`` together with the
``rcv_meta`` pointer inside one SQL statement, so a reader can never observe an
unconfirmed half point.

The legacy module/table in this file is the deliberately broken baseline that
reproduces the incident from the prompt: its shadow and external counter are
published from a separate autocommit connection while the outer main
transaction is still open.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import apsw

from . import PARALLEL_GROUP

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

DDL_REC = """
CREATE TABLE IF NOT EXISTS rec (
    rid  INTEGER PRIMARY KEY,
    grp  INTEGER NOT NULL,
    amt  INTEGER NOT NULL,
    pad  TEXT NOT NULL DEFAULT ''
)
"""

DDL_SUM_PUB = """
CREATE TABLE IF NOT EXISTS sum_pub (
    grp     INTEGER PRIMARY KEY,
    cnt     INTEGER NOT NULL,
    sum_amt INTEGER NOT NULL
)
"""

DDL_SUM_PROP = """
CREATE TABLE IF NOT EXISTS sum_prop (
    seq     INTEGER NOT NULL,
    grp     INTEGER NOT NULL,
    cnt     INTEGER NOT NULL,
    sum_amt INTEGER NOT NULL,
    PRIMARY KEY (seq, grp)
) WITHOUT ROWID
"""

DDL_POINT_LOG = """
CREATE TABLE IF NOT EXISTS point_log (
    seq          INTEGER PRIMARY KEY,
    state        TEXT NOT NULL,
    kind         TEXT NOT NULL,
    base_cnt     INTEGER NOT NULL,
    base_sum     INTEGER NOT NULL,
    sh_cnt       INTEGER NOT NULL,
    sh_sum       INTEGER NOT NULL,
    digest       TEXT NOT NULL,
    rows_added   INTEGER NOT NULL DEFAULT 0,
    note         TEXT,
    ts           REAL NOT NULL
)
"""

DDL_RCV_META = """
CREATE TABLE IF NOT EXISTS rcv_meta (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    published_seq    INTEGER NOT NULL,
    confirmed_points INTEGER NOT NULL,
    last_base_cnt    INTEGER,
    last_base_sum    INTEGER,
    last_digest      TEXT,
    last_action      TEXT,
    updated_ts       REAL
)
"""

DDL_SUM_PLAIN = """
CREATE TABLE IF NOT EXISTS sum_plain (
    grp     INTEGER PRIMARY KEY,
    cnt     INTEGER NOT NULL,
    sum_amt INTEGER NOT NULL
)
"""

DDL_LEG_SHADOW = """
CREATE TABLE IF NOT EXISTS leg_shadow (
    grp     INTEGER PRIMARY KEY,
    cnt     INTEGER NOT NULL,
    sum_amt INTEGER NOT NULL
)
"""

DDL_LEG_COUNTER = """
CREATE TABLE IF NOT EXISTS leg_counter (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    confirmed_count  INTEGER NOT NULL,
    last_seq         INTEGER NOT NULL
)
"""

SAFE_DDL = [
    DDL_REC,
    DDL_SUM_PUB,
    DDL_SUM_PROP,
    DDL_POINT_LOG,
    DDL_RCV_META,
    DDL_SUM_PLAIN,
]

LEGACY_DDL = [DDL_LEG_SHADOW, DDL_LEG_COUNTER]


def init_schema(db: apsw.Connection, *, include_legacy: bool = True) -> None:
    """Create every drill table.  Safe to call on an already initialised DB."""
    for statement in SAFE_DDL:
        db.execute(statement)
    if include_legacy:
        for statement in LEGACY_DDL:
            db.execute(statement)


# ---------------------------------------------------------------------------
# Aggregate truth and digests
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Aggregate:
    cnt: int
    sum_amt: int


def group_aggregates(db: apsw.Connection, table: str, *, seq: int | None = None) -> dict[int, Aggregate]:
    """Return ``{grp: (count, sum(amt))}`` for a summary-shaped table.

    For ``rec`` the amount column is ``amt``; for the shadow tables it is
    ``sum_amt`` with an explicit ``cnt``.  The ``table`` argument is only ever
    filled with constants from this module (never user input).
    """
    if table == "rec":
        rows = db.execute("SELECT grp, COUNT(*), COALESCE(SUM(amt), 0) FROM rec GROUP BY grp")
        return {int(grp): Aggregate(int(cnt), int(total)) for grp, cnt, total in rows}
    if table == "sum_prop":
        rows = db.execute(
            "SELECT grp, cnt, sum_amt FROM sum_prop WHERE seq = ? ORDER BY grp",
            (seq,),
        )
    else:
        rows = db.execute(
            f"SELECT grp, cnt, sum_amt FROM {table} ORDER BY grp"  # noqa: S608 - constant table
        )
    return {int(grp): Aggregate(int(cnt), int(total)) for grp, cnt, total in rows}


def canonical_digest(aggregates: dict[int, Aggregate]) -> str:
    """Stable sha256 over canonical per-group aggregates."""
    digest = hashlib.sha256()
    for grp in sorted(aggregates):
        agg = aggregates[grp]
        digest.update(f"{grp}:{agg.cnt}:{agg.sum_amt};".encode("utf-8"))
    return digest.hexdigest()


def truth_snapshot(db: apsw.Connection) -> tuple[dict[int, Aggregate], str, int, int]:
    """Authoritative logical state of the base table."""
    truth = group_aggregates(db, "rec")
    total_cnt = sum(a.cnt for a in truth.values())
    total_sum = sum(a.sum_amt for a in truth.values())
    return truth, canonical_digest(truth), total_cnt, total_sum


def shadow_snapshot(db: apsw.Connection, table: str = "sum_pub", *, seq: int | None = None):
    aggregates = group_aggregates(db, table, seq=seq)
    total_cnt = sum(a.cnt for a in aggregates.values())
    total_sum = sum(a.sum_amt for a in aggregates.values())
    return aggregates, canonical_digest(aggregates), total_cnt, total_sum


# ---------------------------------------------------------------------------
# Recovery store / protocol
# ---------------------------------------------------------------------------


@dataclass
class RecoveryReport:
    ok: bool = False
    published_before: int = 0
    published_after: int = 0
    confirm_count_before: int = 0
    confirm_count_after: int = 0
    actions: list[str] = field(default_factory=list)
    candidate_seq: int | None = None
    candidate_state: str | None = None
    truth_digest: str | None = None
    published_digest: str | None = None
    parallel_group_present: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "published_before": self.published_before,
            "published_after": self.published_after,
            "confirm_count_before": self.confirm_count_before,
            "confirm_count_after": self.confirm_count_after,
            "actions": self.actions,
            "candidate_seq": self.candidate_seq,
            "candidate_state": self.candidate_state,
            "truth_digest": self.truth_digest,
            "published_digest": self.published_digest,
            "parallel_group_present": self.parallel_group_present,
            "error": self.error,
        }


class RecoveryStore:
    """Drives the verified-point protocol and crash recovery."""

    def __init__(self, db: apsw.Connection):
        self.db = db

    # -- setup --------------------------------------------------------------

    def initialize_baseline(self, *, kind: str = "baseline", note: str = "initial verified point") -> int:
        """Create schema and publish seq=1 from the current contents of ``rec``.

        The database is expected to contain the fully loaded base table.  The
        operation runs in one transaction so the baseline point is atomic.
        """
        init_schema(self.db)
        truth, digest, total_cnt, total_sum = truth_snapshot(self.db)
        now = time.time()
        self.db.execute("BEGIN")
        try:
            self.db.execute("DELETE FROM sum_pub")
            self.db.execute("DELETE FROM sum_prop")
            self.db.execute("DELETE FROM point_log")
            self.db.execute("DELETE FROM rcv_meta")
            for grp in sorted(truth):
                agg = truth[grp]
                self.db.execute(
                    "INSERT INTO sum_pub(grp, cnt, sum_amt) VALUES (?, ?, ?)",
                    (grp, agg.cnt, agg.sum_amt),
                )
                self.db.execute(
                    "INSERT INTO sum_prop(seq, grp, cnt, sum_amt) VALUES (1, ?, ?, ?)",
                    (grp, agg.cnt, agg.sum_amt),
                )
            self.db.execute(
                "INSERT INTO point_log(seq, state, kind, base_cnt, base_sum, sh_cnt, sh_sum,"
                " digest, rows_added, note, ts) VALUES (1, 'confirmed', ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                (kind, total_cnt, total_sum, total_cnt, total_sum, digest, note, now),
            )
            self.db.execute(
                "INSERT INTO rcv_meta(id, published_seq, confirmed_points, last_base_cnt,"
                " last_base_sum, last_digest, last_action, updated_ts) VALUES (1, 1, 1, ?, ?, ?, 'baseline', ?)",
                (total_cnt, total_sum, digest, now),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

        # Legacy negative-control shadow starts from the same baseline.
        self._initialize_legacy_baseline(truth, total_cnt)
        return 1

    def _initialize_legacy_baseline(self, truth: dict[int, Aggregate], total_cnt: int) -> None:
        self.db.execute("DELETE FROM leg_shadow")
        self.db.execute("DELETE FROM leg_counter")
        for grp in sorted(truth):
            agg = truth[grp]
            self.db.execute(
                "INSERT INTO leg_shadow(grp, cnt, sum_amt) VALUES (?, ?, ?)",
                (grp, agg.cnt, agg.sum_amt),
            )
        self.db.execute("INSERT INTO leg_counter(id, confirmed_count, last_seq) VALUES (1, 1, 1)")

    # -- read side ----------------------------------------------------------

    def meta(self) -> tuple[int, int] | None:
        row = self.db.execute("SELECT published_seq, confirmed_points FROM rcv_meta WHERE id = 1").fetchone()
        return None if row is None else (int(row[0]), int(row[1]))

    def published_digest(self) -> str | None:
        row = self.db.execute("SELECT last_digest FROM rcv_meta WHERE id = 1").fetchone()
        return None if row is None else row[0]

    def confirmed_count_rows(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM point_log WHERE state = 'confirmed'").fetchone()[0])

    # -- write side (used by the drill writer) ------------------------------

    def next_seq(self) -> int:
        row = self.db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM point_log").fetchone()
        return int(row[0])

    def insert_proposal(self, seq: int, kind: str, rows_added: int, note: str) -> dict[str, Any]:
        """Write a candidate point inside the caller's open transaction.

        Copies the *current* authoritative aggregates (which include the
        caller's own uncommitted ``rec`` changes) into ``sum_prop`` and records
        a ``proposed`` ledger row.  Must be called while a transaction is open
        on ``self.db``.
        """
        truth, digest, total_cnt, total_sum = truth_snapshot(self.db)
        for grp in sorted(truth):
            agg = truth[grp]
            self.db.execute(
                "INSERT INTO sum_prop(seq, grp, cnt, sum_amt) VALUES (?, ?, ?, ?)",
                (seq, grp, agg.cnt, agg.sum_amt),
            )
        prop_agg, prop_digest, prop_cnt, prop_sum = shadow_snapshot(self.db, "sum_prop", seq=seq)
        if prop_digest != digest or prop_cnt != total_cnt or prop_sum != total_sum:
            raise RuntimeError("proposal shadow does not match base truth inside transaction")
        self.db.execute(
            "INSERT INTO point_log(seq, state, kind, base_cnt, base_sum, sh_cnt, sh_sum,"
            " digest, rows_added, note, ts) VALUES (?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, kind, total_cnt, total_sum, prop_cnt, prop_sum, digest, rows_added, note, time.time()),
        )
        return {
            "seq": seq,
            "digest": digest,
            "base_cnt": total_cnt,
            "base_sum": total_sum,
            "shadow_cnt": prop_cnt,
            "shadow_sum": prop_sum,
            "groups": len(truth),
        }

    def confirm_proposal(self, seq: int, *, action_if_mismatch: str = "rebuild") -> dict[str, Any]:
        """Confirm a proposal in a fresh atomic transaction.

        Verifies the proposal digests against the current base truth.  On match
        the candidate becomes ``sum_pub`` and the pointer advances.  On mismatch
        (a half/stale point plus a later committed parallel write) the proposal
        is marked superseded and the shadow is rebuilt into a new verified
        point.
        """
        proposal = self.db.execute(
            "SELECT state, digest, base_cnt, base_sum FROM point_log WHERE seq = ?", (seq,)
        ).fetchone()
        if proposal is None:
            raise KeyError(f"no proposal seq={seq}")
        truth, digest, total_cnt, total_sum = truth_snapshot(self.db)
        now = time.time()
        if proposal[1] == digest:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("DELETE FROM sum_pub")
                self.db.execute(
                    "INSERT INTO sum_pub(grp, cnt, sum_amt) SELECT grp, cnt, sum_amt FROM sum_prop WHERE seq = ?",
                    (seq,),
                )
                self.db.execute("UPDATE point_log SET state = 'confirmed', ts = ? WHERE seq = ?", (now, seq))
                self.db.execute(
                    "UPDATE rcv_meta SET published_seq = ?, confirmed_points = confirmed_points + 1,"
                    " last_base_cnt = ?, last_base_sum = ?, last_digest = ?, last_action = 'promoted',"
                    " updated_ts = ? WHERE id = 1",
                    (seq, total_cnt, total_sum, digest, now),
                )
                self.db.execute("DELETE FROM sum_prop WHERE seq <> ?", (seq,))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            return {"action": "promoted", "published_seq": seq, "digest": digest}

        # Mismatch: the candidate is a half/stale point.  Rebuild a fresh point
        # from authoritative data in one atomic transaction.
        if action_if_mismatch != "rebuild":
            raise RuntimeError(f"proposal {seq} mismatches truth and rebuild disabled")
        return self._rebuild_publish(
            reason=f"proposal_{seq}_mismatch",
            mark_seq=seq,
            mark_state="superseded",
            action="rebuilt_mismatched_proposal",
        )

    def _rebuild_publish(
        self,
        *,
        reason: str,
        mark_seq: int | None = None,
        mark_state: str = "rejected",
        action: str = "rebuilt_from_base",
    ) -> dict[str, Any]:
        truth, digest, total_cnt, total_sum = truth_snapshot(self.db)
        new_seq = self.next_seq()
        now = time.time()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if mark_seq is not None:
                self.db.execute(
                    "UPDATE point_log SET state = ?, note = COALESCE(note,'') || ? WHERE seq = ?",
                    (mark_state, f" [{reason}]", mark_seq),
                )
            self.db.execute("DELETE FROM sum_pub")
            self.db.execute("DELETE FROM sum_prop")
            for grp in sorted(truth):
                agg = truth[grp]
                self.db.execute(
                    "INSERT INTO sum_pub(grp, cnt, sum_amt) VALUES (?, ?, ?)",
                    (grp, agg.cnt, agg.sum_amt),
                )
                self.db.execute(
                    "INSERT INTO sum_prop(seq, grp, cnt, sum_amt) VALUES (?, ?, ?, ?)",
                    (new_seq, grp, agg.cnt, agg.sum_amt),
                )
            self.db.execute(
                "INSERT INTO point_log(seq, state, kind, base_cnt, base_sum, sh_cnt, sh_sum,"
                " digest, rows_added, note, ts) VALUES (?, 'confirmed', 'recovered', ?, ?, ?, ?, ?, 0, ?, ?)",
                (new_seq, total_cnt, total_sum, total_cnt, total_sum, digest, reason, now),
            )
            self.db.execute(
                "UPDATE rcv_meta SET published_seq = ?, confirmed_points = confirmed_points + 1,"
                " last_base_cnt = ?, last_base_sum = ?, last_digest = ?, last_action = ?,"
                " updated_ts = ? WHERE id = 1",
                (new_seq, total_cnt, total_sum, digest, action, now),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return {"action": action, "published_seq": new_seq, "digest": digest, "reason": reason}

    # -- recovery (independent process entry point) -------------------------

    def recover(self) -> RecoveryReport:
        """Reconcile the database to one verified logical point.

        Idempotent.  Safe to call in a freshly opened process after a crash.
        """
        report = RecoveryReport()
        init_schema(self.db)
        meta = self.meta()
        if meta is None:
            # No protocol state at all: publish the current base as point 1.
            self.initialize_baseline(note="recovery baseline")
            meta = self.meta()
            report.actions.append("initialized_baseline")
        assert meta is not None
        report.published_before, report.confirm_count_before = meta

        truth, digest, total_cnt, total_sum = truth_snapshot(self.db)
        report.truth_digest = digest
        report.parallel_group_present = bool(
            self.db.execute("SELECT 1 FROM rec WHERE grp = ? LIMIT 1", (PARALLEL_GROUP,)).fetchone()
        )

        # Unpublished proposals (crash between apply and confirm).
        candidates = list(
            self.db.execute("SELECT seq, state, digest FROM point_log WHERE state = 'proposed' ORDER BY seq")
        )
        if candidates:
            seq, state, prop_digest = candidates[-1]
            report.candidate_seq = int(seq)
            report.candidate_state = state
            if prop_digest == digest:
                result = self.confirm_proposal(int(seq))
                report.actions.append(f"promoted_proposal_{seq}")
                report.published_after = int(result["published_seq"])
            else:
                result = self.confirm_proposal(int(seq))
                report.actions.append(f"rebuilt_after_stale_proposal_{seq}")
                report.published_after = int(result["published_seq"])
        else:
            # No proposal survived.  The published point may still be behind
            # authoritative truth (crash inside the applying transaction was
            # rolled back, followed by a committed parallel write).
            pub_digest = self.published_digest()
            report.published_digest = pub_digest
            if pub_digest != digest:
                result = self._rebuild_publish(
                    reason="recovery_detects_base_ahead_of_published",
                    action="rebuilt_after_crash_rollback",
                )
                report.actions.append("rebuilt_base_ahead")
                report.published_after = int(result["published_seq"])
            else:
                report.actions.append("clean_verified")
                report.published_after = report.published_before

        meta_after = self.meta()
        assert meta_after is not None
        report.confirm_count_after = meta_after[1]
        report.published_digest = self.published_digest()
        report.ok = report.published_digest == digest
        return report

    # -- three-way verification --------------------------------------------

    def three_way_check(self, vtable_rows: Iterable[tuple[int, int, int, int]]) -> dict[str, Any]:
        """Compare base truth, virtual table rows and confirmation marker."""
        truth, digest, base_cnt, base_sum = truth_snapshot(self.db)
        meta = self.meta()
        if meta is None:
            return {"all_three_agree": False, "error": "rcv_meta missing"}
        published_seq, confirm_count = meta

        vt: dict[int, Aggregate] = {}
        seq_values: set[int] = set()
        for grp, cnt, total, point_seq in vtable_rows:
            vt[int(grp)] = Aggregate(int(cnt), int(total))
            seq_values.add(int(point_seq))

        vt_cnt = sum(a.cnt for a in vt.values())
        vt_sum = sum(a.sum_amt for a in vt.values())
        vt_digest = canonical_digest(vt)

        log_row = self.db.execute(
            "SELECT state, base_cnt, base_sum, sh_cnt, sh_sum, digest FROM point_log WHERE seq = ?",
            (published_seq,),
        ).fetchone()
        confirmed_rows = self.confirmed_count_rows()

        checks = {
            "vtable_matches_base_groups": vt == truth,
            "vtable_digest_matches_base": vt_digest == digest,
            "vtable_totals_match_base": (vt_cnt, vt_sum) == (base_cnt, base_sum),
            "vtable_point_seq_is_published": seq_values == {published_seq},
            "confirmation_log_is_confirmed": log_row is not None and log_row[0] == "confirmed",
            "confirmation_digest_matches_base": log_row is not None and log_row[5] == digest,
            "confirmation_totals_match_base": log_row is not None
            and (int(log_row[1]), int(log_row[2])) == (base_cnt, base_sum)
            and (int(log_row[3]), int(log_row[4])) == (base_cnt, base_sum),
            "confirm_count_consistent": confirmed_rows == confirm_count,
        }
        all_agree = all(checks.values())
        return {
            "all_three_agree": all_agree,
            "checks": checks,
            "base": {"groups": len(truth), "cnt": base_cnt, "sum": base_sum, "digest": digest},
            "vtable": {
                "groups": len(vt),
                "cnt": vt_cnt,
                "sum": vt_sum,
                "digest": vt_digest,
                "point_seqs": sorted(seq_values),
            },
            "confirmation": {
                "published_seq": published_seq,
                "confirmed_points": confirm_count,
                "confirmed_log_rows": confirmed_rows,
                "log_state": None if log_row is None else log_row[0],
                "log_digest": None if log_row is None else log_row[5],
            },
            "deltas": {
                "vtable_minus_base_cnt": vt_cnt - base_cnt,
                "vtable_minus_base_sum": vt_sum - base_sum,
            },
        }


# ---------------------------------------------------------------------------
# APSW virtual tables
# ---------------------------------------------------------------------------


class _RecoveryCursor:
    def __init__(self, db: apsw.Connection, use_pointer: bool):
        self.db = db
        self.use_pointer = use_pointer
        self.rows: list[tuple] = []
        self.index = 0

    def Filter(self, indexnum: int = 0, indexname: str | None = None, constraintargs: tuple | None = None) -> None:
        constraintargs = constraintargs or ()
        grp_eq = constraintargs[0] if constraintargs else None
        if self.use_pointer:
            sql = (
                "SELECT p.grp, p.cnt, p.sum_amt, m.published_seq "
                "FROM sum_pub AS p CROSS JOIN rcv_meta AS m "
                "WHERE m.id = 1"
            )
            params: tuple = ()
            if grp_eq is not None:
                sql += " AND p.grp = ?"
                params = (int(grp_eq),)
            sql += " ORDER BY p.grp"
        else:
            sql = "SELECT grp, cnt, sum_amt, NULL FROM sum_plain WHERE 1=1"
            params = ()
            if grp_eq is not None:
                sql += " AND grp = ?"
                params = (int(grp_eq),)
            sql += " ORDER BY grp"
        self.rows = list(self.db.execute(sql, params))
        self.index = 0

    def Eof(self) -> bool:
        return self.index >= len(self.rows)

    def Rowid(self) -> int:
        return int(self.rows[self.index][0])

    def Column(self, number: int) -> Any:
        return self.rows[self.index][number]

    def Next(self) -> None:
        self.index += 1

    def Close(self) -> None:
        self.rows = []


class RecoverySummaryTable:
    """VTTable backed by the confirmed ``sum_pub`` + pointer."""

    def __init__(self, db: apsw.Connection, tablename: str):
        self.db = db
        self.tablename = tablename

    def BestIndex(self, constraints, orderbys):  # noqa: ANN001
        used: list[Any] = []
        for col, op in constraints:
            if col == 0 and op == apsw.SQLITE_INDEX_CONSTRAINT_EQ:
                used.append(0)
            else:
                used.append(None)
        return (used, 0, "grp_eq", False, 100)

    def Open(self):
        return _RecoveryCursor(self.db, use_pointer=True)

    def Disconnect(self) -> None:
        return None

    Destroy = Disconnect


class PlainSummaryTable:
    """Feature-off baseline: same vtable shape over a plain shadow table."""

    def __init__(self, db: apsw.Connection, tablename: str):
        self.db = db
        self.tablename = tablename

    def BestIndex(self, constraints, orderbys):  # noqa: ANN001
        used: list[Any] = []
        for col, op in constraints:
            if col == 0 and op == apsw.SQLITE_INDEX_CONSTRAINT_EQ:
                used.append(0)
            else:
                used.append(None)
        return (used, 0, "grp_eq", False, 100)

    def Open(self):
        return _RecoveryCursor(self.db, use_pointer=False)

    def Disconnect(self) -> None:
        return None

    Destroy = Disconnect


class RecoverySummaryModule:
    """``CREATE VIRTUAL TABLE ... USING w20_recovery()``."""

    MODULE_NAME = "w20_recovery"

    def Create(self, connection, modulename, dbname, tablename, *args):
        schema = (
            f'CREATE TABLE "{tablename}" ('
            "grp INTEGER, record_count INTEGER, amount_total INTEGER, point_seq INTEGER)"
        )
        return schema, RecoverySummaryTable(connection, tablename)

    Connect = Create


class PlainSummaryModule:
    """``CREATE VIRTUAL TABLE ... USING w20_plain()`` (no recovery feature)."""

    MODULE_NAME = "w20_plain"

    def Create(self, connection, modulename, dbname, tablename, *args):
        schema = f'CREATE TABLE "{tablename}" (' "grp INTEGER, record_count INTEGER, amount_total INTEGER)"
        return schema, PlainSummaryTable(connection, tablename)

    Connect = Create


# ---------------------------------------------------------------------------
# Legacy (buggy) virtual table and premature-publish helper
# ---------------------------------------------------------------------------


class LegacyCursor:
    def __init__(self, db: apsw.Connection):
        self.db = db
        self.rows: list[tuple] = []
        self.index = 0

    def Filter(self, indexnum: int = 0, indexname: str | None = None, constraintargs: tuple | None = None) -> None:
        constraintargs = constraintargs or ()
        grp_eq = constraintargs[0] if constraintargs else None
        if grp_eq is not None:
            self.rows = list(
                self.db.execute(
                    "SELECT grp, cnt, sum_amt FROM leg_shadow WHERE grp = ? ORDER BY grp",
                    (int(grp_eq),),
                )
            )
        else:
            self.rows = list(self.db.execute("SELECT grp, cnt, sum_amt FROM leg_shadow ORDER BY grp"))
        self.index = 0

    def Eof(self) -> bool:
        return self.index >= len(self.rows)

    def Rowid(self) -> int:
        return int(self.rows[self.index][0])

    def Column(self, number: int) -> Any:
        return self.rows[self.index][number]

    def Next(self) -> None:
        self.index += 1

    def Close(self) -> None:
        self.rows = []


class LegacySummaryTable:
    def __init__(self, db: apsw.Connection, tablename: str):
        self.db = db
        self.tablename = tablename

    def BestIndex(self, constraints, orderbys):  # noqa: ANN001
        used: list[Any] = []
        for col, op in constraints:
            if col == 0 and op == apsw.SQLITE_INDEX_CONSTRAINT_EQ:
                used.append(0)
            else:
                used.append(None)
        return (used, 0, "grp_eq", False, 100)

    def Open(self):
        return LegacyCursor(self.db)

    def Disconnect(self) -> None:
        return None

    Destroy = Disconnect


class LegacySummaryModule:
    """The naive module: reads the unguarded legacy shadow table."""

    MODULE_NAME = "w20_legacy"

    def Create(self, connection, modulename, dbname, tablename, *args):
        schema = f'CREATE TABLE "{tablename}" (grp INTEGER, record_count INTEGER, amount_total INTEGER)'
        return schema, LegacySummaryTable(connection, tablename)

    Connect = Create


def legacy_publish_batch(pub: apsw.Connection, group: int, cnt: int, total: int) -> None:
    """Premature out-of-band shadow + confirmation publish (the bug).

    Uses a *separate* connection and its own committed transaction, so the
    increment is durable and visible to readers while the caller's outer main
    transaction has not committed (and may yet roll back / be killed).
    """
    pub.execute("BEGIN")
    try:
        pub.execute(
            "INSERT INTO leg_shadow(grp, cnt, sum_amt) VALUES (?, ?, ?) "
            "ON CONFLICT(grp) DO UPDATE SET cnt = leg_shadow.cnt + excluded.cnt,"
            " sum_amt = leg_shadow.sum_amt + excluded.sum_amt",
            (group, cnt, total),
        )
        pub.execute(
            "UPDATE leg_counter SET confirmed_count = confirmed_count + 1, last_seq = last_seq + 1 " "WHERE id = 1"
        )
        pub.execute("COMMIT")
    except BaseException:
        pub.execute("ROLLBACK")
        raise


def register_modules(db: apsw.Connection, *, which: Iterable[str] = ("recovery", "plain", "legacy")) -> None:
    modules = {
        "recovery": RecoverySummaryModule(),
        "plain": PlainSummaryModule(),
        "legacy": LegacySummaryModule(),
    }
    for name in which:
        db.create_module(modules[name].MODULE_NAME, modules[name])


def open_database(path: str, *, busy_timeout_ms: int = 30000) -> apsw.Connection:
    db = apsw.Connection(path)
    db.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    db.execute("PRAGMA foreign_keys = ON")
    return db


def hard_exit(code: int) -> None:
    """Abnormal process exit without flushing Python buffers/finally blocks.

    ``os._exit`` mirrors a kill/power loss at the injected fault point: SQLite
    locks held by the process are released by the OS and WAL recovery runs on
    the next open.
    """
    import os

    os._exit(code)  # noqa: PLE0253 - intentional fault injection
