"""Deterministic recovery for in-doubt dual-backend batches.

The two PostgreSQL servers only expose *local* facts: their own
``pg_prepared_xacts`` catalog and their own journal rows.  Recovery merges the
per-side facts by the globally unique ``batch_id`` and applies one fixed rule:

* a durable ``decision='COMMIT'`` journal record on any participant means the
  coordinator reached its commit point (all sides had prepared); every still
  prepared GID is ``COMMIT PREPARED`` and the committed payload is verified on
  every authority;
* otherwise the coordinator never reached the commit point (the prepare-phase
  disconnect / crash case): every still prepared GID is ``ROLLBACK PREPARED``
  and the batch's rows must be absent from every authority.

This distinguishes "prepared then link dropped" from "commit confirmation
lost" without guessing from visible business rows (a prepared-but-uncommitted
row is invisible, exactly like a rolled-back one).  Matching is always
``(side, exact GID)`` against that side's journal, so identical local GIDs on
old and new (for example both ``txn-777``) can never cross actions.

The procedure is idempotent: a second pass finds no prepared GIDs and only
re-verifies durable state.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from .backend import LedgerBackend
from .identity import Side
from .models import Flow
from .coordinator import DECISION_COMMIT, DECISION_ABORT, PHASE_RECOVERED

log = logging.getLogger("ledger.recovery")


def decide_outcome(rows_by_side: dict[str, dict[str, Any]]) -> tuple[str, str]:
    """Pure decision rule over merged journal rows for one batch."""

    commit_sides = [
        side for side, row in rows_by_side.items()
        if (row or {}).get("decision") == DECISION_COMMIT
    ]
    abort_sides = [
        side for side, row in rows_by_side.items()
        if (row or {}).get("decision") == DECISION_ABORT
    ]
    if commit_sides:
        return (
            DECISION_COMMIT,
            "durable COMMIT decision on side(s): " + ",".join(sorted(commit_sides)),
        )
    if abort_sides and not commit_sides:
        return DECISION_ABORT, "durable ABORT decision recorded"
    return (
        DECISION_ABORT,
        "no durable COMMIT decision (prepare-phase interruption) -> deterministic abort",
    )


@dataclass
class ActionRecord:
    side: str
    gid: str
    batch_id: Optional[str]
    chosen_outcome: str
    resolution: str          # resolved | already_gone | not_prepared | unattributed
    sql_action: str          # COMMIT_PREPARED | ROLLBACK_PREPARED | NONE
    detail: str = ""


@dataclass
class BatchRecovery:
    batch_id: str
    outcome: str
    reason: str
    sides: dict[str, dict[str, Any]] = field(default_factory=dict)
    verified: bool = False
    verification_detail: str = ""


@dataclass
class RecoveryReport:
    pass_index: int
    prepared_seen: dict[str, list[str]]
    unattributed: list[dict[str, str]]
    actions: list[ActionRecord]
    batches: dict[str, BatchRecovery]
    verification_failures: list[str]
    ok: bool
    prepared_after: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pass_index": self.pass_index,
            "prepared_seen": self.prepared_seen,
            "prepared_after": self.prepared_after,
            "unattributed": self.unattributed,
            "actions": [asdict(a) for a in self.actions],
            "batches": {
                bid: {
                    "outcome": b.outcome,
                    "reason": b.reason,
                    "verified": b.verified,
                    "verification_detail": b.verification_detail,
                    "sides": b.sides,
                }
                for bid, b in self.batches.items()
            },
            "verification_failures": self.verification_failures,
            "ok": self.ok,
        }

    def summary(self) -> str:
        lines = [
            f"recovery pass {self.pass_index}: "
            f"batches={len(self.batches)} actions={len(self.actions)} "
            f"unattributed={len(self.unattributed)} "
            f"failures={len(self.verification_failures)} ok={self.ok}"
        ]
        for action in self.actions:
            lines.append(
                f"  {action.side:3s} {action.sql_action:16s} "
                f"gid={action.gid} batch={action.batch_id} -> {action.resolution}"
            )
        for failure in self.verification_failures:
            lines.append("  VERIFY-FAIL " + failure)
        for item in self.unattributed:
            lines.append(f"  UNATTRIBUTED {item}")
        return "\n".join(lines)


class RecoveryService:
    def __init__(self, backends: dict[Side, LedgerBackend]) -> None:
        self.backends = backends

    @classmethod
    def from_env(cls) -> "RecoveryService":
        return cls(
            {
                Side.OLD: LedgerBackend.from_env(Side.OLD),
                Side.NEW: LedgerBackend.from_env(Side.NEW),
            }
        )

    def dispose(self) -> None:
        for backend in self.backends.values():
            backend.dispose()

    def recover(self, pass_index: int = 1) -> RecoveryReport:
        prepared_info: dict[Side, list[dict[str, Any]]] = {}
        prepared_gids: dict[Side, set[str]] = {}
        journals: dict[Side, list[dict[str, Any]]] = {}
        gid_index: dict[Side, dict[str, dict[str, Any]]] = {}
        for side, backend in self.backends.items():
            prepared_info[side] = backend.list_prepared()
            prepared_gids[side] = {row["gid"] for row in prepared_info[side]}
            journals[side] = backend.list_journal()
            gid_index[side] = {row["gid"]: row for row in journals[side]}

        report = RecoveryReport(
            pass_index=pass_index,
            prepared_seen={s.value: sorted(prepared_gids[s]) for s in Side},
            unattributed=[],
            actions=[],
            batches={},
            verification_failures=[],
            ok=True,
        )

        # 1) Attribute every prepared GID to a journal row on the SAME side.
        for side in Side:
            backend = self.backends[side]
            for gid in sorted(prepared_gids[side]):
                row = gid_index[side].get(gid)
                if row is None:
                    item = {"side": side.value, "gid": gid}
                    report.unattributed.append(item)
                    report.actions.append(
                        ActionRecord(
                            side=side.value, gid=gid, batch_id=None,
                            chosen_outcome="UNKNOWN", resolution="unattributed",
                            sql_action="NONE",
                            detail="no journal attribution; left untouched",
                        )
                    )
                    backend.record_event(
                        "UNATTRIBUTED", gid=gid,
                        detail="prepared xact without journal row; not resolved",
                    )
                    report.ok = False

        # 2) Merge journal rows by global batch id.
        batch_rows: dict[str, dict[str, dict[str, Any]]] = {}
        for side in Side:
            for row in journals[side]:
                batch_rows.setdefault(row["batch_id"], {})[side.value] = row

        # Include batches that only appear as prepared (defensive; normally
        # impossible because PLANNED is committed before prepare).
        for side in Side:
            for gid in prepared_gids[side]:
                if gid not in gid_index[side]:
                    continue
                row = gid_index[side][gid]
                batch_rows.setdefault(row["batch_id"], {})[side.value] = row

        # 3) Decide and resolve each batch, side by side.
        for batch_id in sorted(batch_rows):
            rows_by_side = batch_rows[batch_id]
            outcome, reason = decide_outcome(rows_by_side)
            batch_rec = BatchRecovery(
                batch_id=batch_id, outcome=outcome, reason=reason
            )

            for side_value, row in sorted(rows_by_side.items()):
                side = Side(side_value)
                backend = self.backends[side]
                gid = row["gid"]
                is_prepared = gid in prepared_gids[side]
                side_state: dict[str, Any] = {
                    "gid": gid,
                    "journal_phase": row.get("phase"),
                    "journal_decision": row.get("decision"),
                    "currently_prepared": is_prepared,
                    "local_no": row.get("local_no"),
                }

                if is_prepared:
                    commit = outcome == DECISION_COMMIT
                    resolution = backend.resolve_prepared(gid, commit=commit)
                    sql_action = (
                        "COMMIT_PREPARED" if commit else "ROLLBACK_PREPARED"
                    )
                    backend.record_event(
                        sql_action,
                        batch_id=batch_id,
                        gid=gid,
                        detail=f"recovery pass {pass_index}: {reason}",
                    )
                    batch_rec.sides[side_value] = {
                        **side_state,
                        "resolution": resolution,
                        "sql_action": sql_action,
                    }
                    report.actions.append(
                        ActionRecord(
                            side=side_value, gid=gid, batch_id=batch_id,
                            chosen_outcome=outcome, resolution=resolution,
                            sql_action=sql_action,
                            detail=reason,
                        )
                    )
                else:
                    batch_rec.sides[side_value] = {
                        **side_state,
                        "resolution": "not_prepared",
                        "sql_action": "NONE",
                    }
                    report.actions.append(
                        ActionRecord(
                            side=side_value, gid=gid, batch_id=batch_id,
                            chosen_outcome=outcome, resolution="not_prepared",
                            sql_action="NONE",
                            detail="already finalized before recovery pass",
                        )
                    )

                with _suppress_exception():
                    backend.update_decision(batch_id, outcome, PHASE_RECOVERED)

            # 4) Verify durable business truth on every participating side.
            verified, detail = self._verify_batch(batch_rec, rows_by_side, outcome)
            batch_rec.verified = verified
            batch_rec.verification_detail = detail
            if not verified:
                report.verification_failures.append(
                    f"batch {batch_id} outcome={outcome}: {detail}"
                )
                report.ok = False
            report.batches[batch_id] = batch_rec

        # A clean recovery must leave the prepared catalog empty.
        remaining = {
            side.value: self.backends[side].prepared_gids() for side in Side
        }
        report.prepared_after = remaining  # type: ignore[attr-defined]
        for side_value, gids in remaining.items():
            if gids:
                report.ok = False
                report.verification_failures.append(
                    f"{side_value}: {len(gids)} prepared xacts remain after recovery: {gids}"
                )
        if report.unattributed:
            report.ok = False
        return report

    def _verify_batch(
        self,
        batch_rec: BatchRecovery,
        rows_by_side: dict[str, dict[str, Any]],
        outcome: str,
    ) -> tuple[bool, str]:
        expected_flows: list[Flow] = []
        payload_json = None
        for row in rows_by_side.values():
            if row.get("payload_json"):
                payload_json = row["payload_json"]
                break
        if payload_json:
            import json

            for item in json.loads(payload_json):
                expected_flows.append(
                    Flow(
                        flow_id=item["flow_id"],
                        account=item["account"],
                        amount=int(item["amount"]),
                        seq=int(item["seq"]),
                    )
                )
        expected = {
            (f.flow_id, f.account, int(f.amount), int(f.seq)) for f in expected_flows
        }

        details = []
        all_ok = True
        for side_value in sorted(rows_by_side):
            backend = self.backends[Side(side_value)]
            actual_rows = backend.fetch_flows(batch_rec.batch_id)
            actual = {
                (r["flow_id"], r["account"], int(r["amount"]), int(r["seq"]))
                for r in actual_rows
            }
            if outcome == DECISION_COMMIT:
                if actual != expected:
                    all_ok = False
                    missing = expected - actual
                    extra = actual - expected
                    details.append(
                        f"{side_value}: payload mismatch "
                        f"(missing={sorted(missing)[:3]}, extra={sorted(extra)[:3]}, "
                        f"count={len(actual)}/{len(expected)})"
                    )
                else:
                    details.append(f"{side_value}: {len(actual)} flows intact")
            else:
                if actual:
                    all_ok = False
                    details.append(
                        f"{side_value}: aborted batch still visible "
                        f"({len(actual)} rows)"
                    )
                else:
                    details.append(f"{side_value}: no rows visible (canceled)")
        return all_ok, "; ".join(details)


class _suppress_exception:
    def __enter__(self):
        return None

    def __exit__(self, exc_type, exc, tb):
        return True


def recover_all(
    old: LedgerBackend, new: LedgerBackend, pass_index: int = 1
) -> RecoveryReport:
    return RecoveryService({Side.OLD: old, Side.NEW: new}).recover(pass_index)
