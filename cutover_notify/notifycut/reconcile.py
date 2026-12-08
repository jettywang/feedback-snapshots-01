"""Data-criteria reconciliation against the actual persisted rows.

This is the acceptance oracle for SS-261208-T14:

* every expected rolled-back savepoint credential is absent from BOTH
  PostgreSQL databases and has ZERO notifications;
* every confirmed committed credential has exactly one row in its authoritative
  database and exactly one notification in the consumer ledger, with matching
  event id and alias;
* no ledger notification references a credential that was never persisted.
"""
from django.db import connections

from .models import EventRecord


def collect_db_rows(run_id):
    db = {}
    per_alias_counts = {}
    for alias in ("old", "new"):
        rows = list(
            EventRecord.objects.using(alias).filter(run_id=run_id)
            .values("event_id", "credential", "alias", "notify_state", "kind",
                    "phase")
        )
        per_alias_counts[alias] = len(rows)
        for row in rows:
            db[row["credential"]] = {
                "event_id": str(row["event_id"]),
                "alias": alias,
                "recorded_alias": row["alias"],
                "notify_state": row["notify_state"],
                "kind": row["kind"],
                "phase": row["phase"],
            }
    return db, per_alias_counts


def collect_ledger_rows(ledger, run_id):
    by_credential = {}
    for row in ledger.rows(run_id=run_id):
        by_credential.setdefault(row["credential"], []).append(row)
    return by_credential


def reconcile(run_id, expectations, ledger, latency_base=None,
               latency_cut=None, latency_limit_ms=120.0):
    checks = []

    def check(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)[:600]})
        return ok

    db, per_alias = collect_db_rows(run_id)
    notified = collect_ledger_rows(ledger, run_id)

    # 1. Rolled-back savepoint records: no row, no notification.
    rollback_violations = []
    for credential, alias in sorted(expectations.rolled_back.items()):
        in_db = credential in db
        notif_count = len(notified.get(credential, []))
        if in_db or notif_count != 0:
            rollback_violations.append(
                f"{credential}(expected@{alias}): db_row={in_db} "
                f"notifications={notif_count}"
            )
    check(
        "rolled_back_savepoints_have_no_row_and_no_notification",
        not rollback_violations,
        f"rolled_credentials={len(expectations.rolled_back)} "
        f"violations={rollback_violations[:5]}",
    )

    # 2. Every confirmed commit: exactly one DB row + exactly one notification,
    #    with matching identity and alias.
    commit_violations = []
    matched = 0
    for credential, expected in sorted(expectations.committed.items()):
        db_row = db.get(credential)
        notes = notified.get(credential, [])
        problems = []
        if db_row is None:
            problems.append("missing_db_row")
        if len(notes) != 1:
            problems.append(f"notification_count={len(notes)}")
        if db_row is not None and notes:
            note = notes[0]
            if note["event_id"] != db_row["event_id"]:
                problems.append("event_id_mismatch")
            if note["alias"] != db_row["alias"]:
                problems.append(
                    f"alias_mismatch note={note['alias']} db={db_row['alias']}"
                )
            if expected.get("alias") and db_row["alias"] != expected["alias"]:
                problems.append(
                    f"routed_to_{db_row['alias']}_expected_{expected['alias']}"
                )
        if problems:
            commit_violations.append(f"{credential}: {';'.join(problems)}")
        else:
            matched += 1
    check(
        "every_confirmed_commit_has_exactly_one_matching_notification",
        not commit_violations,
        f"committed_credentials={len(expectations.committed)} "
        f"matched={matched} violations={commit_violations[:8]}",
    )

    # 3. No phantom notifications / orphan ledger entries beyond expectations.
    phantom = sorted(set(notified) - set(db))
    check(
        "no_notification_without_persisted_row",
        not phantom,
        f"ledger_credentials={len(notified)} db_credentials={len(db)} "
        f"phantom={phantom[:8]}",
    )

    # 4. Global exactly-once counts.
    duplicate_notifications = {
        cred: len(rows) for cred, rows in notified.items() if len(rows) != 1
    }
    check(
        "notification_ledger_has_one_row_per_event_id",
        not duplicate_notifications,
        f"duplicate_credentials={list(duplicate_notifications)[:8]}",
    )
    check(
        "db_and_notification_credential_sets_match",
        set(db) == set(notified),
        f"db={len(db)} notified={len(notified)} "
        f"db_only={sorted(set(db) - set(notified))[:5]} "
        f"note_only={sorted(set(notified) - set(db))[:5]}",
    )

    # 5. Latency budget: cutover P99 may exceed baseline P99 by at most 120ms.
    latency = {"baseline": latency_base or {}, "cutover": latency_cut or {}}
    base_p99 = (latency_base or {}).get("p99_ms")
    cut_p99 = (latency_cut or {}).get("p99_ms")
    if base_p99 is not None and cut_p99 is not None:
        delta = round(cut_p99 - base_p99, 3)
        check(
            "p99_latency_cutover_within_120ms_of_baseline",
            delta <= latency_limit_ms,
            f"baseline_p99={base_p99}ms cutover_p99={cut_p99}ms delta={delta}ms "
            f"limit=+{latency_limit_ms}ms",
        )
    else:
        check("p99_latency_comparable", False,
              f"missing samples baseline={base_p99} cutover={cut_p99}")
        delta = None

    hard_ok = all(item["ok"] for item in checks)
    return {
        "pass": hard_ok,
        "checks": checks,
        "counts": {
            "db_rows_old": per_alias.get("old", 0),
            "db_rows_new": per_alias.get("new", 0),
            "db_credentials": len(db),
            "expected_committed": len(expectations.committed),
            "expected_rolled_back": len(expectations.rolled_back),
            "ledger_credentials": len(notified),
            "matched_committed": matched,
        },
        "latency": latency,
        "latency_delta_p99_ms": delta if 'delta' in locals() else None,
    }
