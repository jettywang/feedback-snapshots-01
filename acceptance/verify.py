"""Aggregate acceptance evidence into a deterministic PASS/FAIL verdict."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ledger.backend import LedgerBackend
from acceptance.harness import (
    FAULTS_DIR,
    STATS_DIR,
    N_FLOWS,
    WAVE_BATCHES,
    STATE_DIR,
    now_iso,
    write_json,
)

FAULT_NAMES = ["fault-a", "fault-a2", "fault-b", "collision"]
WAVES = 2
PEERS = 3


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_artifacts() -> tuple[dict[str, dict], list[dict]]:
    manifests: dict[str, dict] = {}
    for name in FAULT_NAMES:
        path = FAULTS_DIR / f"{name}.json"
        if path.is_file():
            manifests[name] = _load_json(path)
    stats: list[dict] = []
    for path in sorted(STATS_DIR.glob("peer*-wave*.json")):
        stats.append(_load_json(path))
    reports: dict[int, dict] = {}
    for pass_index in (1, 2):
        path = STATE_DIR / "reports" / f"recovery-pass{pass_index}.json"
        if path.is_file():
            reports[pass_index] = _load_json(path)
        else:
            alt = STATE_DIR / f"recovery-pass{pass_index}.json"
            if alt.is_file():
                reports[pass_index] = _load_json(alt)
    return manifests, stats, reports


def _action_index(report: dict) -> dict[tuple[str, str], dict]:
    index: dict[tuple[str, str], dict] = {}
    for action in report.get("actions", []):
        index[(action["side"], action["gid"])] = action
    return index


def build_verdict(
    old: LedgerBackend,
    new: LedgerBackend,
    *,
    peer_count: int = PEERS,
) -> dict[str, Any]:
    manifests, stats, reports = load_artifacts()
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    # ---- Normal concurrent write success rate ---------------------------
    total_attempts = sum(int(s.get("attempts", 0)) for s in stats)
    total_succeeded = sum(int(s.get("succeeded", 0)) for s in stats)
    failed_records = [
        r for s in stats for r in s.get("results", []) if not r.get("ok")
    ]
    expected_attempts = peer_count * WAVES * WAVE_BATCHES
    rate = (total_succeeded / total_attempts) if total_attempts else 0.0
    check(
        "normal_commit_success_100pct",
        total_attempts == expected_attempts
        and total_succeeded == total_attempts
        and not failed_records and rate == 1.0,
        f"attempts={total_attempts} expected={expected_attempts} "
        f"succeeded={total_succeeded} rate={rate:.4f} failed={len(failed_records)}",
    )
    check(
        "three_plus_writer_containers",
        {s.get("peer") for s in stats} >= {0, 1, 2}
        and len({s.get("peer") for s in stats}) >= 3,
        f"peers_with_stats={sorted({s.get('peer') for s in stats})}",
    )

    # ---- Recovery reports exist and are clean ----------------------------
    r1 = reports.get(1, {})
    r2 = reports.get(2, {})
    check("recovery_pass1_report", bool(r1), f"keys={sorted(r1.keys())}")
    check("recovery_pass2_report", bool(r2), f"ok={r2.get('ok')}")
    check("no_unattributed_pass1", r1.get("unattributed") == [],
          f"unattributed={r1.get('unattributed')}")
    check("no_unattributed_pass2", r2.get("unattributed") == [],
          f"unattributed={r2.get('unattributed')}")
    check("recovery_pass1_ok", r1.get("ok") is True,
          f"failures={r1.get('verification_failures')}")
    check("recovery_pass2_ok", r2.get("ok") is True,
          f"failures={r2.get('verification_failures')}")
    check(
        "catalog_empty_after_final_recovery",
        old.prepared_gids() == [] and new.prepared_gids() == []
        and r2.get("prepared_seen") == {"old": [], "new": []},
        f"old={old.prepared_gids()} new={new.prepared_gids()} "
        f"pass2_seen={r2.get('prepared_seen')}",
    )

    idx1 = _action_index(r1)
    batches1 = r1.get("batches", {})

    # ---- Scenario A: old prepared then new link dropped -> ABORT ---------
    fa = manifests.get("fault-a", {})
    fa_bid = fa.get("batch_id", "")
    fa_gid_old = fa.get("gids", {}).get("old", "")
    fa_action = idx1.get(("old", fa_gid_old))
    fa_batch = batches1.get(fa_bid, {})
    check(
        "scenario_a_old_prepared_new_drop_aborted",
        bool(fa) and fa_batch.get("outcome") == "ABORT"
        and fa_batch.get("verified") is True
        and fa_action is not None
        and fa_action.get("sql_action") == "ROLLBACK_PREPARED"
        and fa_action.get("resolution") == "resolved"
        and old.flow_count(fa_bid) == 0 and new.flow_count(fa_bid) == 0,
        f"bid={fa_bid} action={fa_action} batch_outcome={fa_batch.get('outcome')} "
        f"verified={fa_batch.get('verified')} old_rows={old.flow_count(fa_bid) if fa_bid else 'n/a'}",
    )

    # ---- Scenario A2: both prepared, no decision -> ABORT both -----------
    a2 = manifests.get("fault-a2", {})
    a2_bid = a2.get("batch_id", "")
    a2_batch = batches1.get(a2_bid, {})
    a2_old = idx1.get(("old", a2.get("gids", {}).get("old", "")))
    a2_new = idx1.get(("new", a2.get("gids", {}).get("new", "")))
    check(
        "scenario_a2_both_prepared_no_decision_aborted",
        bool(a2) and a2_batch.get("outcome") == "ABORT"
        and a2_batch.get("verified") is True
        and a2_old and a2_old.get("sql_action") == "ROLLBACK_PREPARED"
        and a2_new and a2_new.get("sql_action") == "ROLLBACK_PREPARED"
        and old.flow_count(a2_bid) == 0 and new.flow_count(a2_bid) == 0,
        f"bid={a2_bid} old={a2_old and a2_old.get('resolution')} "
        f"new={a2_new and a2_new.get('resolution')}",
    )

    # ---- Scenario B: last confirmation lost -> COMMIT preserved -----------
    fb = manifests.get("fault-b", {})
    fb_bid = fb.get("batch_id", "")
    fb_batch = batches1.get(fb_bid, {})
    fb_expected_rows = int(fb.get("flow_count", N_FLOWS))
    check(
        "scenario_b_commit_reply_lost_committed_preserved",
        bool(fb) and fb_batch.get("outcome") == "COMMIT"
        and fb_batch.get("verified") is True
        and old.flow_count(fb_bid) == fb_expected_rows
        and new.flow_count(fb_bid) == fb_expected_rows,
        f"bid={fb_bid} outcome={fb_batch.get('outcome')} "
        f"verified={fb_batch.get('verification_detail')} "
        f"old_rows={old.flow_count(fb_bid) if fb_bid else 'n/a'} "
        f"new_rows={new.flow_count(fb_bid) if fb_bid else 'n/a'}",
    )

    # ---- Identity collision: same local GID txn-777 on both sides --------
    col = manifests.get("collision", {})
    cx = col.get("x", {})
    cy = col.get("y", {})
    cx_bid, cy_bid = cx.get("batch_id", ""), cy.get("batch_id", "")
    ax_old = idx1.get(("old", "txn-777"))
    ay_new = idx1.get(("new", "txn-777"))
    cross_talk = []
    for action in r1.get("actions", []):
        if action.get("gid") == "txn-777":
            if action["side"] == "old" and action.get("batch_id") != cx_bid:
                cross_talk.append(action)
            if action["side"] == "new" and action.get("batch_id") != cy_bid:
                cross_talk.append(action)
    collision_ok = (
        bool(cx) and bool(cy)
        and ax_old is not None and ax_old.get("batch_id") == cx_bid
        and ax_old.get("chosen_outcome") == "ABORT"
        and ax_old.get("sql_action") == "ROLLBACK_PREPARED"
        and ax_old.get("resolution") == "resolved"
        and ay_new is not None and ay_new.get("batch_id") == cy_bid
        and ay_new.get("chosen_outcome") == "COMMIT"
        and ay_new.get("sql_action") == "COMMIT_PREPARED"
        and ay_new.get("resolution") == "resolved"
        and not cross_talk
        and batches1.get(cx_bid, {}).get("outcome") == "ABORT"
        and batches1.get(cy_bid, {}).get("outcome") == "COMMIT"
        and batches1.get(cx_bid, {}).get("verified") is True
        and batches1.get(cy_bid, {}).get("verified") is True
        and old.flow_count(cx_bid) == 0 and new.flow_count(cx_bid) == 0
        and old.flow_count(cy_bid) == int(cy.get("flow_count", N_FLOWS))
        and new.flow_count(cy_bid) == int(cy.get("flow_count", N_FLOWS))
    )
    check(
        "identity_collision_same_local_number_no_cross_talk",
        collision_ok,
        f"old_txn777={ax_old and {k: ax_old.get(k) for k in ('batch_id','chosen_outcome','sql_action','resolution')}} "
        f"new_txn777={ay_new and {k: ay_new.get(k) for k in ('batch_id','chosen_outcome','sql_action','resolution')}} "
        f"cross_talk={len(cross_talk)}",
    )

    # ---- Global ledger truth across both authoritative exits --------------
    committed_normal_batches = total_succeeded
    committed_fault_flows = int(fb.get("flow_count", N_FLOWS)) + int(
        cy.get("flow_count", N_FLOWS)
    )
    expected_rows_per_side = (
        committed_normal_batches * N_FLOWS + committed_fault_flows
    )
    old_rows = old.total_flow_rows()
    new_rows = new.total_flow_rows()
    check(
        "committed_flows_complete_on_both_exits",
        old_rows == expected_rows_per_side and new_rows == expected_rows_per_side,
        f"old_rows={old_rows} new_rows={new_rows} expected={expected_rows_per_side} "
        f"(normal_batches={committed_normal_batches}* {N_FLOWS} + fault_committed={committed_fault_flows})",
    )

    old_balances = old.all_balances()
    new_balances = new.all_balances()
    check(
        "balances_match_between_authorities",
        old_balances == new_balances,
        f"old_accounts={len(old_balances)} new_accounts={len(new_balances)} "
        f"equal={old_balances == new_balances}",
    )
    old_sum = old.flow_sum_by_account()
    new_sum = new.flow_sum_by_account()
    check(
        "balances_reconcile_to_flows_old",
        old_balances == old_sum,
        f"balance={old_balances} flow_sum={old_sum}",
    )
    check(
        "balances_reconcile_to_flows_new",
        new_balances == new_sum,
        f"balance={new_balances} flow_sum={new_sum}",
    )

    # ---- Idempotent second recovery leaves nothing to do -----------------
    pass2_actions = [
        a for a in r2.get("actions", []) if a.get("sql_action") != "NONE"
    ]
    check(
        "second_recovery_idempotent_no_resolutions",
        r2.get("prepared_seen") == {"old": [], "new": []} and not pass2_actions,
        f"pass2_resolving_actions={len(pass2_actions)}",
    )

    ok = all(c["ok"] for c in checks)
    verdict = {
        "ok": ok,
        "generated_at": now_iso(),
        "peer_count": peer_count,
        "checks": checks,
        "normal": {
            "attempts": total_attempts,
            "succeeded": total_succeeded,
            "success_rate": rate,
            "expected_attempts": expected_attempts,
            "stats_files": [
                {"peer": s.get("peer"), "wave": s.get("wave"),
                 "attempts": s.get("attempts"), "succeeded": s.get("succeeded")}
                for s in stats
            ],
        },
        "fault_manifests": manifests,
        "recovery_pass1_summary": r1.get("summary") if isinstance(r1, dict) else None,
        "catalog_final": {
            "old_prepared": old.prepared_gids(),
            "new_prepared": new.prepared_gids(),
            "old_flow_rows": old_rows,
            "new_flow_rows": new_rows,
            "expected_rows_per_side": expected_rows_per_side,
        },
        "balances": {"old": old_balances, "new": new_balances},
    }
    write_json("verdict.json", verdict)
    return verdict


def print_verdict(verdict: dict[str, Any]) -> None:
    print("=" * 78, flush=True)
    print("ACCEPTANCE VERDICT", flush=True)
    for check in verdict["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        print(f"[{mark}] {check['name']}", flush=True)
        if not check["ok"] or check["name"] in (
            "normal_commit_success_100pct",
            "identity_collision_same_local_number_no_cross_talk",
            "committed_flows_complete_on_both_exits",
        ):
            print(f"       {check['detail']}", flush=True)
    print("=" * 78, flush=True)
    if verdict["ok"]:
        print("ACCEPTANCE_PASS", flush=True)
    else:
        print("ACCEPTANCE_FAIL", flush=True)
    print("verdict written to acceptance/.state/<experiment>/verdict.json", flush=True)
