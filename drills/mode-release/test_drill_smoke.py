"""端到端冒烟测试：在临时 run 目录中完整跑一遍模式发布演练并校验关键证据。

运行：.venv/bin/pytest -q drills/mode-release/test_drill_smoke.py
该测试会真实调用仓库的 check-jsonschema CLI（约 30+ 次），不访问网络。
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

KIT_ROOT = Path(__file__).resolve().parent
DRILL_PATH = KIT_ROOT / "bin" / "drill.py"


def _load_drill():
    spec = importlib.util.spec_from_file_location("mode_release_drill", DRILL_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


drill = _load_drill()


def test_full_drill_produces_complete_evidence(tmp_path: Path) -> None:
    run_dir = tmp_path / "smoke-run"
    exit_code = drill.main(["all", "--run-dir", str(run_dir)])
    assert exit_code == 0

    for name in (
        "DRILL-REPORT.md",
        "board.md",
        "discrimination.md",
        "discrimination.json",
        "project-scope-evidence.json",
        "failover-evidence.json",
        "triage.json",
        "ledger.jsonl",
        "transcript.log",
        "state/registry.json",
        "state/active-pointer.json",
        "state/meta-gates.json",
        "approvals/release-candidate.approval.json",
        "business-results/business-output.ndjson",
    ):
        assert (run_dir / name).exists(), f"缺少产物 {name}"

    registry = json.loads((run_dir / "state" / "registry.json").read_text("utf-8"))
    candidate = registry["modes"]["release-candidate"]
    milestones = candidate["milestones"]
    for key in ("reviewable_at", "approved_at", "activated_at", "verified_at"):
        assert key in milestones and milestones[key].get("ts_utc"), f"缺少时刻 {key}"
    assert registry["active_pointer"]["mode_id"] == "release-candidate"

    gates = json.loads((run_dir / "state" / "meta-gates.json").read_text("utf-8"))
    for mode_id in ("prod-baseline", "release-candidate", "order-standard", "order-strict"):
        assert gates[mode_id]["passed"] is True, f"{mode_id} 元模式闸门应通过"
    assert gates["faulty-switch"]["passed"] is False

    discrimination = json.loads((run_dir / "discrimination.json").read_text("utf-8"))
    verdicts = {v["mode_id"]: v["verdict_on_formal_file"] for v in discrimination["verdicts"]}
    assert verdicts == {"order-standard": "pass", "order-strict": "fail"}
    assert discrimination["conclusion"]["same_instance_used"] is True
    assert discrimination["conclusion"]["verdicts_differ"] is True

    scope_evidence = json.loads(
        (run_dir / "project-scope-evidence.json").read_text("utf-8")
    )
    assert scope_evidence["cross_check"]["declaration_matches_pipeline_schema"] is True
    assert scope_evidence["cross_check"]["declaration_mode_id_matches"] is True
    assert scope_evidence["pipeline_actual_run"]["mode_id_used"] == "order-standard"

    failover = json.loads((run_dir / "failover-evidence.json").read_text("utf-8"))
    assert failover["gate_reject_attempt"]["blocked"] is True
    assert failover["gate_reject_attempt"]["pointer_unchanged_after_gate_reject"] is True
    assert failover["fallback_assertion_passed"] is True
    assert failover["bad_pointer_pipeline"]["resolved_mode"] == "prod-baseline"
    assert failover["bad_pointer_pipeline"]["business_decision"] == "PROCEED"

    business = [
        json.loads(line)
        for line in (run_dir / "business-results" / "business-output.ndjson")
        .read_text("utf-8")
        .splitlines()
        if line.strip()
    ]
    scopes = {(b["project"], b["scope"], b["mode_id"]) for b in business}
    assert ("platform", "global-active", "prod-baseline") in scopes
    assert ("platform", "fallback-last-known-good", "prod-baseline") in scopes
    assert ("platform", "global-active", "release-candidate") in scopes
    assert ("order-svc", "project-explicit", "order-standard") in scopes
    assert all(b["business_decision"] == "PROCEED" for b in business)

    ledger_events = [
        json.loads(line)
        for line in (run_dir / "ledger.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    event_names = {e["event"] for e in ledger_events}
    for required in (
        "release-candidate-reviewable",
        "release-candidate-approved",
        "switch-activated",
        "candidate-instance-verified",
        "switch-failed",
        "mode-fallback",
        "local-modes-discriminated",
        "project-scope-evidence-recorded",
        "config-rejected",
    ):
        assert required in event_names, f"台账缺少事件 {required}"

    triage = json.loads((run_dir / "triage.json").read_text("utf-8"))
    assert triage["exit_code_text"] == 1 and len(triage["errors"]) >= 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
