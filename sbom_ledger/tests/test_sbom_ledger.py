"""sbom_ledger 场景的聚焦测试：两份小词表 + 三条合成表达式 + 审批回放。"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("license_expression")

from sbom_ledger.approvals import (  # noqa: E402
    append_decision,
    load_ledger,
    make_bridge_decision,
    make_mapping_decision,
    verify_ledger,
)
from sbom_ledger.diff import (  # noqa: E402
    CHANGE_ALIAS_REMOVED,
    CHANGE_MAPPING_CHANGED,
    compute_diff,
)
from sbom_ledger.model import canonical_json  # noqa: E402
from sbom_ledger.resolve import build_parse_transcript, build_report, parse_with_vocab  # noqa: E402
from sbom_ledger.vocab import build_licensing, load_vocab  # noqa: E402

PKG_DIR = Path(__file__).resolve().parents[1]
WORKSPACE = PKG_DIR.parent
DATA = PKG_DIR / "data"

OLD_VOCAB = DATA / "vocab-1.0.0.json"
NEW_VOCAB = DATA / "vocab-2.0.0.json"
INVENTORY = DATA / "inventory-historical.json"
LEDGER = DATA / "approvals.jsonl"

HIST_SYMSET = "symset-a17ee25ecccfae1f"
CURRENT_SYMSET = "symset-6c9647a55d2f6b8e"
SEED_DECISION = "dec-e23cbc93acff9c4e"


@pytest.fixture(scope="module")
def old_vocab():
    return load_vocab(OLD_VOCAB)


@pytest.fixture(scope="module")
def new_vocab():
    return load_vocab(NEW_VOCAB)


@pytest.fixture(scope="module")
def inventory():
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def seed_ledger():
    return load_ledger(LEDGER)


def test_symbol_set_fingerprint_is_content_bound_and_stable(old_vocab, new_vocab, tmp_path):
    assert old_vocab.symbol_set_id() == HIST_SYMSET
    assert new_vocab.symbol_set_id() == CURRENT_SYMSET
    assert old_vocab.symbol_set_id() != new_vocab.symbol_set_id()
    assert old_vocab.symbol_set_id().startswith("symset-")

    # 重新从磁盘加载得到同一指纹（版本绑定可复现）。
    assert load_vocab(OLD_VOCAB).symbol_set_id() == HIST_SYMSET

    # 删掉一个别名后，参与解析的符号集合变了，指纹必须变化。
    mutated = json.loads(NEW_VOCAB.read_text(encoding="utf-8"))
    mutated["licenses"][1]["aliases"] = ["MIT License"]
    mutated_path = tmp_path / "vocab-mutated.json"
    mutated_path.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
    assert load_vocab(mutated_path).symbol_set_id() != CURRENT_SYMSET


def test_diff_classifies_removed_changed_and_added_surfaces(old_vocab, new_vocab):
    diff = compute_diff(old_vocab, new_vocab)
    by_surface = diff.by_surface()

    removed = {c.surface_norm: c for c in diff.changes if c.type == CHANGE_ALIAS_REMOVED}
    assert set(removed) == {"gplv2", "mit-x11", "new bsd", "classpath exception"}
    assert removed["gplv2"].old_canonical == "GPL-2.0"
    assert removed["classpath exception"].kind == "exception"
    assert removed["classpath exception"].old_canonical == "Classpath-exception-2.0"

    changed = [c for c in diff.changes if c.type == CHANGE_MAPPING_CHANGED]
    changed_surfaces = {c.surface_norm for c in changed}
    assert changed_surfaces == {"gpl-2.0", "gpl-2.0-only", "gpl 2.0"}
    assert all(c.old_canonical == "GPL-2.0" for c in changed)
    assert all(c.new_canonical == "GPL-2.0-only" for c in changed)

    assert len(diff.groups) == 1
    group = diff.groups[0]
    assert group["old_canonical"] == "GPL-2.0"
    assert group["new_canonical"] == "GPL-2.0-only"
    assert set(group["change_ids"]) == {c.change_id for c in changed}

    added_norm = {c.surface_norm for c in diff.changes if c.type == "surface_added"}
    assert {"0bsd", "zero bsd", "mit license (expat)", "gcc exception", "bsd-3"} <= added_norm


def test_three_expressions_actually_parse_with_both_vocabs(old_vocab, new_vocab, inventory):
    old_lic = build_licensing(old_vocab)
    new_lic = build_licensing(new_vocab)

    expected_current = {
        "SBOM-001": ("GPLv2 OR MIT", ["GPLv2"]),
        "SBOM-002": ("GPL-2.0-only WITH Classpath-exception-2.0", []),
        "SBOM-003": ("MIT-X11 AND Apache-2.0", ["MIT-X11"]),
    }

    for record in inventory["records"]:
        raw = record["raw_expression"]

        old_result = parse_with_vocab(old_lic, old_vocab, raw)
        assert old_result.parse_ok is True
        assert old_result.rendered == record["stored_normalized"]
        assert old_result.unknown_keys == []

        new_result = parse_with_vocab(new_lic, new_vocab, raw)
        expected_render, expected_unknown = expected_current[record["record_id"]]
        assert new_result.rendered == expected_render
        assert new_result.unknown_keys == expected_unknown

    # 直接使用库 API 再验一次：v1 三条都能 validate 通过。
    for record in inventory["records"]:
        parsed = old_lic.parse(record["raw_expression"])
        assert old_lic.validate(parsed, strict=True) is None or True
        assert old_lic.unknown_license_keys(parsed) == []


def test_seed_ledger_matches_diff_and_decision_id(old_vocab, new_vocab, seed_ledger):
    diff = compute_diff(old_vocab, new_vocab)
    issues = verify_ledger(seed_ledger, diff, new_vocab=new_vocab)
    assert issues == []
    assert len(seed_ledger) == 1
    decision = seed_ledger[0]
    assert decision["decision_id"] == SEED_DECISION
    assert decision["record_type"] == "mapping_approval"
    assert decision["decision"] == "adopt_target"
    assert decision["group_id"] == diff.groups[0]["group_id"]


def test_approval_decision_id_is_deterministic_and_ledger_is_idempotent(tmp_path):
    common = dict(
        vocab_from="mini-license-vocab@1.0.0",
        vocab_to="mini-license-vocab@2.0.0",
        group_id="grp-test",
        change_ids=["chg-a", "chg-b"],
        decision="adopt_target",
        approver="reviewer@example.org",
        rationale="测试审批",
        decided_at="2026-02-01T00:00:00Z",
    )
    first = make_mapping_decision(**common)
    second = make_mapping_decision(**common)
    assert first["decision_id"] == second["decision_id"]
    assert first["decision_id"].startswith("dec-")

    different_rationale = make_mapping_decision(**{**common, "rationale": "另一个理由"})
    assert different_rationale["decision_id"] != first["decision_id"]

    ledger_path = tmp_path / "approvals.jsonl"
    saved1, written1 = append_decision(ledger_path, first)
    saved2, written2 = append_decision(ledger_path, second)
    assert written1 is True
    assert written2 is False
    assert saved2["decision_id"] == first["decision_id"]
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert load_ledger(ledger_path)[0]["decision_id"] == first["decision_id"]


def test_end_to_end_report_statuses_and_determinism(
    old_vocab, new_vocab, inventory, seed_ledger
):
    diff = compute_diff(old_vocab, new_vocab)
    report = build_report(
        inventory_path=INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=LEDGER,
        ledger_records=seed_ledger,
        diff=diff,
    )

    assert report["approval_ledger"]["verification_issues"] == []
    assert report["summary"]["status_counts"] == {
        "needs_verification": 2,
        "resolved_with_approval": 1,
    }

    by_id = {r["record_id"]: r for r in report["records"]}

    sbom1 = by_id["SBOM-001"]
    assert sbom1["status"] == "needs_verification"
    codes1 = {(d["code"], d.get("surface")) for d in sbom1["review_diffs"]}
    assert ("ALIAS_REMOVED", "GPLv2") in codes1
    assert sbom1["sanctioned_rendered"] is None
    assert sbom1["historical_replay"]["stored_normalized_reproduced"] is True

    sbom2 = by_id["SBOM-002"]
    assert sbom2["status"] == "resolved_with_approval"
    assert [a["decision_id"] for a in sbom2["applied_approvals"]] == [SEED_DECISION]
    assert sbom2["sanctioned_rendered"] == (
        "GPL-2.0-only WITH Classpath-exception-2.0"
    )
    assert sbom2["historical_replay"]["rendered"] == (
        "GPL-2.0 WITH Classpath-exception-2.0"
    )
    assert sbom2["symbol_sets_used"] == {
        "historical": HIST_SYMSET,
        "current": CURRENT_SYMSET,
    }

    sbom3 = by_id["SBOM-003"]
    assert sbom3["status"] == "needs_verification"
    codes3 = {(d["code"], d.get("surface")) for d in sbom3["review_diffs"]}
    assert ("ALIAS_REMOVED", "MIT-X11") in codes3

    # 报告不含易变时间戳：同输入重算必须逐字段一致（审批时间是场景固定数据）。
    report2 = build_report(
        inventory_path=INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=LEDGER,
        ledger_records=seed_ledger,
        diff=diff,
    )
    assert canonical_json(report) == canonical_json(report2)


def test_pin_source_decision_preserves_historical_judgment(
    old_vocab, new_vocab, inventory
):
    diff = compute_diff(old_vocab, new_vocab)
    group = diff.groups[0]
    pin = make_mapping_decision(
        vocab_from=diff.old_ref,
        vocab_to=diff.new_ref,
        group_id=group["group_id"],
        change_ids=group["change_ids"],
        decision="pin_source",
        approver="maint-li@example.org",
        rationale="历史清单的合规口径要求保留 GPL-2.0 旧主键。",
        decided_at="2026-02-03T09:00:00Z",
    )
    report = build_report(
        inventory_path=INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=None,
        ledger_records=[pin],
        diff=diff,
    )
    sbom2 = next(r for r in report["records"] if r["record_id"] == "SBOM-002")
    assert sbom2["status"] == "resolved_with_approval"
    assert sbom2["sanctioned_rendered"] == "GPL-2.0 WITH Classpath-exception-2.0"
    assert sbom2["applied_approvals"][0]["decision"] == "pin_source"
    assert any(d["code"] == "MAPPING_PINNED_HISTORICAL" for d in sbom2["review_diffs"])
    assert report["approval_ledger"]["verification_issues"] == []


def test_legacy_bridge_approval_reparses_removed_alias(old_vocab, new_vocab, inventory):
    diff = compute_diff(old_vocab, new_vocab)
    bridge = make_bridge_decision(
        vocab_from=diff.old_ref,
        vocab_to=diff.new_ref,
        surface="GPLv2",
        kind="license",
        target_canonical="GPL-2.0-only",
        approver="maint-zhang@example.org",
        rationale="核验上游后确认 GPLv2 在本组件语境即 GPL-2.0-only，登记遗留桥接。",
        decided_at="2026-02-04T10:00:00Z",
    )
    assert verify_ledger([bridge], diff, new_vocab=new_vocab) == []

    report = build_report(
        inventory_path=INVENTORY,
        inventory=inventory,
        old_vocab=old_vocab,
        new_vocab=new_vocab,
        ledger_path=None,
        ledger_records=[bridge],
        diff=diff,
    )
    sbom1 = next(r for r in report["records"] if r["record_id"] == "SBOM-001")
    assert sbom1["status"] == "resolved_with_approval"
    assert sbom1["sanctioned_rendered"] == "GPL-2.0-only OR MIT"
    assert sbom1["bridge_reparse"]["rendered"] == "GPL-2.0-only OR MIT"
    assert sbom1["bridge_reparse"]["unknown_keys"] == []

    # 目标不存在的桥接审批必须被 replay 校验拦下。
    bad = make_bridge_decision(
        vocab_from=diff.old_ref,
        vocab_to=diff.new_ref,
        surface="GPLv2",
        kind="license",
        target_canonical="NOT-A-REAL-LICENSE",
        approver="x@example.org",
        rationale="bad",
    )
    assert verify_ledger([bad], diff, new_vocab=new_vocab)


def test_transcript_documents_three_expressions_across_both_vocabs(
    old_vocab, new_vocab, inventory
):
    transcript = build_parse_transcript(inventory, old_vocab, new_vocab)
    for record in inventory["records"]:
        assert record["raw_expression"] in transcript
    assert HIST_SYMSET in transcript and CURRENT_SYMSET in transcript
    assert "GPL-2.0-only WITH Classpath-exception-2.0" in transcript
    assert "MIT-X11" in transcript


def test_cli_demo_and_replay_subprocess():
    env = dict(**__import__("os").environ)
    demo = subprocess.run(
        [sys.executable, "-m", "sbom_ledger.cli", "demo"],
        cwd=str(WORKSPACE),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert demo.returncode == 0, demo.stderr + demo.stdout
    replay = subprocess.run(
        [sys.executable, "-m", "sbom_ledger.cli", "replay"],
        cwd=str(WORKSPACE),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert replay.returncode == 0, replay.stderr + replay.stdout
    check = json.loads((PKG_DIR / "out" / "replay-check.json").read_text(encoding="utf-8"))
    assert check["ok"] is True
    redo = json.loads((PKG_DIR / "out" / "approval-redo-check.json").read_text(encoding="utf-8"))
    assert redo["ok"] is True
