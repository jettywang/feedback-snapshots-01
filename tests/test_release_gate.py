"""Focused tests for the FB-20261205-WORK-58481 release-gate prototype.

Expectations are hard-coded from the task recipe (the fixed declaration and the
required terminal distinctions), not derived from the implementation under
test. Run from the repository root:

    .venv/bin/python -m pytest -q -o addopts= tests/test_release_gate.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from release_gate import cli, engine, verify as verify_mod  # noqa: E402
from release_gate.model import (  # noqa: E402
    DECLARATION,
    EXCEPTION_KEY,
    LOCAL_KEY,
    NEW_EXCEPTION_APPROVAL_ID,
    OLD_APPROVAL_ID,
    RECHECK_CONTINUES,
    RECHECK_DRIFT,
    RECHECK_SCOPE_MISMATCH,
    DutyAction,
    ProjectGate,
    VocabEntry,
    Vocabulary,
)
from release_gate.policy import evaluate_node  # noqa: E402
from release_gate.stores import CaseBundle, StateStore, read_json  # noqa: E402
from release_gate.vocabulary import build_licensing, register_entry  # noqa: E402

CASE_DIR = REPO_ROOT / "release_gate" / "case_data"


@pytest.fixture()
def case() -> CaseBundle:
    return CaseBundle(CASE_DIR)


@pytest.fixture()
def demo_report(tmp_path: Path):
    state_dir = tmp_path / "state"
    out_dir = tmp_path / "out"
    report = engine.run_demo(CASE_DIR, state_dir, out_dir, reset=True)
    return report, state_dir, out_dir


def test_full_scenario_verdict_sequence(demo_report) -> None:
    report, _state, _out = demo_report
    assert [run.decision_id for run in report.runs] == [
        "DEC-R1-internal-acme",
        "DEC-R1-partner-co",
        "DEC-R2-internal-acme",
        "DEC-R2-partner-co",
    ]
    assert [run.verdict for run in report.runs] == [
        "MISSING_VOCABULARY",
        "MISSING_VOCABULARY",
        "AUTHORIZED",
        "MISSING_VOCABULARY",
    ]
    assert report.runs[0].unknown_keys == [LOCAL_KEY]
    assert report.runs[1].unknown_keys == [LOCAL_KEY]
    assert report.runs[2].gate_passed is True
    assert any(
        NEW_EXCEPTION_APPROVAL_ID in (unit.grant_source or "")
        for unit in report.runs[2].units
    )
    # The new exception approval is the authorization evidence; vocabulary alone
    # had already accepted the key in the recheck step but the combo was denied.
    assert report.runs[3].unknown_keys == [LOCAL_KEY]
    assert report.runs[3].gate_passed is False


def test_recheck_distinguishes_all_required_outcomes(demo_report) -> None:
    report, _state, _out = demo_report
    by_ref = {(r.ref_kind, r.ref_id): r for r in report.rechecks}

    internal_prior = by_ref[("prior_decision", "DEC-R1-internal-acme")]
    assert internal_prior.prior_verdict == "MISSING_VOCABULARY"
    assert internal_prior.current_verdict == "COMBO_NOT_APPROVED"
    assert internal_prior.changed is True
    assert internal_prior.details["action"] == DutyAction.RECONFIRM_EXCEPTION.value

    partner_prior = by_ref[("prior_decision", "DEC-R1-partner-co")]
    assert partner_prior.current_verdict == "MISSING_VOCABULARY"
    assert partner_prior.changed is False

    old_approval = by_ref[("old_approval", OLD_APPROVAL_ID)]
    assert old_approval.status == RECHECK_CONTINUES
    assert "可以继续" in old_approval.narrative
    assert old_approval.details["current_plain_key"] == LOCAL_KEY

    scope = by_ref[("scope_check", f"{OLD_APPROVAL_ID}::WITH")]
    assert scope.status == RECHECK_SCOPE_MISMATCH
    assert scope.details["scope_matches"] is False


def test_demo_writes_json_and_markdown_report(demo_report) -> None:
    _report, _state, out_dir = demo_report
    payload = json.loads((out_dir / "demo-report.json").read_text(encoding="utf-8"))
    assert payload["question_id"] == "FB-20261205-WORK-58481"
    assert len(payload["runs"]) == 4
    markdown = (out_dir / "demo-report.md").read_text(encoding="utf-8")
    assert "发布门禁值班演练报告" in markdown
    assert "MISSING_VOCABULARY" in markdown
    assert "OLD_APPROVAL_CONTINUES" in markdown


def test_independent_verifier_all_checks_pass(tmp_path: Path) -> None:
    result = verify_mod.run_verification(
        case_dir=CASE_DIR,
        work_dir=tmp_path / "verify-work",
        out_dir=tmp_path / "verify-out",
    )
    assert result["all_passed"] is True, [
        check for check in result["checks"] if not check["passed"]
    ]
    assert result["passed_count"] == result["check_count"]
    verification_file = tmp_path / "verify-out" / "verification.json"
    assert json.loads(verification_file.read_text(encoding="utf-8"))["all_passed"] is True


def test_vocab_lifecycle_unknown_then_registered(case: CaseBundle, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    state.init_from_case(case, force=True)

    registry = state.load_registry()
    assert registry.version == "1.0.0"
    assert LOCAL_KEY not in registry.entry_keys()
    licensing_v1 = build_licensing(registry)
    parsed_v1 = licensing_v1.parse(DECLARATION, strict=True)
    assert licensing_v1.unknown_license_keys(parsed_v1) == [LOCAL_KEY]

    updated = register_entry(
        registry,
        VocabEntry(key=LOCAL_KEY, aliases=("ACME Local EULA 1.0",), is_exception=False),
    )
    assert updated.version == "1.1.0"
    assert updated.fingerprint != registry.fingerprint
    assert updated.parent_fingerprint == registry.fingerprint
    state.save_registry(updated)

    reread = state.load_registry()
    assert reread.fingerprint == updated.fingerprint
    licensing_v2 = build_licensing(reread)
    parsed_v2 = licensing_v2.parse(DECLARATION, strict=True)
    assert licensing_v2.unknown_license_keys(parsed_v2) == []
    canonical, license_key, exception_key = engine.extract_with_combo(parsed_v2)
    assert canonical == f"{LOCAL_KEY} WITH {EXCEPTION_KEY}"
    assert (license_key, exception_key) == (LOCAL_KEY, EXCEPTION_KEY)


def test_vocab_acceptance_alone_does_not_grant_combo(case: CaseBundle, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    state.init_from_case(case, force=True)
    engine.register_local_license(case, state)

    internal = case.load_project("internal-acme")
    vocab = state.load_registry()
    before = engine.evaluate_expression(
        project=internal,
        vocab=vocab,
        approvals=state.load_approvals(),
        declaration=DECLARATION,
        decision_id="TEST-BEFORE",
        round_label="test",
        evaluated_at="2026-12-05T03:00:00+08:00",
    )
    assert before.verdict == "COMBO_NOT_APPROVED"
    assert before.action == DutyAction.RECONFIRM_EXCEPTION.value
    assert before.gate_passed is False
    assert before.units[0].authorized is False

    engine.grant_exception_approval(case, state, now=None)
    after = engine.evaluate_expression(
        project=internal,
        vocab=state.load_registry(),
        approvals=state.load_approvals(),
        declaration=DECLARATION,
        decision_id="TEST-AFTER",
        round_label="test",
        evaluated_at="2026-12-05T03:01:00+08:00",
    )
    assert after.verdict == "AUTHORIZED"
    assert after.gate_passed is True
    assert after.units[0].grant_source == f"approval:{NEW_EXCEPTION_APPROVAL_ID}"


def test_exception_approval_does_not_cross_projects(case: CaseBundle, demo_report) -> None:
    _report, state_dir, _out = demo_report
    # The fixture's state_dir is itself the StateStore directory.
    state = StateStore(state_dir)
    partner = case.load_project("partner-co")
    internal_vocab = state.load_registry()
    result = engine.evaluate_expression(
        project=partner,
        vocab=internal_vocab,
        approvals=state.load_approvals(),
        declaration=DECLARATION,
        decision_id="TEST-PARTNER-CROSS",
        round_label="test",
        evaluated_at="2026-12-05T03:02:00+08:00",
    )
    # Even with the internal project's approval visible in the shared ledger,
    # the partner gate's own project scope rejects the combo.
    assert result.verdict == "COMBO_NOT_APPROVED"
    assert result.units[0].authorized is False
    assert result.units[0].grant_source is None


def test_old_approval_drift_is_detected_on_recheck(demo_report, case: CaseBundle) -> None:
    _report, state_dir, _out = demo_report
    state = StateStore(state_dir)
    approvals = state.load_approvals()
    old = next(item for item in approvals if item.approval_id == OLD_APPROVAL_ID)
    old.license_key = "ACME-LOCAL-EULA-DRIFTED"
    state.save_approvals(approvals)

    records = engine.recheck_all(case, state)
    old_record = next(r for r in records if r.ref_kind == "old_approval")
    assert old_record.status == RECHECK_DRIFT
    assert old_record.changed is True


def test_hard_deny_policy_maps_to_stop_release(case: CaseBundle, demo_report) -> None:
    _report, state_dir, _out = demo_report
    state = StateStore(state_dir)
    internal = case.load_project("internal-acme").with_combo_policy("hard_deny")
    result = engine.evaluate_expression(
        project=internal,
        vocab=state.load_registry(),
        approvals=state.load_approvals(),
        declaration=DECLARATION,
        decision_id="TEST-HARD-DENY",
        round_label="test",
        evaluated_at="2026-12-05T03:03:00+08:00",
    )
    assert result.verdict == "COMBO_NOT_APPROVED"
    assert result.action == DutyAction.STOP_RELEASE.value
    assert result.gate_passed is False


def test_library_contract_combo_pair_through_official_symbol_api(case: CaseBundle, tmp_path: Path) -> None:
    """Independent lexical fact: use the library's own symbol extraction, not
    the prototype's walker, to pin the WITH pair and exception role."""
    from license_expression import LicenseWithExceptionSymbol

    state = StateStore(tmp_path / "state")
    state.init_from_case(case, force=True)
    engine.register_local_license(case, state)
    licensing = build_licensing(state.load_registry())
    parsed = licensing.parse(DECLARATION, strict=True)

    top_symbols = licensing.license_symbols(parsed, unique=True, decompose=False)
    assert len(top_symbols) == 1
    combo = top_symbols[0]
    assert isinstance(combo, LicenseWithExceptionSymbol)
    assert combo.license_symbol.key == LOCAL_KEY
    assert combo.exception_symbol.key == EXCEPTION_KEY
    assert combo.exception_symbol.is_exception is True
    assert combo.license_symbol.is_exception is False
    # Strict role validation is a real library branch: flipping the role must
    # make strict parsing reject the combination.
    bad_vocab = Vocabulary(
        vocab_id="bad",
        version="1.0.0",
        entries=[
            VocabEntry(key=LOCAL_KEY, is_exception=True),
            VocabEntry(key=EXCEPTION_KEY, is_exception=True),
        ],
    )
    bad_licensing = build_licensing(bad_vocab)
    with pytest.raises(Exception):
        bad_licensing.parse(DECLARATION, strict=True)


def test_boolean_tree_or_choice_and_and_conjunction() -> None:
    vocab = Vocabulary(
        vocab_id="test-vocab",
        version="1.0.0",
        entries=[
            VocabEntry(key="MIT"),
            VocabEntry(key="Apache-2.0"),
            VocabEntry(key="Classpath-exception-2.0", is_exception=True),
        ],
    )
    licensing = build_licensing(vocab)
    policy = ProjectGate(
        project_id="test",
        display_name="test",
        kind="unit",
        vocabulary_ref="test-vocab",
        vocabulary_mode="track-registry",
        vocabulary_file=None,
        seed_vocabulary_file=None,
        policy_version="p1",
        regular_licenses=("MIT",),
        regular_scope_note="",
        exception_combo_policy="approval_required",
    )
    or_expr = licensing.parse("MIT OR Apache-2.0", strict=True)
    or_eval = evaluate_node(or_expr, policy, [], vocab.fingerprint)
    assert or_eval.authorized is True  # MIT branch is a valid dual-license choice

    and_expr = licensing.parse("MIT AND Apache-2.0", strict=True)
    and_eval = evaluate_node(and_expr, policy, [], vocab.fingerprint)
    assert and_eval.authorized is False  # combined work needs both licenses

    combo_expr = licensing.parse(f"MIT WITH {EXCEPTION_KEY}", strict=True)
    combo_eval = evaluate_node(combo_expr, policy, [], vocab.fingerprint)
    assert combo_eval.authorized is False
    assert combo_eval.blocking_units[0].unit_kind == "with_combo"


def test_persistence_roundtrip_of_decisions(demo_report) -> None:
    _report, state_dir, _out = demo_report
    decisions = read_json(state_dir / "decisions.json")["decisions"]
    assert [d["verdict"] for d in decisions] == [
        "MISSING_VOCABULARY",
        "MISSING_VOCABULARY",
        "AUTHORIZED",
        "MISSING_VOCABULARY",
    ]
    rechecks = read_json(state_dir / "rechecks.json")["rechecks"]
    assert {r["ref_id"] for r in rechecks} >= {
        "DEC-R1-internal-acme",
        "DEC-R1-partner-co",
        OLD_APPROVAL_ID,
        f"{OLD_APPROVAL_ID}::WITH",
    }


def test_cli_demo_and_strict_exit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state_dir = tmp_path / "cli-state"
    out_dir = tmp_path / "cli-out"
    exit_code = cli.main(
        [
            "demo",
            "--case",
            str(CASE_DIR),
            "--state",
            str(state_dir),
            "--out",
            str(out_dir),
        ]
    )
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "发布门禁值班演练" in captured.out
    assert "[TAG=MISSING_VOCABULARY]" in captured.out
    assert "[TAG=COMBO_NOT_APPROVED]" in captured.out
    assert "OLD_APPROVAL_CONTINUES" in captured.out
    assert (out_dir / "demo-report.json").exists()

    strict_exit = cli.main(
        [
            "gate-run",
            "--case",
            str(CASE_DIR),
            "--state",
            str(state_dir),
            "--out",
            str(out_dir),
            "--project",
            "partner-co",
            "--round",
            "r3",
            "--strict-exit",
        ]
    )
    assert strict_exit == 2
