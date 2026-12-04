"""Independent verification for the FB-20261205-WORK-58481 scenario.

The oracle here is the fixed task recipe (hard-coded expected verdict sequence)
plus direct probes against ``license_expression`` itself. It does not compare a
report against itself: every check recomputes the fact from the case fixtures
and the real parser, then compares with the independently expected outcome.

Run via:  python -m release_gate.cli verify
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Optional

from license_expression import LicenseSymbol, LicenseWithExceptionSymbol, Licensing

from release_gate.model import (
    DECLARATION,
    EXCEPTION_KEY,
    LOCAL_KEY,
    NEW_EXCEPTION_APPROVAL_ID,
    OLD_APPROVAL_ID,
    RECHECK_CONTINUES,
    RECHECK_SCOPE_MISMATCH,
)
from release_gate.stores import DEFAULT_CASE_DIR, CaseBundle, StateStore, read_json, write_json
from release_gate import engine


class Check:
    def __init__(self, name: str, expected: Any, actual: Any, ok: bool, detail: str = ""):
        self.name = name
        self.expected = expected
        self.actual = actual
        self.ok = ok
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "expected": self.expected,
            "actual": self.actual,
            "passed": self.ok,
            "detail": self.detail,
        }


def _licensing_from_fixture(path: Path) -> Licensing:
    data = json.loads(path.read_text(encoding="utf-8"))
    symbols = [
        LicenseSymbol(
            key=entry["key"],
            aliases=tuple(entry.get("aliases", [])),
            is_exception=bool(entry.get("is_exception", False)),
        )
        for entry in data["entries"]
    ]
    return Licensing(symbols)


def run_verification(
    case_dir: str | Path | None = None,
    work_dir: str | Path | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    case_dir = Path(case_dir) if case_dir else DEFAULT_CASE_DIR
    work_dir = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="release-gate-verify-"))
    work_dir.mkdir(parents=True, exist_ok=True)
    checks: list[Check] = []

    def record(name: str, expected: Any, actual: Any, detail: str = "") -> bool:
        ok = expected == actual
        checks.append(Check(name, expected, actual, ok, detail))
        return ok

    case = CaseBundle(case_dir)

    # --- Library-contract probes, built directly from the raw fixtures -------
    seed_vocab_path = case.company_seed_path()
    partner_vocab_path = case.vocabulary_path("vocabulary/partner-vocab-2026-11.json")

    l_v1 = _licensing_from_fixture(seed_vocab_path)
    parsed_v1 = l_v1.parse(DECLARATION, strict=True)
    unknown_v1 = list(l_v1.unknown_license_keys(parsed_v1))
    record(
        "library/v1-local-identifier-is-unknown",
        [LOCAL_KEY],
        unknown_v1,
        "初始登记词表（未补登）解析固定声明，未知词条必须恰为本地标识",
    )
    record(
        "library/v1-declaration-still-renders-with-combo",
        f"{LOCAL_KEY} WITH {EXCEPTION_KEY}",
        parsed_v1.render("{symbol.key}"),
    )

    l_partner = _licensing_from_fixture(partner_vocab_path)
    parsed_partner = l_partner.parse(DECLARATION, strict=True)
    unknown_partner = list(l_partner.unknown_license_keys(parsed_partner))
    record(
        "library/partner-pinned-vocab-still-misses-term",
        [LOCAL_KEY],
        unknown_partner,
        "合作项目冻结词表不含自有标识；Classpath 例外应被识别",
    )
    partner_exc_known = EXCEPTION_KEY in l_partner.known_symbols and l_partner.known_symbols[
        EXCEPTION_KEY
    ].is_exception
    record("library/partner-exception-role-recognized", True, partner_exc_known)

    # --- Full scenario replay in an isolated work directory -----------------
    state_dir = work_dir / "state"
    report = engine.run_demo(case_dir, state_dir, work_dir / "report-out", reset=True)
    by_decision = {run.decision_id: run for run in report.runs}

    r1_internal = by_decision["DEC-R1-internal-acme"]
    r1_partner = by_decision["DEC-R1-partner-co"]
    r2_internal = by_decision["DEC-R2-internal-acme"]
    r2_partner = by_decision["DEC-R2-partner-co"]

    record("scenario/r1-internal-missing-vocab", "MISSING_VOCABULARY", r1_internal.verdict)
    record("scenario/r1-partner-missing-vocab", "MISSING_VOCABULARY", r1_partner.verdict)
    record(
        "scenario/r1-partner-unknown-key",
        [LOCAL_KEY],
        r1_partner.unknown_keys,
    )

    recheck_by_ref = {(r.ref_kind, r.ref_id): r for r in report.rechecks}
    prior_internal = recheck_by_ref[("prior_decision", "DEC-R1-internal-acme")]
    prior_partner = recheck_by_ref[("prior_decision", "DEC-R1-partner-co")]
    old_approval = recheck_by_ref[("old_approval", OLD_APPROVAL_ID)]
    scope_check = recheck_by_ref[("scope_check", f"{OLD_APPROVAL_ID}::WITH")]

    record(
        "recheck/internal-after-register-parsed-but-combo-denied",
        "COMBO_NOT_APPROVED",
        prior_internal.current_verdict,
        prior_internal.narrative,
    )
    record(
        "recheck/internal-action-is-reconfirm",
        "RECONFIRM_EXCEPTION",
        prior_internal.details.get("action"),
    )
    record(
        "recheck/partner-pinned-still-missing",
        "MISSING_VOCABULARY",
        prior_partner.current_verdict,
    )
    record(
        "recheck/old-plain-approval-continues-at-current-version",
        RECHECK_CONTINUES,
        old_approval.status,
        old_approval.narrative,
    )
    record(
        "recheck/old-plain-approval-scope-mismatch-on-with",
        RECHECK_SCOPE_MISMATCH,
        scope_check.status,
        scope_check.narrative,
    )

    record("scenario/r2-internal-authorized", "AUTHORIZED", r2_internal.verdict)
    record(
        "scenario/r2-internal-granted-by-new-approval",
        True,
        any(NEW_EXCEPTION_APPROVAL_ID in (unit.grant_source or "") for unit in r2_internal.units),
        "词表通过后，必须由打开的例外批准 APR-2026-1205-WITH 授权组合",
    )
    record("scenario/r2-internal-gate-passed", True, r2_internal.gate_passed)
    record("scenario/r2-partner-still-missing-vocab", "MISSING_VOCABULARY", r2_partner.verdict)
    record("scenario/r2-partner-gate-blocked", False, r2_partner.gate_passed)

    taxonomy_by_id = {probe.decision_id: probe for probe in report.taxonomy}
    stop_probe = taxonomy_by_id["TAXONOMY-3-STOP"]
    record("taxonomy/hard-deny-action-stop-release", "STOP_RELEASE", stop_probe.action)
    reconfirm_probe = taxonomy_by_id["TAXONOMY-2-RECONFIRM"]
    record("taxonomy/approval-required-action-reconfirm", "RECONFIRM_EXCEPTION", reconfirm_probe.action)
    addvocab_probe = taxonomy_by_id["TAXONOMY-1-ADD-VOCAB"]
    record("taxonomy/missing-vocab-action-add", "ADD_VOCABULARY", addvocab_probe.action)

    # --- Independent authorization predicate over the persisted ledger ------
    ledger = read_json(state_dir / "ledger" / "approvals.json")
    combo_parsed = Licensing(
        [
            LicenseSymbol(key=item["key"], is_exception=bool(item.get("is_exception", False)))
            for item in json.loads((state_dir / "vocab" / "company-registry.json").read_text())[
                "entries"
            ]
        ]
    ).parse(DECLARATION, strict=True)

    def _find_combo(node):
        if isinstance(node, LicenseWithExceptionSymbol):
            return node
        for child in getattr(node, "args", ()):
            found = _find_combo(child)
            if found is not None:
                return found
        return None

    combo_node = _find_combo(combo_parsed)
    pair = (combo_node.license_symbol.key, combo_node.exception_symbol.key)
    record("ledger/canonical-combo-pair", (LOCAL_KEY, EXCEPTION_KEY), pair)

    def independent_match(project_id: str) -> list[str]:
        return [
            approval["approval_id"]
            for approval in ledger["approvals"]
            if approval.get("status") == "active"
            and approval.get("project_id") == project_id
            and approval.get("grant_kind") == "exception_combo"
            and approval.get("license_key") == pair[0]
            and approval.get("exception_key") == pair[1]
        ]

    record(
        "ledger/independent-predicate-internal-has-new-approval",
        [NEW_EXCEPTION_APPROVAL_ID],
        independent_match("internal-acme"),
    )
    record(
        "ledger/independent-predicate-partner-has-no-approval",
        [],
        independent_match("partner-co"),
        "例外批准按项目保存，不跨项目生效，也不能替代合作项目的词表",
    )

    # --- Write -> re-read persistence checks ---------------------------------
    decisions = read_json(state_dir / "decisions.json")["decisions"]
    record("persistence/decision-log-has-four-runs", 4, len(decisions))
    verdict_sequence = [d["verdict"] for d in decisions]
    record(
        "persistence/decision-verdict-sequence",
        ["MISSING_VOCABULARY", "MISSING_VOCABULARY", "AUTHORIZED", "MISSING_VOCABULARY"],
        verdict_sequence,
    )
    rechecks_disk = read_json(state_dir / "rechecks.json")["rechecks"]
    record("persistence/recheck-log-written", 4, len(rechecks_disk))

    all_passed = all(check.ok for check in checks)
    result = {
        "question_id": "FB-20261205-WORK-58481",
        "all_passed": all_passed,
        "check_count": len(checks),
        "passed_count": sum(1 for check in checks if check.ok),
        "work_dir": str(work_dir),
        "checks": [check.to_dict() for check in checks],
    }

    if out_dir is not None:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        write_json(out_dir / "verification.json", result)
    return result


def format_verification(result: dict[str, Any]) -> str:
    lines = [
        "=" * 92,
        f"独立校验 verify  FB-20261205-WORK-58481  "
        f"{result['passed_count']}/{result['check_count']} 通过",
        "=" * 92,
    ]
    for check in result["checks"]:
        mark = "PASS" if check["passed"] else "FAIL"
        lines.append(f"[{mark}] {check['name']}")
        if not check["passed"]:
            lines.append(f"      expected: {check['expected']!r}")
            lines.append(f"      actual:   {check['actual']!r}")
            if check["detail"]:
                lines.append(f"      detail:   {check['detail']}")
        elif check.get("detail"):
            lines.append(f"      {check['detail']}")
    lines.append("=" * 92)
    lines.append("VERIFY RESULT: ALL CHECKS PASSED" if result["all_passed"] else "VERIFY RESULT: FAILURES PRESENT")
    return "\n".join(lines)
