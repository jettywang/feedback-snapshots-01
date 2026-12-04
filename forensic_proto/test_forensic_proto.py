"""Executable acceptance checks for the forensic prototype.

Run with::

    .venv/bin/python -m pytest -q -o addopts= forensic_proto/test_forensic_proto.py

These tests exercise the same write -> re-read -> verify path used by the CLI
and assert the prompt's core evidence: two same-named exception occurrences
across two branches with different licenses, one standalone bare license,
stable pairings under equivalent reformatting, and precise stale-approval
localization after swapping exception attribution.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from forensic_proto.case import CaseBundle
from forensic_proto.engine import audit_snapshot
from forensic_proto.report import read_report_json, write_report_json
from forensic_proto.verify import verify_report

CASE_DIR = Path(__file__).resolve().parent / "case_data"
EXCEPTION = "Forensic-Demo-Exception"


@pytest.fixture(scope="module")
def case() -> CaseBundle:
    return CaseBundle(CASE_DIR)


@pytest.fixture(scope="module")
def baseline(case: CaseBundle) -> dict:
    return audit_snapshot(case, "baseline")


@pytest.fixture(scope="module")
def swapped(case: CaseBundle) -> dict:
    return audit_snapshot(case, "swapped-attribution")


def test_case_fixtures_load(case: CaseBundle) -> None:
    baseline_snapshot = case.load_snapshot("baseline")
    assert set(baseline_snapshot.branches) == {"main", "release/2026-q4"}
    main_lines = baseline_snapshot.branches["main"].expression_lines
    assert [line.line_no for line in main_lines] == [9, 10, 11]
    release_lines = baseline_snapshot.branches["release/2026-q4"].expression_lines
    assert release_lines[0].line_no == 8


def test_baseline_records_two_same_named_exceptions_on_two_licenses(baseline: dict) -> None:
    groups = baseline["same_named_exceptions"]
    assert len(groups) == 1
    group = groups[0]
    assert group["exception_key"] == EXCEPTION
    assert group["count"] == 2
    assert group["branches"] == ["main", "release/2026-q4"]
    assert group["license_keys_in_order"] == ["MIT", "Apache-2.0"]

    by_id = {r["occurrence_id"]: r for r in baseline["occurrences"]}
    first = by_id[group["exception_occurrence_ids"][0]]
    second = by_id[group["exception_occurrence_ids"][1]]
    assert first["kind"] == "with_pair"
    assert second["kind"] == "with_pair"
    assert first["pairing"]["pairing_key"] == f"MIT WITH {EXCEPTION}"
    assert second["pairing"]["pairing_key"] == f"Apache-2.0 WITH {EXCEPTION}"
    # every recorded range re-slices to the exact current original surface
    for record in baseline["occurrences"]:
        assert record["expression_slice_verified"] is True
        assert record["ast"]["structure_consistent"] is True


def test_baseline_has_standalone_bare_mit_distinct_from_paired_mit(baseline: dict) -> None:
    bare_mit = [
        r for r in baseline["occurrences"]
        if r["kind"] == "bare_symbol" and r["pairing"]["license_key"] == "MIT"
    ]
    assert len(bare_mit) == 1
    record = bare_mit[0]
    assert record["branch"] == "main"
    assert record["line"] == 10
    assert record["expression_text"] == "MIT"
    paired_mit = [
        r for r in baseline["occurrences"]
        if r["kind"] == "with_pair" and r["pairing"]["license_key"] == "MIT"
    ]
    assert len(paired_mit) == 1
    assert paired_mit[0]["occurrence_id"] != record["occurrence_id"]


def test_equivalent_rearrangements_keep_stable_pairing(baseline: dict) -> None:
    equiv = baseline["equivalence_checks"]
    assert equiv["all_stable"] is True
    for pairing in equiv["pairings"]:
        assert pairing["stable"] is True
        assert len(pairing["variants"]) >= 3
        for variant in pairing["variants"]:
            assert variant["stable"] is True
            assert variant["span_slice_verified"] is True
            assert variant["canonical_render"] == pairing["expected_pairing_key"]


def test_baseline_reconciles_all_four_approvals(baseline: dict) -> None:
    recon = baseline["reconciliation"]
    assert recon["summary"]["stale_approval_ids"] == []
    assert sorted(m["approval_id"] for m in recon["matched"]) == [
        "APR-001", "APR-002", "APR-003", "APR-004"
    ]
    # APR-002 (bare MIT) must hit the bare occurrence, not the WITH pair
    apr002 = next(m for m in recon["matched"] if m["approval_id"] == "APR-002")
    bare_ids = {
        r["occurrence_id"] for r in baseline["occurrences"] if r["kind"] == "bare_symbol"
    }
    assert apr002["occurrence_id"] in bare_ids
    apr001 = next(m for m in recon["matched"] if m["approval_id"] == "APR-001")
    assert apr001["current_location"]["line"] == 9


def test_swap_makes_apr001_stale_and_locates_ledger_record(swapped: dict, case: CaseBundle) -> None:
    recon = swapped["reconciliation"]
    assert recon["summary"]["stale_approval_ids"] == ["APR-001"]
    assert sorted(m["approval_id"] for m in recon["matched"]) == [
        "APR-002", "APR-003", "APR-004"
    ]
    stale = recon["stale"][0]
    assert stale["approval_id"] == "APR-001"
    assert stale["parsed_contract"] == {
        "kind": "with_pair",
        "pairing_key": f"MIT WITH {EXCEPTION}",
    }
    locator = stale["approval_locator"]
    assert locator["ledger_file"] == "ledger/approvals.json"
    assert locator["line"] == 7 and locator["end_line"] == 20
    ledger_text = case.ledger_text()
    span = locator["span"]
    assert "APR-001" in ledger_text[span["start"] : span["end"] + 1]
    # the report points at the current attribution swap location
    candidates = stale["same_exception_attribution_candidates"]
    assert len(candidates) == 1
    assert candidates[0]["pairing_key"] == f"Apache-2.0 WITH {EXCEPTION}"
    assert candidates[0]["file"].endswith("swapped-attribution/main/review-sheet.md")
    assert candidates[0]["line"] == 10
    # the bare MIT approval remains applicable on the unchanged line
    apr002 = next(m for m in recon["matched"] if m["approval_id"] == "APR-002")
    assert apr002["current_location"]["line"] == 11


def test_report_write_reread_verification_passes(
    case: CaseBundle, baseline: dict, tmp_path: Path
) -> None:
    path = write_report_json(baseline, tmp_path)
    assert path.exists()
    reloaded = read_report_json(path)
    assert reloaded["schema"] == baseline["schema"]
    verification = verify_report(reloaded, case)
    assert verification["ok"] is True, json.dumps(verification, ensure_ascii=False, indent=2)
    ids = {c["id"] for c in verification["checks"]}
    assert {
        "two-same-named-exceptions",
        "bare-license-MIT",
        "span-reslice-current-original",
        "approval-reconciliation",
        "simple-symbol-table-parity",
    } <= ids


def test_swapped_report_reread_verification_passes(
    case: CaseBundle, swapped: dict, tmp_path: Path
) -> None:
    path = write_report_json(swapped, tmp_path)
    reloaded = read_report_json(path)
    verification = verify_report(reloaded, case)
    assert verification["ok"] is True, json.dumps(verification, ensure_ascii=False, indent=2)
    recon_check = next(c for c in verification["checks"] if c["id"] == "approval-reconciliation")
    assert recon_check["ok"] is True
    stale_detail = recon_check["detail"]["stale_locators"][0]
    assert stale_detail["approval_id"] == "APR-001"
    assert stale_detail["slice_contains_approval_id"] is True


def test_simple_table_follows_library_symbol_list(baseline: dict) -> None:
    table = baseline["simple_symbol_table"]["symbols"]
    keys = [row["symbol_key"] for row in table]
    assert keys == ["MIT", EXCEPTION, "BSD-3-Clause", "Apache-2.0"]
    mit_row = next(row for row in table if row["symbol_key"] == "MIT")
    exc_row = next(row for row in table if row["symbol_key"] == EXCEPTION)
    assert mit_row["occurrence_record_count"] == 2  # one WITH side + one bare
    assert exc_row["occurrence_record_count"] == 2  # two branch WITH occurrences
    for row in table:
        assert not {"span", "start", "end", "line", "column", "offset"} & set(row)


def test_cli_audit_end_to_end(tmp_path: Path) -> None:
    from forensic_proto.cli import run_audit

    out = tmp_path / "baseline"
    code = run_audit(CASE_DIR, "baseline", out)
    assert code == 0
    assert (out / "forensic_report.json").exists()
    assert (out / "forensic_report.md").exists()
    assert (out / "verification.json").exists()
    assert (out / "symbols_simple.md").exists()
    assert (out / "symbols_simple.csv").exists()
    verification = json.loads((out / "verification.json").read_text(encoding="utf-8"))
    assert verification["ok"] is True
