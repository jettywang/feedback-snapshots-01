"""End-to-end and invariant tests for the repair-lineage investigation.

Run from the repository root with the pinned virtualenv:

    .venv/bin/python -m pytest repair-lineage-investigation/tests -q -o addopts=

These tests regenerate a full archive in a tmp directory (no network, no
real cibuildwheel builds) and assert the forensic conclusions.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cibw_forensics import analyze, evidence, grounding, orchestrate
from cibw_forensics.wheel_factory import RAW_PLATFORM_TAG, RENAMED_PLATFORM_TAG, wheel_filename

pytestmark = pytest.mark.filterwarnings("ignore")

INVESTIGATION_DIR = Path(__file__).resolve().parents[1]
RAW_BASENAME = wheel_filename("depfix", "1.4.2", "cp312", "cp312", RAW_PLATFORM_TAG)
RELEASE_BASENAME = wheel_filename("depfix", "1.4.2", "cp312", "cp312", RENAMED_PLATFORM_TAG)
SEED_SHA = "456734b79027c5401c67ae013fd42469eb056858"


def test_grounding_anchors_match_pinned_cibuildwheel() -> None:
    results = grounding.check_grounding()
    missing = [item for item in results if not item["found"]]
    assert results, "anchor table must not be empty"
    assert not missing, [f"{item['anchor_id']}@{item['file']}" for item in missing]
    assert grounding.seed_git_sha() == SEED_SHA


def test_full_pipeline_two_scenarios_and_verdict(tmp_path: Path) -> None:
    archive = tmp_path / "archive"
    manifest = orchestrate.run(archive, run_id="pytest-tmp")

    assert manifest["grounding"]["all_found"] is True
    assert manifest["cibuildwheel_helper_used_for_move"] is True
    assert manifest["cases"]["case-rename"]["outcome"] == "released"
    assert manifest["cases"]["case-candidates"]["outcome"] == "candidates_pending_review"

    analysis = analyze.analyze_archive(archive)
    report_paths = analyze.write_reports(analysis, archive)
    assert all(path.exists() for path in report_paths)

    failed = [check for check in analysis["checks"] if not check["ok"]]
    assert not failed, json.dumps(failed, ensure_ascii=False, indent=2)
    assert analysis["all_checks_pass"] is True

    rename = analysis["cases"]["case-rename"]
    candidates = analysis["cases"]["case-candidates"]

    # Exactly one published object in the rename case, with a complete chain
    # whose preserved ancestor lives inside the SAME case tree.
    assert len(rename["release_wheels"]) == 1
    chain = rename["chains"][0]
    assert chain["complete"] is True
    assert chain["release"]["basename"] == RELEASE_BASENAME
    assert chain["preserved_inputs"][0]["rel"].startswith("cases/case-rename/")
    assert chain["preserved_inputs"][0]["basename"] == RAW_BASENAME
    assert chain["move"]["move_id"] == "move-case-rename-001"
    assert chain["move"]["byte_preserved"] is True

    # The move ledger records the real cibuildwheel helper and byte identity.
    move_record = rename["moves"][0]
    assert move_record["cibuildwheel_helper_used"] is True
    assert "cibuildwheel.util.file.move_file" in move_record["mechanism"]
    assert move_record["dst"]["sha256"] == move_record["src"]["sha256"]
    assert evidence.sha256_file(archive / move_record["dst"]["rel"]) == move_record["dst"]["sha256"]

    # The repair call record binds the actual handed content and its outputs.
    call = rename["calls"][0]
    assert call["mode"] == "rename"
    assert any("repair_double.py" in arg for arg in call["argv"])
    assert call["input"]["basename"] == RAW_BASENAME
    assert len(call["outputs"]) == 1
    assert call["outputs"][0]["basename"] == RELEASE_BASENAME
    assert call["input"]["sha256"] != call["outputs"][0]["sha256"]
    assert evidence.sha256_file(archive / chain["preserved_inputs"][0]["rel"]) == call["input"]["sha256"]

    # Candidate case: nothing published, no moves, three retained candidates.
    assert candidates["release_wheels"] == []
    assert candidates["moves"] == []
    assert candidates["release_status"]["released"] is False
    assert candidates["release_status"]["error_class"].endswith(
        "RepairStepProducedMultipleWheelsError"
    )
    assert len(candidates["pending_candidates"]) == 3
    assert any(
        item["basename"] == "repair-diagnostics.txt" for item in candidates["other_staging_files"]
    )
    cand_same_name = next(
        wheel for wheel in candidates["pending_candidates"] if wheel["basename"] == RELEASE_BASENAME
    )

    # The same basename exists in both sides but with different content.
    collision = next(item for item in analysis["collisions"] if item["basename"] == RELEASE_BASENAME)
    assert collision["digests_distinct"] is True
    released_sha = rename["release_wheels"][0]["sha256"]
    assert cand_same_name["sha256"] != released_sha
    verdict = analysis["verdict"]
    assert verdict["released_object"]["rel"].endswith(RELEASE_BASENAME)
    assert verdict["released_object"]["sha256"] == released_sha
    assert verdict["same_name_lookalike"]["sha256"] == cand_same_name["sha256"]

    # Controlled input: both raw wheels are byte-identical.
    raw_collision = next(item for item in analysis["collisions"] if item["basename"] == RAW_BASENAME)
    assert raw_collision["digests_distinct"] is False

    # The human report contains the verdict and the required vocabulary.
    report_text = (archive / "reports" / "duty-report.md").read_text(encoding="utf-8")
    assert "真正发布的对象" in report_text
    assert "待复核" in report_text
    assert RELEASE_BASENAME in report_text


def test_reproduction_is_deterministic_across_runs(tmp_path: Path) -> None:
    archive_a = tmp_path / "a" / "archive"
    archive_b = tmp_path / "b" / "archive"
    orchestrate.run(archive_a, run_id="det-a")
    orchestrate.run(archive_b, run_id="det-b")

    def wheel_digests(archive: Path) -> dict[str, str]:
        return {
            entry["rel"]: entry["sha256"]
            for entry in evidence.inventory(archive)
            if entry["basename"].endswith(".whl")
        }

    digests_a = wheel_digests(archive_a)
    digests_b = wheel_digests(archive_b)
    assert set(digests_a) == set(digests_b)
    assert digests_a == digests_b


def test_shipped_archive_passes_verification() -> None:
    shipped = INVESTIGATION_DIR / "archive"
    if not (shipped / "RUN_MANIFEST.json").exists():
        pytest.skip("shipped archive not generated yet; run reproduce.sh")
    analysis = analyze.analyze_archive(shipped)
    failed = [check for check in analysis["checks"] if not check["ok"]]
    assert not failed, json.dumps(failed, ensure_ascii=False, indent=2)
