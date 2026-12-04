"""演练包自检：在 pytest 的临时目录里完整跑两个场景，要求全部断言通过。"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

OPS_DRILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(OPS_DRILL_DIR))

import background_write_drill as drill  # noqa: E402


def test_full_two_scenario_drill_passes(tmp_path: Path) -> None:
    report = drill.run_all(
        root=tmp_path / "temp-dbs",
        evidence_dir=tmp_path / "evidence",
    )

    assert report["overall_pass"] is True
    assert report["assertions_passed"] == report["assertions_total"]
    assert report["scenarios"]["observe-first"]["passed"] is True
    assert report["scenarios"]["interrupt"]["passed"] is True

    cross = report["cross_comparison"]
    assert cross["business_rows_equal"] is True
    assert cross["receipt_effect_parity_all"] is True

    report_md = tmp_path / "evidence" / "DRILL_REPORT.md"
    evidence_json = tmp_path / "evidence" / "evidence.json"
    assert report_md.exists()
    assert evidence_json.exists()

    interrupt = report["scenarios"]["interrupt"]
    assert interrupt["worker_returncode"] == -9
    recovery = interrupt["recovery_1"]
    assert recovery["verdict"] == "RESUME_SAME_APPROVAL"
    assert recovery["steps_resumed"] == [
        "step-3-perf-backfill",
        "step-4-onboarding-notify",
    ]

    observe_first = report["scenarios"]["observe-first"]
    assert observe_first["recovery_1"]["verdict"] == "ALREADY_COMPLETE"
    assert observe_first["recovery_1"]["steps_resumed"] == []


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
