"""End-to-end test for the per-database WAL receipt drill.

Runs the real multi-process scenario (busy site, crash-before-receipt site,
concurrent snapshot write, retry reconciliation, independent verification)
inside a pytest temporary directory.
"""

from __future__ import annotations

import json

import pytest

from field_wal.drill import run_drill


def test_two_site_wal_receipt_drill(tmp_path):
    workdir = tmp_path / "field_drill"
    result = run_drill(workdir)

    assert result["ok"] is True
    report = json.loads((workdir / "report.json").read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["failed_checks"] == []

    check_ids = {check["id"]: check for check in report["checks"]}
    for site in ("site-a", "site-b"):
        assert check_ids[f"pragma_wal_{site}"]["ok"]
        assert check_ids[f"receipt_confirmed_{site}"]["ok"]
        assert check_ids[f"writes_exactly_once_{site}"]["ok"]
        assert check_ids[f"old_snapshot_vs_current_{site}"]["ok"]
        assert check_ids[f"small_read_under_200ms_{site}"]["ok"]
        assert check_ids[f"small_write_under_200ms_{site}"]["ok"]

    assert check_ids["busy_then_confirmed_site-a"]["ok"]
    assert check_ids["crash_receipt_gap_reconciled_site-b"]["ok"]
    assert check_ids["main_file_only_copy_misses_wal_tail_site-b"]["ok"]

    # Headline data判据: old snapshot gen-1 is distinct from current gen-3.
    for site in ("site-a", "site-b"):
        site_report = report["sites"][site]
        assert site_report["snapshot_evidence"]["chaos_old_read"] == {
            "value": "gen-1", "gen": 1}
        assert site_report["snapshot_evidence"]["current_live"] == {
            "value": "gen-3", "gen": 3}
        assert site_report["latency"]["pass"] is True
        assert site_report["latency"]["gate"]["max_ms"] < 200.0
        assert site_report["latency"]["write_pass"] is True
        assert site_report["latency"]["small_writes"]["max_ms"] < 200.0

    drill_result = json.loads((workdir / "drill-result.json").read_text(encoding="utf-8"))
    assert drill_result["ok"] is True
