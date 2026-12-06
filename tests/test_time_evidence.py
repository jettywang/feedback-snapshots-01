"""Focused tests for the three-source registry time evidence check.

Run: .venv/bin/python -m pytest -q tests/test_time_evidence.py
The check builds real regf fixtures in a tmp directory and verifies the same
invariants as the standalone CLI (counts, types, precision, carry, missing
vs zero, recovery states and the rendered report).
"""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from time_evidence.evidence import build_and_check, render_markdown  # noqa: E402


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    out = tmp_path_factory.mktemp("time-evidence")
    return build_and_check(out)


def test_all_checks_pass(report):
    failed = [c for c in report["checks"] if not c["passed"]]
    assert report["all_checks_passed"], "failed checks: " + json.dumps(failed, ensure_ascii=False, indent=2)
    assert report["checks_total"] >= 20


def test_fixture_counts_and_types(report):
    a = report["analyses"]["hive_a"]
    b = report["analyses"]["hive_b"]
    assert a["counts"] == {"keys": 9, "values": 14, "nk_timestamp_fields": 9,
                           "header_timestamp_fields": 1}
    assert b["counts"] == {"keys": 6, "values": 9, "nk_timestamp_fields": 6,
                           "header_timestamp_fields": 1}
    assert a["type_counts"] == {"RegSZ": 4, "RegBin": 4, "RegDWord": 3, "RegQWord": 3}
    assert b["type_counts"] == {"RegSZ": 4, "RegDWord": 3, "RegBin": 1, "RegQWord": 1}
    assert a["integrity"]["checksum_valid"] and a["integrity"]["recovery"] == [False, False]
    assert b["integrity"]["checksum_valid"] and b["integrity"]["recovery"] == [False, False]


def test_same_second_ticks_and_carry(report):
    keys = {k["path"]: k for k in report["analyses"]["hive_a"]["keys"]}
    edge = keys[r"SOFTWARE\TimeLab\TickCarryEdge"]
    nxt = keys[r"SOFTWARE\TimeLab\TickNextSec"]
    assert edge["utc_exact_100ns"] == "2026-12-07T00:37:00.9999999Z"
    assert nxt["utc_exact_100ns"] == "2026-12-07T00:37:01.0000000Z"
    assert nxt["raw_ticks"] - edge["raw_ticks"] == 1
    # python-registry microsecond rounding carries the edge into the next second,
    # collapsing it with TickNextSec at datetime precision.
    assert edge["python_registry_datetime_naive_utc"] == "2026-12-07 00:37:01"
    assert nxt["python_registry_datetime_naive_utc"] == "2026-12-07 00:37:01"
    assert edge["asset_display_floor"] == "2026-12-07 00:37:00 UTC"
    assert edge["asset_display_round_half_even"] == "2026-12-07 00:37:01 UTC"


def test_app_sources_share_display_but_keep_precision(report):
    app = {r["name"]: r for r in report["app_time_evidence"]}
    ok = [r for r in report["app_time_evidence"] if r["status"] == "OK"]
    assert len(ok) == 9
    assert {r["asset_display"] for r in ok} == {"2026-12-07 00:37:00 UTC"}
    assert app["TimeFiletimeQ"]["precision"].startswith("100ns")
    assert app["TimeUnixMs"]["precision"] == "1ms"
    assert app["TimeUnixSec"]["precision"] == "1s"
    assert app["TimeStringLocal"]["bias_minutes"] == -480
    assert app["TimeStringLocal"]["utc_second_floor"] == "2026-12-07T00:37:00Z"
    assert app["TimeSystemTimeBin"]["utc_second_floor"] == "2026-12-07T00:37:00Z"
    assert app["LastSyncTime"]["status"] == "OK"


def test_zero_missing_empty_unparseable_are_distinct(report):
    app = {(r["hive_file"], r["name"]): r for r in report["app_time_evidence"]}
    assert app[("case_machine_SOFTWARE.hive", "TimeZeroQ")]["status"] == "ZERO_EPOCH_PRESENT"
    assert app[("case_machine_SOFTWARE.hive", "TimeZeroQ")]["utc_second_floor"] == "1601-01-01T00:00:00Z"
    assert app[("case_machine_SOFTWARE.hive", "TimeZeroUnix")]["utc_second_floor"] == "1970-01-01T00:00:00Z"
    assert app[("case_machine_SOFTWARE.hive", "TimeGarbage")]["status"] == "UNPARSEABLE_PRESENT"
    assert app[("case_machine_SOFTWARE.hive", "TimeEmptyBin")]["status"] == "EMPTY_DATA"
    assert report["missing_expectations"][0]["value_present"] is False
    keys = {k["path"]: k for k in report["analyses"]["hive_a"]["keys"]}
    assert keys[r"SOFTWARE\TimeLab\KeyZeroNKTime"]["status"] == "ZERO_FIELD"
    assert keys[r"SOFTWARE\NoTimeEvidence"]["values_number"] == 1


def test_recovery_variants_and_shipped_samples(report):
    ds = report["analyses"]["dirty_sequence"]["integrity"]
    dc = report["analyses"]["dirty_checksum"]["integrity"]
    assert ds["recovery"] == [False, True]
    assert dc["recovery"] == [True, True]
    issue = report["analyses"]["shipped_issue22"]
    assert issue is not None and issue["counts"]["values"] == 10
    log1 = report["analyses"]["shipped_log1"]
    assert log1 is not None and log1["integrity"]["recovery"] == [False, True]


def test_markdown_report_contains_key_conclusions(report):
    md = render_markdown(report)
    for phrase in ("块头更新时间", "键最后写入", "应用设置值时间", "TickCarryEdge",
                   "ZERO_EPOCH_PRESENT", "ABSENT", "跨秒", "python-registry",
                   "不能据此", "PASS"):
        assert phrase in md
    assert report["all_checks_passed"] is True
