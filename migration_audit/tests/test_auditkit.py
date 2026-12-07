"""迁移核对套件的单元与端到端测试。

独立 oracle 锚点来自任务设计阶段的手算/zoneinfo 计算，不调用套件自身结论。
"""

from __future__ import annotations

import json
import sys
from datetime import date, datetime
from pathlib import Path

import pytest

KIT_DIR = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = KIT_DIR.parent
for path in (str(KIT_DIR), str(WORKSPACE_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

from auditkit import timecore as tc  # noqa: E402
from auditkit.build_workbooks import load_inputs  # noqa: E402
from auditkit.pipeline import run_pipeline  # noqa: E402
from auditkit.readback import read_workbook  # noqa: E402
from auditkit.report import render_markdown  # noqa: E402

INPUTS_PATH = KIT_DIR / "inputs" / "migration_inputs.json"
UTC = tc.timezone.utc


@pytest.fixture(scope="module")
def inputs():
    return load_inputs(INPUTS_PATH)


def evidence_map(inputs):
    return {item["evidence_id"]: item for item in inputs["evidence"]}


# ---- 纪元编解码：硬编码独立锚点 -------------------------------------------

def test_epoch_known_anchors():
    assert tc.serial_to_naive(45292.0, 1900) == datetime(2024, 1, 1, 0, 0)
    assert tc.serial_to_naive(43830.0, 1904) == datetime(2024, 1, 1, 0, 0)
    assert tc.serial_to_naive(45599.0625, 1900) == datetime(2024, 11, 3, 1, 30)
    assert tc.serial_to_naive(44137.0625, 1904) == datetime(2024, 11, 3, 1, 30)
    assert tc.serial_to_naive(44362.375, 1900) == datetime(2021, 6, 15, 9, 0)


def test_serial_encoding_matches_hand_oracle():
    assert tc.naive_to_serial(datetime(2024, 1, 1, 8, 30), 1900) == pytest.approx(
        45292.3541666667, abs=1e-9
    )
    assert tc.naive_to_serial(datetime(2024, 1, 1, 8, 30), 1904) == pytest.approx(
        43830.3541666667, abs=1e-9
    )
    assert tc.naive_to_serial(datetime(2023, 12, 31, 16, 30), 1900) == pytest.approx(
        45291.6875, abs=1e-12
    )
    assert tc.naive_to_serial(datetime(2024, 11, 3, 1, 30), 1900) == pytest.approx(
        45599.0625, abs=1e-12
    )
    assert tc.SERIAL_EPOCH_DELTA_DAYS == 1462


@pytest.mark.parametrize("epoch", [1900, 1904])
def test_codec_roundtrip_modern_dates(epoch):
    days = [date(2000, 1, 1), date(2019, 2, 28), date(2024, 2, 29),
            date(2024, 12, 31), date(2026, 12, 8)]
    for day in days:
        for hour, minute in [(0, 0), (8, 30), (23, 59)]:
            naive = datetime(day.year, day.month, day.day, hour, minute)
            serial = tc.naive_to_serial(naive, epoch)
            back = tc.round_to_second(tc.serial_to_naive(serial, epoch))
            assert back == naive


def test_independent_codec_agrees_with_xlsxwriter_encoder():
    """独立实现与 XlsxWriter 实际编码器在现代日期上一致（仅 ULP 级差异）。"""
    from xlsxwriter.utility import _datetime_to_excel_datetime as xw_convert

    grid = [
        datetime(2021, 6, 15, 9, 0),
        datetime(2023, 7, 15, 14, 0),
        datetime(2023, 12, 31, 16, 30),
        datetime(2024, 1, 1, 0, 30),
        datetime(2024, 1, 1, 8, 30),
        datetime(2024, 11, 3, 1, 30),
        datetime(2026, 12, 8, 12, 0),
    ]
    for naive in grid:
        for epoch_flag in (False, True):
            ours = tc.naive_to_serial(naive, 1904 if epoch_flag else 1900)
            theirs = xw_convert(naive, epoch_flag, False)
            assert abs(ours - theirs) < 1e-9, (naive, epoch_flag, ours, theirs)


# ---- 场景时间事实 -----------------------------------------------------------

def test_cross_region_same_instant_different_local_dates(inputs):
    ev = evidence_map(inputs)
    instant = tc.parse_utc("2024-01-01T00:30:00Z")
    sh_surface = tc.instant_to_approved_surface(instant, ev["APR-RET-2024-0091"])
    la_surface = tc.instant_to_approved_surface(instant, ev["APR-RET-2024-0092"])
    sh = tc.surface_to_resolved(sh_surface, ev["APR-RET-2024-0091"])
    la = tc.surface_to_resolved(la_surface, ev["APR-RET-2024-0092"])
    assert sh_surface == datetime(2024, 1, 1, 8, 30)
    assert la_surface == datetime(2023, 12, 31, 16, 30)
    assert sh.local_date == date(2024, 1, 1)
    assert sh.offset_minutes == 480
    assert la.local_date == date(2023, 12, 31)
    assert la.offset_minutes == -480
    assert sh.instant_utc == la.instant_utc == instant


def test_dst_fallback_same_surface_two_instants(inputs):
    ev = evidence_map(inputs)
    surface = tc.parse_iso_naive("2024-11-03T01:30:00")
    first = tc.surface_to_resolved(surface, ev["APR-RET-2024-0207-A"])
    second = tc.surface_to_resolved(surface, ev["APR-RET-2024-0207-B"])
    assert first.instant_utc == datetime(2024, 11, 3, 5, 30, tzinfo=UTC)
    assert second.instant_utc == datetime(2024, 11, 3, 6, 30, tzinfo=UTC)
    assert first.local_date == second.local_date == date(2024, 11, 3)
    assert tc.naive_to_serial(surface, 1900) == 45599.0625
    assert tc.naive_to_serial(surface, 1904) == 44137.0625


def test_missing_evidence_never_resolves(inputs):
    ev = evidence_map(inputs)["EVID-MISSING-TZ-2024-07"]
    with pytest.raises(tc.MissingTimezoneEvidence):
        tc.surface_to_resolved(tc.parse_iso_naive("2024-11-03T01:30:00"), ev)
    decision, until = tc.retention_decision(date(2026, 12, 8), None, 3)
    assert decision == "HOLD_FOR_AUDIT" and until is None


def test_retention_boundaries_and_region_divergence():
    as_of = date(2026, 12, 8)
    sh_decision, sh_until = tc.retention_decision(as_of, date(2024, 1, 1), 3)
    la_decision, la_until = tc.retention_decision(as_of, date(2023, 12, 31), 3)
    assert (sh_decision, sh_until) == ("RETAIN", date(2027, 1, 1))
    assert (la_decision, la_until) == ("RETAIN", date(2026, 12, 31))
    # 边界日含当天仍保留；跨到 2027-01-01 时美西已到期、上海仍保留。
    la_at_boundary, _ = tc.retention_decision(date(2027, 1, 1), date(2023, 12, 31), 3)
    sh_at_boundary, _ = tc.retention_decision(date(2027, 1, 1), date(2024, 1, 1), 3)
    assert la_at_boundary == "DISPOSE_ELIGIBLE"
    assert sh_at_boundary == "RETAIN"
    la_next_day, _ = tc.retention_decision(date(2027, 1, 2), date(2024, 1, 1), 3)
    assert la_next_day == "DISPOSE_ELIGIBLE"


# ---- 端到端流水线（临时目录） ----------------------------------------------

def test_end_to_end_pipeline_all_checks_pass(tmp_path):
    report = run_pipeline(INPUTS_PATH, tmp_path, rebuild=True)
    assert report["all_checks_pass"] is True
    failures = [c for c in report["checks"] if c["status"] != "PASS"]
    assert failures == []

    for name in [
        "reconciliation.json",
        "reconciliation_report.md",
        "short_table_epoch1900_readback.csv",
        "short_table_epoch1904_readback.csv",
        "legacy_readback.csv",
        "workbooks/retention_short_table_epoch1900.xlsx",
        "workbooks/retention_short_table_epoch1904.xlsx",
        "workbooks/legacy_privacy_archive_epoch1900.xlsx",
    ]:
        assert (tmp_path / name).exists(), name

    data = json.loads((tmp_path / "reconciliation.json").read_text(encoding="utf-8"))
    # 迁移前后决定 parity
    for rid, matrix in data["decision_matrix"].items():
        assert set(matrix.values()) == {
            "HOLD_FOR_AUDIT" if rid == "REC-LEGACY-NOTZ" else matrix["table_1900"]
        }
    assert data["decision_matrix"]["REC-LEGACY-NOTZ"] == {
        "legacy": "HOLD_FOR_AUDIT",
        "table_1900": "HOLD_FOR_AUDIT",
        "table_1904": "HOLD_FOR_AUDIT",
    }
    assert data["decision_matrix"]["REC-EXPIRED-SG"]["table_1900"] == "DISPOSE_ELIGIBLE"

    # 直接读回 1904 产物的纪元标志与关键序列
    xr1904 = read_workbook(tmp_path / "workbooks" / "retention_short_table_epoch1904.xlsx")
    assert xr1904.date_1904 is True
    xr1900 = read_workbook(tmp_path / "workbooks" / "retention_short_table_epoch1900.xlsx")
    assert xr1900.date_1904 is False
    legacy = read_workbook(tmp_path / "workbooks" / "legacy_privacy_archive_epoch1900.xlsx")
    assert legacy.date_1904 is False

    md = (tmp_path / "reconciliation_report.md").read_text(encoding="utf-8")
    for needle in [
        "## 2. 短表一：Excel 1900 纪元",
        "## 3. 短表二：Excel 1904 纪元",
        "45292.35416666666",
        "43830.35416666666",
        "45599.0625",
        "44137.0625",
        "2023-12-31",
        "2024-11-03T05:30:00Z",
        "2024-11-03T06:30:00Z",
        "HOLD_FOR_AUDIT",
        "REC-LEGACY-NOTZ",
        "1462",
        "依据不足",
    ]:
        assert needle in md, f"报告缺少 {needle!r}"


def test_check_only_mode_reuses_built_workbooks(tmp_path):
    run_pipeline(INPUTS_PATH, tmp_path, rebuild=True)
    report = run_pipeline(INPUTS_PATH, tmp_path, rebuild=False)
    assert report["all_checks_pass"] is True


def test_report_render_contains_separated_evidence_classes(tmp_path, inputs):
    report = run_pipeline(INPUTS_PATH, tmp_path, rebuild=True)
    md = render_markdown(inputs, report)
    assert "地区证据（3 条）" in md
    assert "偏移证据（2 条）" in md
    assert "依据不足（1 条）" in md
    assert report["evidence_separation"]["region"][0]["region"] == "Asia/Shanghai"
    assert report["evidence_separation"]["fixed_offset"][0]["offset_minutes_at_event"] == -240
    assert report["evidence_separation"]["insufficient"][0]["evidence_id"] == "EVID-MISSING-TZ-2024-07"
