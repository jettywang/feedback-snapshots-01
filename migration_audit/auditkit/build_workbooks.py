"""用仓库内 XlsxWriter 生成迁移核对产物。

生成三份工作簿：
1. legacy_privacy_archive_epoch1900.xlsx —— 迁移前旧表（1900 纪元；跨地区两行以
   aware UTC + remove_timezone=True 写入，复现“写入前去掉时区信息”）。
2. retention_short_table_epoch1900.xlsx —— 新短表，Excel 1900 纪元。
3. retention_short_table_epoch1904.xlsx —— 新短表，Excel 1904 纪元。

写入的日期单元格一律是“业务约定的无时区表面时间”，显示格式保持
yyyy-mm-dd hh:mm:ss；时区/地区绑定只存在于证据包与核对报告中。
"""

from __future__ import annotations

import json
import sys
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any

# 保证无论是否 editable 安装，都使用本快照仓库内的 xlsxwriter。
_WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
if (_WORKSPACE_ROOT / "xlsxwriter").is_dir() and str(_WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(_WORKSPACE_ROOT))

import xlsxwriter  # noqa: E402

from . import schema  # noqa: E402
from . import timecore as tc  # noqa: E402

FIXED_CREATED = datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc)


def load_inputs(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def evidence_index(inputs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["evidence_id"]: item for item in inputs["evidence"]}


def record_surface_for_new_table(
    record: dict[str, Any], evidence: dict[str, Any]
) -> datetime:
    """新短表 E 列应保存的业务本地表面时间（naive）。"""
    source = record.get("new_table_surface_source", "approved_local_wall")
    if source == "explicit_naive_surface":
        return tc.parse_iso_naive(record["surface"])
    canonical = record.get("canonical_instant_utc")
    if not canonical:
        raise ValueError(f"记录 {record['record_id']} 缺少规范瞬间或显式表面时间")
    return tc.instant_to_approved_surface(tc.parse_utc(canonical), evidence)


def _common_formats(wb: xlsxwriter.Workbook, inputs: dict[str, Any]) -> dict[str, Any]:
    task = inputs["task"]
    return {
        "header": wb.add_format(
            {
                "bold": True,
                "font_color": "#FFFFFF",
                "bg_color": "#1F4E78",
                "align": "center",
                "valign": "vcenter",
                "border": 1,
                "text_wrap": True,
                "font_size": 10,
            }
        ),
        "text": wb.add_format({"valign": "top", "border": 1, "text_wrap": True, "font_size": 10}),
        "text_center": wb.add_format(
            {"align": "center", "valign": "top", "border": 1, "font_size": 10}
        ),
        "datetime": wb.add_format(
            {
                "num_format": task["display_datetime_format"],
                "valign": "top",
                "border": 1,
                "font_size": 10,
            }
        ),
        "date": wb.add_format(
            {
                "num_format": task["display_date_format"],
                "valign": "top",
                "border": 1,
                "font_size": 10,
            }
        ),
        "serial": wb.add_format(
            {
                "num_format": task["serial_mirror_format"],
                "valign": "top",
                "border": 1,
                "font_size": 10,
                "font_name": "Menlo",
            }
        ),
        "decision_retain": wb.add_format(
            {"bold": True, "font_color": "#1E7B34", "valign": "top", "border": 1, "font_size": 10}
        ),
        "decision_dispose": wb.add_format(
            {"bold": True, "font_color": "#9C5400", "valign": "top", "border": 1, "font_size": 10}
        ),
        "decision_hold": wb.add_format(
            {
                "bold": True,
                "font_color": "#B00020",
                "bg_color": "#FDE7EA",
                "valign": "top",
                "border": 1,
                "font_size": 10,
            }
        ),
        "note_sheet": wb.add_format({"valign": "top", "text_wrap": True, "font_size": 10}),
        "note_title": wb.add_format({"bold": True, "font_size": 12, "font_color": "#1F4E78"}),
    }


def _decision_format(formats: dict[str, Any], decision: str):
    return {
        "RETAIN": formats["decision_retain"],
        "DISPOSE_ELIGIBLE": formats["decision_dispose"],
        "HOLD_FOR_AUDIT": formats["decision_hold"],
    }[decision]


def build_short_table(
    inputs: dict[str, Any], artifact: dict[str, Any], out_path: Path
) -> dict[str, Any]:
    epoch = int(artifact["epoch"])
    wb = xlsxwriter.Workbook(
        str(out_path),
        {"date_1904": epoch == 1904, "nan_inf_to_errors": True},
    )
    wb.set_properties(
        {
            "title": f"隐私保留迁移核对短表（{epoch} 纪元）",
            "author": "迁移核对套件 auditkit",
            "subject": "业务地区本地日期与工作簿纪元/时区证据对账",
            "comments": "序列由 XlsxWriter 按工作簿纪元写出；保留决定由 auditkit 独立复算。",
            "created": FIXED_CREATED,
        }
    )
    formats = _common_formats(wb, inputs)
    ws = wb.add_worksheet(artifact["sheet"])
    ws.set_tab_color("#1F4E78")

    widths = [18, 30, 20, 34, 22, 20, 10, 22, 14, 14, 22, 46]
    for col, width in enumerate(widths):
        ws.set_column(col, col, width)
    for col, title in enumerate(schema.SHORT_TABLE_HEADERS):
        ws.write(0, col, title, formats["header"])
    ws.set_row(0, 34)
    ws.freeze_panes(1, 0)

    evidence_by_id = evidence_index(inputs)
    as_of = date.fromisoformat(inputs["task"]["audit_as_of"])
    years = int(inputs["task"]["retention_policy"]["retention_years"])

    row_records: list[dict[str, Any]] = []
    for row_offset, record in enumerate(inputs["records"]):
        row = row_offset + 1
        evidence = evidence_by_id[record["evidence_id"]]
        surface = record_surface_for_new_table(record, evidence)
        epoch_flag = epoch == 1904

        if evidence["basis_type"] == "NONE":
            resolved = None
            local_day: date | None = None
            decision = "HOLD_FOR_AUDIT"
            until: date | None = None
            basis_kind_text = schema.BASIS_KIND_TEXT["NONE"]
            basis_detail = evidence["offset_note"]
        else:
            resolved = tc.surface_to_resolved(surface, evidence)
            local_day = resolved.local_date
            decision, until = tc.retention_decision(as_of, local_day, years)
            basis_kind_text = schema.BASIS_KIND_TEXT[evidence["basis_type"]]
            if evidence["basis_type"] == "IANA_REGION":
                offset_text = f"{evidence['region']}（事件偏移 "
                off = int(evidence["offset_minutes_at_event"])
                sign = "+" if off >= 0 else "-"
                offset_text += f"UTC{sign}{abs(off) // 60:02d}:{abs(off) % 60:02d}）"
                basis_detail = offset_text
            else:
                basis_detail = resolved.offset_text
                if evidence.get("region_hint"):
                    basis_detail += f"；地区提示 {evidence['region_hint']}"

        serial_mirror = tc.naive_to_serial(surface, epoch)
        note = record.get("oracle", {}).get("expected_utc_instant") or "无规范瞬间"
        if record["scenario_class"] == "cross_region_date_line":
            note = (
                f"同一 UTC 瞬间 {record['canonical_instant_utc']}；"
                f"证据 {evidence['evidence_id']} 绑定 {basis_detail}"
            )
        elif record["scenario_class"] == "dst_fallback_same_wall_twice":
            note = (
                f"表面时间在回拨夜出现两次；本行对应 UTC {record['canonical_instant_utc']}，"
                f"与另一行序列完全相同但偏移证据不同"
            )
        elif record["scenario_class"] == "no_reliable_timezone_source":
            note = (
                "显示与回拨行相同但无批准地区/偏移来源；迁移后仍须留内审核对，"
                "禁止按显示补时区或给出保留结论"
            )
        elif record["scenario_class"] == "expiry_control":
            note = f"到期对照；规范瞬间 {record['canonical_instant_utc']}"

        ws.write(row, schema.COL_RECORD_ID, record["record_id"], formats["text"])
        ws.write(row, schema.COL_SCENARIO, record["scenario_label"], formats["text"])
        ws.write(row, schema.COL_BASIS_KIND, basis_kind_text, formats["text_center"])
        ws.write(row, schema.COL_BASIS_DETAIL, basis_detail, formats["text"])
        ws.write_datetime(row, schema.COL_SURFACE, surface, formats["datetime"])
        ws.write_number(row, schema.COL_SERIAL_MIRROR, serial_mirror, formats["serial"])
        ws.write(row, schema.COL_EPOCH, str(epoch), formats["text_center"])
        ws.write(row, schema.COL_EVIDENCE_ID, evidence["evidence_id"], formats["text"])
        if local_day is None:
            ws.write(row, schema.COL_LOCAL_DATE, "证据不足，不计算", formats["decision_hold"])
            ws.write(row, schema.COL_RETENTION_UNTIL, "—", formats["text_center"])
        else:
            ws.write_datetime(
                row, schema.COL_LOCAL_DATE,
                datetime.combine(local_day, time(0, 0)), formats["date"],
            )
            ws.write_datetime(
                row, schema.COL_RETENTION_UNTIL,
                datetime.combine(until, time(0, 0)), formats["date"],
            )
        ws.write(
            row, schema.COL_DECISION,
            schema.DECISION_TEXT[decision],
            _decision_format(formats, decision),
        )
        ws.write(row, schema.COL_NOTE, note, formats["text"])
        ws.set_row(row, 42)

        row_records.append(
            {
                "record_id": record["record_id"],
                "surface_written": surface.isoformat(sep=" "),
                "serial_mirror_independent": serial_mirror,
                "decision_by_builder": decision,
            }
        )

    _write_notes_sheet(wb, formats, "核对说明", schema.SHORT_TABLE_SHEET_NOTES)
    wb.close()
    return {
        "path": str(out_path),
        "epoch": epoch,
        "sheet": artifact["sheet"],
        "rows": row_records,
        "xlsxwriter_version": xlsxwriter.__version__,
    }


def build_legacy(
    inputs: dict[str, Any], artifact: dict[str, Any], out_path: Path
) -> dict[str, Any]:
    # remove_timezone=True 复现旧管线“写入前去掉时区信息”：aware datetime 仅
    # replace(tzinfo=None)，序列保留其原有分量（对 UTC 输入即 UTC 墙钟分量）。
    wb = xlsxwriter.Workbook(
        str(out_path),
        {"date_1904": False, "remove_timezone": True, "nan_inf_to_errors": True},
    )
    wb.set_properties(
        {
            "title": "迁移前旧隐私记录工作簿（1900 纪元，含时区剥离谱系）",
            "author": "迁移核对套件 auditkit（旧表夹具）",
            "subject": "模拟旧管线保存的无时区序列",
            "created": FIXED_CREATED,
        }
    )
    formats = _common_formats(wb, inputs)
    ws = wb.add_worksheet(artifact["sheet"])
    ws.set_tab_color("#7F7F7F")

    widths = [18, 26, 22, 20, 38, 22, 50]
    for col, width in enumerate(widths):
        ws.set_column(col, col, width)
    for col, title in enumerate(schema.LEGACY_HEADERS):
        ws.write(0, col, title, formats["header"])
    ws.set_row(0, 34)
    ws.freeze_panes(1, 0)

    evidence_by_id = evidence_index(inputs)
    row_records: list[dict[str, Any]] = []
    for row_offset, record in enumerate(inputs["records"]):
        row = row_offset + 1
        legacy = record["legacy"]
        evidence = evidence_by_id[record["evidence_id"]]
        surface_naive = tc.parse_iso_naive(legacy["surface"])

        if legacy["lineage"] == "utc_stripped_remove_timezone":
            # 旧管线持有 aware UTC 时间，经 remove_timezone 写入；直接传 aware 对象，
            # 让 XlsxWriter 真实执行剥离与序列编码路径。
            aware_utc = tc.parse_utc(record["canonical_instant_utc"])
            ws.write_datetime(row, schema.LEGACY_COL_SURFACE, aware_utc, formats["datetime"])
            written_surface_for_check = surface_naive
        else:
            ws.write_datetime(
                row, schema.LEGACY_COL_SURFACE, surface_naive, formats["datetime"]
            )
            written_surface_for_check = surface_naive

        serial_mirror = tc.naive_to_serial(written_surface_for_check, 1900)
        ws.write(row, schema.LEGACY_COL_RECORD_ID, record["record_id"], formats["text"])
        ws.write(
            row, schema.LEGACY_COL_REGION_LABEL,
            legacy.get("region_label_free_text", ""), formats["text"],
        )
        ws.write_number(
            row, schema.LEGACY_COL_SERIAL_MIRROR, serial_mirror, formats["serial"]
        )
        ws.write(row, schema.LEGACY_COL_LINEAGE, legacy["lineage"], formats["text"])
        ws.write(row, schema.LEGACY_COL_EVIDENCE_ID, evidence["evidence_id"], formats["text"])
        ws.write(row, schema.LEGACY_COL_NOTE, legacy["note"], formats["text"])
        ws.set_row(row, 42)
        row_records.append(
            {
                "record_id": record["record_id"],
                "surface_expected_from_lineage": written_surface_for_check.isoformat(sep=" "),
                "serial_mirror_independent": serial_mirror,
                "lineage": legacy["lineage"],
            }
        )

    _write_notes_sheet(wb, formats, "旧表说明", schema.LEGACY_SHEET_NOTES)
    wb.close()
    return {
        "path": str(out_path),
        "epoch": 1900,
        "sheet": artifact["sheet"],
        "rows": row_records,
        "xlsxwriter_version": xlsxwriter.__version__,
    }


def _write_notes_sheet(wb: xlsxwriter.Workbook, formats: dict[str, Any], name: str, notes: list[str]) -> None:
    note_ws = wb.add_worksheet(name)
    note_ws.set_column(0, 0, 110)
    note_ws.write(0, 0, "迁移核对说明", formats["note_title"])
    for index, line in enumerate(notes, start=2):
        note_ws.write(index, 0, f"{index - 1}. {line}", formats["note_sheet"])
        note_ws.set_row(index, 30)


def build_all(inputs: dict[str, Any], workbooks_dir: Path) -> dict[str, dict[str, Any]]:
    workbooks_dir.mkdir(parents=True, exist_ok=True)
    built: dict[str, dict[str, Any]] = {}
    for artifact in inputs["artifacts"]:
        out_path = workbooks_dir / artifact["filename"]
        if artifact["key"] == "legacy":
            built[artifact["key"]] = build_legacy(inputs, artifact, out_path)
        else:
            built[artifact["key"]] = build_short_table(inputs, artifact, out_path)
    return built
