"""Extract provenance evidence from the XLS fixtures via xlrd's actual reads.

For every workbook we keep two independent xlrd read snapshots:
  * formatting_info=True  -> full cell -> XF -> FORMAT key -> this workbook's
                             format string chain;
  * formatting_info=False -> the default read: raw ctype/value only through the
                             public Cell API (Cell.xf_index is None).

A byte-level BIFF audit (biff_audit) records the actual FORMAT/XF/cell records.
Display values are recomputed only by display_recompute, and only when the
format definition exists in the SAME workbook and the identifier portion is
explainable.  Everything else is recorded as an explicit evidence gap.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import xlrd

sys.path.insert(0, str(Path(__file__).resolve().parent))

from biff8_cfb import sha256_file  # noqa: E402
from biff_audit import walk_records  # noqa: E402
from display_recompute import recompute_display, run_selftest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
EVIDENCE = ROOT / "evidence"

CTYPE_NAMES = {
    0: "EMPTY",
    1: "TEXT",
    2: "NUMBER",
    3: "DATE",
    4: "BOOLEAN",
    5: "ERROR",
    6: "BLANK",
}
FORMAT_TYPE_NAMES = {0: "FUN/unknown", 1: "DATE", 2: "NUMBER", 3: "GENERAL", 4: "TEXT"}

DEFAULT_FILES = [
    ("workbook_a", FIXTURES / "customer_ids_a.xls"),
    ("workbook_b", FIXTURES / "customer_ids_b.xls"),
    ("workbook_a_mutated_one_format", FIXTURES / "customer_ids_a_mutated_one_format.xls"),
]


def json_safe(value: Any) -> Any:
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return repr(value)
        return value
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    return repr(value)


def snapshot_xlrd(path: Path, formatting_info: bool) -> Dict[str, Any]:
    log_buffer = io.StringIO()
    started = time.perf_counter()
    book = xlrd.open_workbook(
        str(path), formatting_info=formatting_info, logfile=log_buffer, verbosity=0
    )
    elapsed = time.perf_counter() - started

    format_table: Dict[str, Dict[str, Any]] = {}
    for key, fmt in book.format_map.items():
        format_table[str(key)] = {
            "format_key": key,
            "format_str": fmt.format_str,
            "format_type": getattr(fmt, "type", None),
            "format_type_name": FORMAT_TYPE_NAMES.get(getattr(fmt, "type", -1), "?"),
        }

    xf_table: List[Dict[str, Any]] = []
    for index, xf in enumerate(book.xf_list):
        xf_table.append({
            "xf_index": index,
            "font_index": xf.font_index,
            "format_key": xf.format_key,
            "is_style": bool(xf.is_style),
            "parent_style_index": xf.parent_style_index,
        })

    sheets: List[Dict[str, Any]] = []
    for sheet_index, sheet in enumerate(book.sheets()):
        cells: List[Dict[str, Any]] = []
        for rowx in range(sheet.nrows):
            for colx in range(sheet.ncols):
                cell = sheet.cell(rowx, colx)
                coord = xlrd.cellname(rowx, colx)
                record = {
                    "coord": coord,
                    "rowx": rowx,
                    "colx": colx,
                    "ctype": cell.ctype,
                    "ctype_name": CTYPE_NAMES.get(cell.ctype, "UNKNOWN"),
                    "value": json_safe(cell.value),
                    "value_repr": repr(cell.value),
                    "cell_xf_index": cell.xf_index,
                }
                if formatting_info:
                    record["sheet_cell_xf_index"] = sheet.cell_xf_index(rowx, colx)
                    record["xf_index_stats"] = list(sheet._xf_index_stats)
                cells.append(record)
        sheets.append({
            "sheet_index": sheet_index,
            "name": sheet.name,
            "nrows": sheet.nrows,
            "ncols": sheet.ncols,
            "cell_xf_index_rows": len(sheet._cell_xf_indexes),
            "cells": cells,
        })

    snapshot = {
        "mode": "formatting_info=True" if formatting_info else "formatting_info=False",
        "formatting_info": formatting_info,
        "xlrd_version": xlrd.__version__,
        "xlrd_file": xlrd.__file__,
        "biff_version": book.biff_version,
        "datemode": getattr(book, "datemode", None),
        "load_seconds": round(elapsed, 6),
        "xlrd_log": log_buffer.getvalue().strip(),
        "format_map": format_table,
        "xf_list": xf_table,
        "sheets": sheets,
        "note": (
            "With formatting_info=False the public Cell API returns xf_index=None "
            "and Sheet._cell_xf_indexes is not populated; in this xlrd 2.0.2 build "
            "the global FORMAT/XF records are still parsed into book.format_map and "
            "book.xf_list, but the per-cell link is not exposed by this read mode."
        ),
    }
    book.release_resources()
    return snapshot


def load_biff_audit(path: Path) -> Dict[str, Any]:
    audit = walk_records(str(path))
    audit.pop("raw_file", None)
    return audit


def provenance_fingerprint(*, file_sha256: str, sheet: str, coord: str, ctype: int,
                          value_repr: str, xf_index: Optional[int],
                          format_key: Optional[int], format_str: Optional[str]) -> str:
    payload = json.dumps(
        [file_sha256, sheet, coord, ctype, value_repr, xf_index, format_key, format_str],
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_comparison_rows(file_label: str, path: Path, file_sha: str,
                          snap_fmt: Dict[str, Any], snap_no_fmt: Dict[str, Any],
                          audit: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_format_keys = {
        rec["parsed"].get("format_key"): rec["parsed"].get("format_str")
        for rec in audit["records"] if rec["opcode"] == 0x041E
    }
    no_fmt_index: Dict[tuple, Dict[str, Any]] = {}
    for sheet in snap_no_fmt["sheets"]:
        for cell in sheet["cells"]:
            no_fmt_index[(sheet["sheet_index"], cell["rowx"], cell["colx"])] = cell

    rows: List[Dict[str, Any]] = []
    for sheet in snap_fmt["sheets"]:
        sheet_name = sheet["name"]
        for cell in sheet["cells"]:
            key = (sheet["sheet_index"], cell["rowx"], cell["colx"])
            no_cell = no_fmt_index.get(key, {})
            xf_index = cell["cell_xf_index"]
            xf_entry = None
            format_key = None
            format_str = None
            format_type_name = None
            format_origin = "unresolved"
            if xf_index is not None and xf_index < len(snap_fmt["xf_list"]):
                xf_entry = snap_fmt["xf_list"][xf_index]
                format_key = xf_entry["format_key"]
                fmt_entry = snap_fmt["format_map"].get(str(format_key))
                if fmt_entry is not None:
                    format_str = fmt_entry["format_str"]
                    format_type_name = fmt_entry["format_type_name"]
                    if format_key in raw_format_keys:
                        format_origin = "workbook_FOR_biFF_record"
                    elif format_key in (0, 1, 2, 3, 4, 9, 10, 11, 12, 13, 14, 15, 16,
                                        17, 18, 19, 20, 21, 22, 37, 38, 39, 40, 41, 42,
                                        43, 44, 45, 46, 47, 48, 49):
                        format_origin = "xlrd_builtin_standard_format"
                    else:
                        format_origin = "xlrd_format_map_other"

            display = None
            display_status = None
            display_basis = None
            renderer: Dict[str, Any] = {}
            if cell["ctype"] == 1:  # XL_CELL_TEXT
                display = cell["value"]
                display_status = "confirmed_text_literal"
                display_basis = "xlrd CTYPE_TEXT: the stored string itself is the display"
            elif cell["ctype"] in (2, 3):  # NUMBER / DATE
                if format_str is None:
                    display_status = "gap_format_definition_missing"
                    display_basis = "no resolvable format definition in this workbook"
                else:
                    result = recompute_display(format_str, cell["value"])
                    renderer = result.to_dict()
                    if result.ok:
                        display = result.display
                        display_status = "confirmed_recomputed_from_workbook_format"
                        display_basis = (
                            "recomputed from this workbook's FORMAT key %s (%s); "
                            "renderer explained the identifier placeholder part"
                            % (format_key, format_origin)
                        )
                    else:
                        display_status = "gap_format_part_not_explainable"
                        display_basis = "format definition found but the identifier part cannot be " \
                                        "recomputed by the supported grammar: " + "; ".join(result.reasons)
            elif cell["ctype"] == 0 or cell["ctype"] == 6:
                display = ""
                display_status = "empty_cell"
                display_basis = "empty/blank cell"
            else:
                display_status = "gap_unsupported_cell_type_%s" % cell["ctype_name"]
                display_basis = "cell type not covered by the identifier comparison"

            mode_no_fmt_display: Optional[str]
            mode_no_fmt_status: str
            if no_cell.get("ctype") == 1:
                mode_no_fmt_display = no_cell.get("value")
                mode_no_fmt_status = "confirmed_text_literal_from_no_format_read"
            elif no_cell.get("ctype") in (2, 3):
                mode_no_fmt_display = None
                mode_no_fmt_status = "EVIDENCE_GAP_no_cell_to_format_link_in_formatting_info_False"
            else:
                mode_no_fmt_display = None
                mode_no_fmt_status = "not_applicable"

            fingerprint = provenance_fingerprint(
                file_sha256=file_sha, sheet=sheet_name, coord=cell["coord"],
                ctype=cell["ctype"], value_repr=cell["value_repr"],
                xf_index=xf_index, format_key=format_key, format_str=format_str,
            )
            rows.append({
                "file_label": file_label,
                "file_path": str(path.relative_to(ROOT)),
                "file_sha256": file_sha,
                "sheet": sheet_name,
                "coord": cell["coord"],
                "rowx": cell["rowx"],
                "colx": cell["colx"],
                "xlrd_ctype": cell["ctype"],
                "xlrd_ctype_name": cell["ctype_name"],
                "raw_value": cell["value"],
                "raw_value_repr": cell["value_repr"],
                "cell_xf_index_with_format_info": xf_index,
                "xf_record": xf_entry,
                "workbook_format_key": format_key,
                "workbook_format_origin": format_origin,
                "workbook_format_str": format_str,
                "workbook_format_type": format_type_name,
                "display_confirmed": display,
                "display_status": display_status,
                "display_basis": display_basis,
                "renderer": renderer,
                "mode_no_format": {
                    "xlrd_ctype": no_cell.get("ctype"),
                    "xlrd_ctype_name": no_cell.get("ctype_name"),
                    "raw_value": no_cell.get("value"),
                    "raw_value_repr": no_cell.get("value_repr"),
                    "cell_xf_index": no_cell.get("cell_xf_index"),
                    "display": mode_no_fmt_display,
                    "display_status": mode_no_fmt_status,
                },
                "source_fingerprint": fingerprint,
            })
    return rows


def group_collisions(rows: List[Dict[str, Any]], *, column_only: Optional[int] = None
                     ) -> List[Dict[str, Any]]:
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        if column_only is not None and row["colx"] != column_only:
            continue
        display = row["display_confirmed"]
        if display is None or display == "":
            continue
        groups.setdefault(display, []).append(row)
    result = []
    for display, members in sorted(groups.items()):
        fingerprints = {m["source_fingerprint"] for m in members}
        result.append({
            "display": display,
            "member_count": len(members),
            "distinct_source_fingerprints": len(fingerprints),
            "merged_would_collapse_to": 1 if len(members) > 1 else len(members),
            "collision": len(members) > 1,
            "members": [
                {
                    "file_label": m["file_label"],
                    "file_path": m["file_path"],
                    "file_sha256": m["file_sha256"][:16],
                    "sheet": m["sheet"],
                    "coord": m["coord"],
                    "xlrd_ctype": m["xlrd_ctype"],
                    "xlrd_ctype_name": m["xlrd_ctype_name"],
                    "raw_value_repr": m["raw_value_repr"],
                    "cell_xf_index": m["cell_xf_index_with_format_info"],
                    "workbook_format_key": m["workbook_format_key"],
                    "workbook_format_str": m["workbook_format_str"],
                    "display_status": m["display_status"],
                    "source_fingerprint": m["source_fingerprint"],
                }
                for m in members
            ],
        })
    return result


def build_report(file_specs: List[tuple]) -> Dict[str, Any]:
    selftest = run_selftest()
    files_report = []
    all_rows: List[Dict[str, Any]] = []
    for label, path in file_specs:
        if not path.exists():
            files_report.append({"file_label": label, "path": str(path), "exists": False})
            continue
        file_sha = sha256_file(str(path))
        snap_fmt = snapshot_xlrd(path, True)
        snap_no_fmt = snapshot_xlrd(path, False)
        audit = load_biff_audit(path)
        rows = build_comparison_rows(label, path, file_sha, snap_fmt, snap_no_fmt, audit)
        all_rows.extend(rows)
        files_report.append({
            "file_label": label,
            "path": str(path.relative_to(ROOT)),
            "abs_path": str(path),
            "exists": True,
            "sha256": file_sha,
            "size_bytes": path.stat().st_size,
            "xlrd_version": snap_fmt["xlrd_version"],
            "xlrd_file": snap_fmt["xlrd_file"],
            "biff_version": snap_fmt["biff_version"],
            "raw_format_records": [
                {"stream_offset": r["stream_offset"], **r["parsed"]}
                for r in audit["records"] if r["opcode"] == 0x041E
            ],
            "raw_xf_records": [
                {"record_order": i, "stream_offset": r["stream_offset"], **r["parsed"]}
                for i, r in enumerate(x for x in audit["records"] if x["opcode"] == 0x00E0)
            ],
            "snapshot_with_format_info": snap_fmt,
            "snapshot_without_format_info": snap_no_fmt,
            "biff_audit": {k: v for k, v in audit.items() if k not in ("records",)},
            "comparison_rows": rows,
            "collision_groups_column_a": group_collisions(rows, column_only=0),
            "collision_groups_all_cells": group_collisions(rows),
        })

    crosswalk: Dict[str, Any] = {}
    base_files = [f for f in files_report if f.get("exists") and f["file_label"] in
                  ("workbook_a", "workbook_b", "workbook_a_mutated_one_format")]
    for f in base_files:
        crosswalk[f["file_label"]] = {
            fk: fstr for fk, fstr in
            ((r.get("format_key"), r.get("format_str")) for r in f["raw_format_records"])
        }
    same_index_diff_definition = []
    a = crosswalk.get("workbook_a", {})
    b = crosswalk.get("workbook_b", {})
    for key in sorted(set(a) & set(b)):
        same_index_diff_definition.append({
            "format_key": key,
            "definition_in_workbook_a": a[key],
            "definition_in_workbook_b": b[key],
            "different_definitions": a[key] != b[key],
        })

    mode_no_fmt_gaps = [
        {
            "file_label": r["file_label"], "coord": r["coord"],
            "raw_value_repr": r["raw_value_repr"], "ctype": r["xlrd_ctype_name"],
            "with_format_display": r["display_confirmed"],
            "mode_no_format_status": r["mode_no_format"]["display_status"],
        }
        for r in all_rows
        if r["mode_no_format"]["display_status"].startswith("EVIDENCE_GAP")
    ]

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "task": "Customer-number provenance: text-with-leading-zero vs "
                "numeric-with-workbook-padding-format",
        "method": [
            "Two hand-built but standards-conformant BIFF8/CFB XLS fixtures are read "
            "with the workspace xlrd 2.0.2 in formatting_info=True/False modes.",
            "Each workbook keeps its own FORMAT table; format identity is keyed by "
            "(file sha256, format key), never by format index alone.",
            "Display is recomputed only when the format definition is present in that "
            "workbook and the identifier placeholder grammar is fully explained.",
            "A third file is the surgical one-cell format mutation of workbook A.",
        ],
        "xlrd_selftest": selftest,
        "format_index_crosswalk": crosswalk,
        "same_index_different_definition": same_index_diff_definition,
        "mode_no_format_evidence_gaps": mode_no_fmt_gaps,
        "files": files_report,
        "all_rows": all_rows,
    }


CSV_COLUMNS = [
    ("file_label", "file_label"),
    ("file_path", "source_file"),
    ("file_sha256", "file_sha256"),
    ("sheet", "sheet"),
    ("coord", "cell"),
    ("xlrd_ctype_name", "xlrd_type"),
    ("raw_value_repr", "raw_value_from_xlrd"),
    ("cell_xf_index_with_format_info", "cell_xf_index"),
    ("workbook_format_key", "workbook_format_index"),
    ("workbook_format_origin", "format_definition_origin"),
    ("workbook_format_str", "workbook_format_string"),
    ("display_status", "display_status"),
    ("display_confirmed", "confirmed_display"),
    ("display_basis", "display_basis_or_gap_reason"),
    ("renderer.zero_pad_width", "recompute_zero_width"),
    ("mode_no_format.xlrd_ctype_name", "no_fmt_read_type"),
    ("mode_no_format.raw_value_repr", "no_fmt_read_value"),
    ("mode_no_format.cell_xf_index", "no_fmt_read_cell_xf"),
    ("mode_no_format.display_status", "no_fmt_read_display_status"),
    ("mode_no_format.display", "no_fmt_read_display"),
    ("source_fingerprint", "source_fingerprint"),
]


def write_csv(report: Dict[str, Any], path: Path) -> None:
    def dig(row: Dict[str, Any], dotted: str) -> Any:
        cur: Any = row
        for part in dotted.split("."):
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                cur = None
        return "" if cur is None else (json.dumps(cur, ensure_ascii=False)
                                       if isinstance(cur, (dict, list)) else cur)

    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([header for _, header in CSV_COLUMNS])
        for row in report["all_rows"]:
            writer.writerow([dig(row, key) for key, _ in CSV_COLUMNS])


def write_markdown(report: Dict[str, Any], path: Path) -> None:
    lines: List[str] = []
    lines.append("# 客户编号迁移取证对照（xlrd 实际读取）")
    lines.append("")
    lines.append("- 生成时间(UTC): `%s`" % report["generated_at_utc"])
    lines.append("- 读取器: xlrd `%s` @ `%s`" % (
        report["files"][0].get("xlrd_version") if report["files"] else "?",
        report["files"][0].get("xlrd_file") if report["files"] else "?"))
    lines.append("- 证据原则: 格式索引是**工作簿内**索引；同一索引在不同文件中定义不同，"
                 "来源身份按 `(文件 sha256, 工作表, 坐标, 类型, 原值, XF, 格式键, 格式串)` 指纹区分。")
    lines.append("")
    lines.append("## 1. 同一格式索引、不同补零定义（跨工作簿格式表）")
    lines.append("")
    lines.append("| 格式索引 | A 文件内定义 (`customer_ids_a.xls`) | B 文件内定义 (`customer_ids_b.xls`) | 定义不同 |")
    lines.append("| --- | --- | --- | --- |")
    for item in report["same_index_different_definition"]:
        lines.append("| `%s` | `%s` | `%s` | %s |" % (
            item["format_key"], item["definition_in_workbook_a"],
            item["definition_in_workbook_b"], "是" if item["different_definitions"] else "否"))
    lines.append("")
    lines.append("## 2. A 表（含文字编号 + 常量前缀数值格式）A 列逐格对照")
    lines.append("")
    lines.append("| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 | 显示依据/缺口 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for f in report["files"]:
        if not f.get("exists") or f["file_label"] != "workbook_a":
            continue
        for row in f["comparison_rows"]:
            if row["colx"] != 0:
                continue
            display = "`%s`" % row["display_confirmed"] if row["display_confirmed"] is not None else "**证据缺口**"
            basis = row["display_basis"].replace("|", "\\|")
            lines.append("| %s | %s | `%s` | %s | %s | `%s` | %s | %s |" % (
                row["coord"], row["xlrd_ctype_name"], row["raw_value_repr"],
                row["cell_xf_index_with_format_info"], row["workbook_format_key"],
                row["workbook_format_str"], display, basis))
    lines.append("")
    lines.append("## 3. B 表 A 列逐格对照")
    lines.append("")
    lines.append("| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 | 显示依据/缺口 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for f in report["files"]:
        if not f.get("exists") or f["file_label"] != "workbook_b":
            continue
        for row in f["comparison_rows"]:
            if row["colx"] != 0:
                continue
            display = "`%s`" % row["display_confirmed"] if row["display_confirmed"] is not None else "**证据缺口**"
            basis = row["display_basis"].replace("|", "\\|")
            lines.append("| %s | %s | `%s` | %s | %s | `%s` | %s | %s |" % (
                row["coord"], row["xlrd_ctype_name"], row["raw_value_repr"],
                row["cell_xf_index_with_format_info"], row["workbook_format_key"],
                row["workbook_format_str"], display, basis))
    lines.append("")
    lines.append("## 4. 单格格式突变文件 A-mutated（仅 A3 的 ixfe 3→4）A 列")
    lines.append("")
    lines.append("| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for f in report["files"]:
        if not f.get("exists") or f["file_label"] != "workbook_a_mutated_one_format":
            continue
        for row in f["comparison_rows"]:
            if row["colx"] != 0:
                continue
            display = "`%s`" % row["display_confirmed"] if row["display_confirmed"] is not None else "**证据缺口**"
            lines.append("| %s | %s | `%s` | %s | %s | `%s` | %s |" % (
                row["coord"], row["xlrd_ctype_name"], row["raw_value_repr"],
                row["cell_xf_index_with_format_info"], row["workbook_format_key"],
                row["workbook_format_str"], display))
    lines.append("")
    lines.append("## 5. 无格式信息读取（formatting_info=False）保留的缺口")
    lines.append("")
    lines.append("无格式读取下 `Sheet.cell(...).xf_index` 一律为 `None`，单元格到 XF/FORMAT 的链接"
                 "不经公开 API 暴露；文字格仍可直接确认其存储字符串，数值格的补零显示在该读取模式下"
                 "标记为 `EVIDENCE_GAP`，不得据此合并来源。共 %d 个数值格落入该缺口："
                 % len(report["mode_no_format_evidence_gaps"]))
    lines.append("")
    lines.append("| 文件 | 坐标 | 类型 | 原值 | 有格式读取的可确认显示 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for gap in report["mode_no_format_evidence_gaps"]:
        lines.append("| %s | %s | %s | `%s` | `%s` |" % (
            gap["file_label"], gap["coord"], gap["ctype"], gap["raw_value_repr"],
            gap["with_format_display"]))
    lines.append("")
    lines.append("## 6. 逐文件同显示碰撞（相同显示不得合并为相同来源）")
    lines.append("")
    for f in report["files"]:
        if not f.get("exists"):
            continue
        lines.append("### %s (`%s`)" % (f["file_label"], f["path"]))
        lines.append("")
        collisions = [g for g in f["collision_groups_column_a"] if g["collision"]]
        if not collisions:
            lines.append("- A 列无同显示碰撞。")
        for group in collisions:
            lines.append("- 显示 `%s` 由 %d 个不同来源记录产生（指纹数 %d）：" % (
                group["display"], group["member_count"], group["distinct_source_fingerprints"]))
            for m in group["members"]:
                lines.append(
                    "    - %s!%s : %s 原值 `%s` ; XF=%s 格式键=%s `%s` ; 状态=%s ; 指纹 `%s…`"
                    % (m["file_label"], m["coord"], m["xlrd_ctype_name"], m["raw_value_repr"],
                       m["cell_xf_index"], m["workbook_format_key"], m["workbook_format_str"],
                       m["display_status"], m["source_fingerprint"][:12]))
        lines.append("")
    lines.append("## 7. 渲染器门禁自测")
    lines.append("")
    st = report["xlrd_selftest"]
    lines.append("- 可解释用例通过 %d/%d；拒绝用例 %d 条（日期/括号指令/百分比等一律不给重算显示）。"
                 % (st["passed_count"], st["passed_count"] + st["failure_count"],
                    len(st["refusals"])))
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="*", help="optional label=path specs or paths")
    args = parser.parse_args(argv)

    if args.paths:
        specs = []
        for item in args.paths:
            if "=" in item:
                label, raw = item.split("=", 1)
                specs.append((label, Path(raw)))
            else:
                p = Path(item)
                specs.append((p.stem, p))
    else:
        specs = DEFAULT_FILES

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    report = build_report(specs)

    (EVIDENCE / "evidence_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    write_csv(report, EVIDENCE / "comparison.csv")
    write_markdown(report, EVIDENCE / "comparison.md")

    snapshot_bundle = {
        "xlrd_version": xlrd.__version__,
        "xlrd_file": xlrd.__file__,
        "generated_at_utc": report["generated_at_utc"],
        "files": [
            {k: v for k, v in f.items() if k in (
                "file_label", "path", "exists", "sha256", "size_bytes",
                "xlrd_version", "xlrd_file", "biff_version",
                "snapshot_with_format_info", "snapshot_without_format_info",
                "raw_format_records", "raw_xf_records", "biff_audit")}
            for f in report["files"]
        ],
    }
    (EVIDENCE / "xlrd_raw_snapshots.json").write_text(
        json.dumps(snapshot_bundle, ensure_ascii=False, indent=2), encoding="utf-8")

    print("report rows:", len(report["all_rows"]))
    print("same-index crosswalk:", json.dumps(report["same_index_different_definition"],
                                              ensure_ascii=False))
    print("mode-no-format gaps:", len(report["mode_no_format_evidence_gaps"]))
    print("wrote evidence_report.json / comparison.csv / comparison.md / xlrd_raw_snapshots.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
