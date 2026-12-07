# -*- coding: utf-8 -*-
"""
Generate the named-range evidence migration report.

Reads the legacy survey workbooks together with the documented "known check
positions" manifest, reconstructs where each defined name really points, and
writes both a machine-readable JSON report and a human review sheet.

Relative references are only resolved when an anchor condition is available
(the manifest first, then the saved WINDOW2 active cell). Anything that cannot
be located is recorded with its uncertainty and flagged for manual review
instead of being guessed.

Usage::

    python scripts/migrate_named_evidence.py \
        --samples tests/samples/named_evidence \
        --manifest tests/samples/named_evidence/check_positions.json \
        --out-dir docs/named_evidence
"""

import argparse
import json
import os

import xlrd

from xlrd.named_evidence import (
    ANCHOR_MANIFEST,
    NEEDS_REVIEW,
    NOT_A_REFERENCE,
    RESOLVED_ABSOLUTE,
    RESOLVED_RELATIVE,
    build_evidence_report,
    cell_a1,
)

OUTCOME_LABELS = {
    RESOLVED_ABSOLUTE: "绝对引用-直接读取",
    RESOLVED_RELATIVE: "相对引用-已带条件定位",
    NEEDS_REVIEW: "无法确认-转人工复核",
    NOT_A_REFERENCE: "非单元格引用",
}

ANCHOR_LABELS = {
    ANCHOR_MANIFEST: "迁移台账",
    "window2": "WINDOW2 活动单元格",
    "none": "无",
}

REASON_ZH = (
    "Relative reference but no manifest check position and no usable "
    "WINDOW2 anchor; cursor at definition time unknown"
)
REASON_ZH_TEXT = "相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知"


def _load_manifest(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _anchor_map(entries):
    anchors = {}
    for entry in entries:
        anchors[(entry["sheet"], entry["name"].lower())] = entry
    return anchors


def _evidence_cells(book, location):
    """Return the actual cell values backing an ``Sheet!A1:B2`` location."""
    if not location or "!" not in location:
        return []
    sheet_name, area = location.split("!", 1)
    if sheet_name not in book.sheet_names():
        return []
    sheet = book.sheet_by_name(sheet_name)
    if ":" in area:
        start, end = area.split(":", 1)
    else:
        start = end = area
    rlo, clo = _a1_to_index(start)
    rhi, chi = _a1_to_index(end)
    values = []
    for rowx in range(rlo, min(rhi + 1, sheet.nrows)):
        for colx in range(clo, min(chi + 1, sheet.ncols)):
            value = sheet.cell_value(rowx, colx)
            if value != "":
                values.append({
                    "cell": "%s!%s" % (sheet_name, cell_a1(rowx, colx)),
                    "value": value,
                })
    return values


def _a1_to_index(reference):
    column_part = "".join(ch for ch in reference if ch.isalpha())
    row_part = "".join(ch for ch in reference if ch.isdigit())
    colx = 0
    for ch in column_part:
        colx = colx * 26 + (ord(ch.upper()) - 64)
    return int(row_part) - 1, colx - 1


def migrate(samples_dir, manifest_path, out_dir):
    manifest = _load_manifest(manifest_path)
    os.makedirs(out_dir, exist_ok=True)
    full_report = {}
    review_queue = []

    for filename, config in sorted(manifest["workbooks"].items()):
        path = os.path.join(samples_dir, filename)
        book = xlrd.open_workbook(path)
        anchors = _anchor_map(config.get("anchors", []))
        rows = build_evidence_report(
            book,
            anchors=anchors,
            path=path,
            use_window2=config.get("use_window2_fallback", True),
        )
        for row in rows:
            for entry in row["resolved"]:
                entry["evidence_values"] = _evidence_cells(
                    book, entry.get("real_location"))
            if row["review"]:
                review_queue.append({"workbook": filename, **row})
        full_report[filename] = rows

    json_path = os.path.join(out_dir, "migration_report.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(full_report, fh, ensure_ascii=False, indent=2, sort_keys=True)

    md_path = os.path.join(out_dir, "migration_report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(_render_markdown(full_report, review_queue, manifest_path))

    return json_path, md_path, review_queue


def _render_markdown(full_report, review_queue, manifest_path):
    lines = [
        "# 历史调查命名区域证据迁移回查报告",
        "",
        "本报告依据旧工作簿内 NAME 记录的原始定义，配合迁移台账中的已知查看位置",
        "（`%s`）逐项重建证据所在单元格。绝对引用沿用普通绝对范围读取；相对引用仅在"
        "存在定位条件（台账锚点或 WINDOW2 活动单元格）时解析，并在缺少条件时如实记录"
        "不确定性、转人工复核。" % os.path.basename(manifest_path),
        "",
    ]
    for filename, rows in full_report.items():
        lines.append("## %s" % filename)
        lines.append("")
        lines.append("| 名称 | 类型 | 结论 | 锚点条件 | 真实位置 | 证据值 | 来源/不确定性 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for row in rows:
            lines.append(_row_to_markdown(row))
        lines.append("")

    lines.append("## 人工复核队列（%d 条）" % len(review_queue))
    lines.append("")
    if not review_queue:
        lines.append("无。")
    else:
        for item in review_queue:
            reason = item["review_reason"]
            reason = REASON_ZH_TEXT if reason == REASON_ZH else reason
            lines.append("- `%s`（%s）：%s" % (
                item["workbook"], item["name"], reason))
    lines.append("")
    return "\n".join(lines)


def _row_to_markdown(row):
    outcome = OUTCOME_LABELS.get(row["outcome"], row["outcome"])
    if row["anchor"] is not None:
        anchor = "%s / %s" % (
            ANCHOR_LABELS.get(row["anchor_source"], row["anchor_source"]),
            cell_a1(row["anchor"][1], row["anchor"][2]))
    else:
        anchor = "—"
    locations = []
    values = []
    notes = []
    for entry in row["resolved"]:
        locations.append(entry.get("real_location") or "（未定位）")
        values.extend(
            "%s=%s" % (ev["cell"], ev["value"])
            for ev in entry.get("evidence_values", [])
        )
        if entry.get("clipped_to_sheet"):
            notes.append("范围按实际表尺寸裁剪")
        notes.append(_provenance_zh(row, entry))
    if row["review_reason"]:
        reason = row["review_reason"]
        notes.append(
            REASON_ZH_TEXT if reason == REASON_ZH else reason)
    return "| %s | %s | %s | %s | %s | %s | %s |" % (
        row["name"],
        row["reference_kind"] or "—",
        outcome,
        anchor,
        "；".join(locations),
        "；".join(values) or "—",
        "；".join(dict.fromkeys(note for note in notes if note)),
    )


def _provenance_zh(row, entry):
    provenance = entry.get("provenance", "")
    if provenance.startswith("absolute reference"):
        return "绝对引用，直接取自 NAME 记录"
    if provenance.startswith("unresolved"):
        return "相对引用，缺锚点未定位"
    if "manifest anchor" in provenance:
        return "NAME 原始定义 + 迁移台账锚点"
    if "window2 anchor" in provenance:
        return "NAME 原始定义 + WINDOW2 活动单元格锚点"
    return provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", default="tests/samples/named_evidence")
    parser.add_argument(
        "--manifest",
        default="tests/samples/named_evidence/check_positions.json")
    parser.add_argument("--out-dir", default="docs/named_evidence")
    args = parser.parse_args()

    json_path, md_path, review_queue = migrate(
        args.samples, args.manifest, args.out_dir)
    print("wrote", json_path)
    print("wrote", md_path)
    print("manual review items:", len(review_queue))


if __name__ == "__main__":
    main()
