#!/usr/bin/env python3
"""诊断主流程：解包 -> 逐格模型 -> 字面门禁 -> CSV/JSON/Markdown 报告。

默认读取 out/fin_dv_lab.xlsx 与 out/build_manifest.json；也可对任意 xlsx 运行
（无 manifest 时周期角色分类/探针/模板影响会降级为通用输出）。
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from dvlab.unpack import unpack_workbook, workbook_to_dict  # noqa: E402
from dvlab.model import analyze  # noqa: E402
from dvlab.literal import run_gate  # noqa: E402
from dvlab.report import render_report  # noqa: E402

OUT = HERE / "out"
DEFAULT_XLSX = OUT / "fin_dv_lab.xlsx"
DEFAULT_MANIFEST = OUT / "build_manifest.json"


def write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    keys: List[str] = []
    for row in rows:
        for k in row:
            if k not in keys:
                keys.append(k)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            flat = {k: ("; ".join(v) if isinstance(v, list) else v) for k, v in row.items()}
            writer.writerow(flat)


def extract_raw_rule_blocks(wb) -> List[Dict[str, str]]:
    blocks: List[Dict[str, str]] = []
    key_by_title = {
        "DV-CYCLE": "DV-CYCLE（周期相对引用+绝对锚）",
        "DV-FIXED": "DV-FIXED-YEAR（固定上下界+多区域）",
        "DV-X1": "DV-X1（部分相交规则 A / warning）",
        "DV-X2": "DV-X2（部分相交规则 B / information）",
    }
    evidence_names = {
        s.name: re.sub(r"[^0-9A-Za-z一-鿿_.-]+", "_", s.name).strip("_") + ".dataValidations.xml"
        for s in wb["sheets"]
    }
    for sheet in wb["sheets"]:
        if not sheet.raw_dv_block:
            continue
        for xml in re.findall(r"<dataValidation\b[\s\S]*?</dataValidation>", sheet.raw_dv_block):
            m = re.search(r'errorTitle="([^"]*)"', xml)
            title = m.group(1) if m else ""
            key = next((label for pref, label in key_by_title.items() if title.startswith(pref)), title)
            blocks.append({
                "sheet": sheet.name,
                "key": key,
                "xml": xml,
                "xml_path": sheet.xml_path,
                "evidence_file": evidence_names[sheet.name],
            })
    return blocks


def build_template_impact(manifest: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
    changes: List[Dict[str, Any]] = []
    cycle_by_sheet = {r["sheet"]: r for r in analysis["cycle_rows"]}
    for mut in manifest.get("mutations", []):
        to_sheet = mut["to_sheet"]
        rows = [r for r in analysis["cycle_rows"] if r["sheet"] == to_sheet]
        bad = [r["target"] for r in rows if r["classification"] == "STALE_OLD_BASELINE_MISBIND"]
        new = [r["target"] for r in rows if r["classification"] == "NEW_RULE_BINDING"]
        if mut["id"] == "CHANGE-A-RANGE-ONLY":
            impact = (
                f"公式字面 0 字符变化，但 sqref 帧原点随目标范围从 D6 移到 E6；"
                f"{len(bad)}/{len(rows)} 个移入格（{', '.join(bad)}）的基准引用仍解析到 B 列旧基准，"
                f"日期位解析到 D 列；这些格均未自引用 E 列输入。"
            )
            kind_cn = "只改目标范围（复制公式未重锚）"
        else:
            impact = (
                f"公式显式重锚为 E6>=$D6...；{len(new)}/{len(rows)} 个格（{', '.join(new)}）"
                f"逐格绑定 D 列新基准，日期位自引用；$H$2 绝对锚保持不变。"
            )
            kind_cn = "明确改变起始基准（公式与帧同步重锚）"
        changes.append({
            "id": mut["id"],
            "kind_cn": kind_cn,
            "from_sheet": mut["from_sheet"],
            "to_sheet": mut["to_sheet"],
            "rule_key": mut["rule_key"],
            "sqref_before": mut["sqref_before"],
            "sqref_after": mut["sqref_after"],
            "formula_unchanged": mut["formula_literal_unchanged"],
            "formula_before": mut["formula_literal_before"],
            "formula_after": mut["formula_literal_after"],
            "removed_cells": mut["touched_cells"]["removed_from_cycle_sqref"],
            "added_cells": mut["touched_cells"]["added_to_cycle_sqref"],
            "stale_baseline_cells": bad,
            "new_rule_cells": new,
            "binding_impact": impact,
        })
    return {"changes": changes}


def run_self_check(analysis: Dict[str, Any], gate: Dict[str, Any]) -> List[str]:
    """重验不变量：返回失败项列表（空列表=全部通过）。"""
    failures: List[str] = []
    s1_bad = [r for r in analysis["cycle_rows"]
              if r["sheet"].startswith("S1") and r["classification"] == "STALE_OLD_BASELINE_MISBIND"]
    s2_new = [r for r in analysis["cycle_rows"]
              if r["sheet"].startswith("S2") and r["classification"] == "NEW_RULE_BINDING"]
    if len(s1_bad) != 10 or [r["target"] for r in s1_bad] != [f"E{i}" for i in range(6, 16)]:
        failures.append(f"S1 旧基准误绑格集合不符: {[r['target'] for r in s1_bad]}")
    if len(s2_new) != 10 or [r["target"] for r in s2_new] != [f"E{i}" for i in range(6, 16)]:
        failures.append(f"S2 新规则绑定格集合不符: {[r['target'] for r in s2_new]}")
    hl = gate.get("headline_pair_M_vs_S1_DV_CYCLE")
    if not hl or not hl["formula_literal_identical"]:
        failures.append("字面门禁头条 M↔S1 DV-CYCLE 未判定为字面相同")
    partial = [ix for ix in analysis["intersections"] if ix["relation"] == "partial_intersection"]
    expected = {("M_母版", "D24", "D25", "D26"),
                ("S1_范围仅改目标", "E24", "E25", "E26"),
                ("S2_改起始基准", "E24", "E25", "E26")}
    actual = {(ix["sheet"], *ix["shared_cells"]) for ix in partial}
    if actual != expected:
        failures.append(f"部分相交集合不符: {sorted(actual)}")
    s1_probes = [p for p in analysis["probes"] if p["sheet"].startswith("S1")]
    if s1_probes and not all(p["stored_would_reject"] is False and p["corrected_would_reject"] is True
                             and p["blind_to_target"] for p in s1_probes):
        failures.append("S1 探针对照不符合预期（现存规则应全静默、重锚规则应全拦截）")
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="数据验证逐格诊断")
    ap.add_argument("--xlsx", default=str(DEFAULT_XLSX))
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--outdir", default=str(OUT))
    ap.add_argument("--check", action="store_true", help="运行不变量自检，失败时退出码 1")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    xlsx_path = Path(args.xlsx)
    manifest_path = Path(args.manifest) if args.manifest else None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path and manifest_path.exists() else None

    wb = unpack_workbook(
        xlsx_path,
        extract_dir=outdir / "unpacked",
        evidence_dir=outdir / "evidence",
    )
    wb_dict = workbook_to_dict(wb)
    analysis = analyze(wb, manifest)
    gate = run_gate(wb_dict)
    raw_blocks = extract_raw_rule_blocks(wb)
    impact = build_template_impact(manifest or {"mutations": []}, analysis)

    # ---- JSON 产物
    (outdir / "dv_rules.json").write_text(
        json.dumps(wb_dict, ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "analysis.json").write_text(
        json.dumps(analysis, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    (outdir / "literal_verdict.json").write_text(
        json.dumps(gate, ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "probe_results.json").write_text(
        json.dumps(analysis["probes"], ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "template_impact.json").write_text(
        json.dumps(impact, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---- CSV 产物
    write_csv(outdir / "cell_bindings.csv", analysis["binding_rows"])
    write_csv(outdir / "rule_targets.csv", analysis["target_rows"])
    ix_rows = []
    for ix in analysis["intersections"]:
        ix_rows.append({k: v for k, v in ix.items()})
    write_csv(outdir / "intersections.csv", ix_rows)

    # ---- 报告
    ctx = {
        "manifest": manifest or {"rules": [], "mutations": []},
        "gate": gate,
        "analysis": analysis,
        "wb_dict": wb_dict,
        "raw_rule_blocks": raw_blocks,
        "template_impact": impact,
        "paths": {
            "xlsx_rel": str(xlsx_path.relative_to(HERE.parent)) if xlsx_path.is_relative_to(HERE.parent) else str(xlsx_path),
        },
    }
    report = render_report(ctx)
    report_path = outdir / "DIAGNOSTIC_REPORT.md"
    report_path.write_text(report, encoding="utf-8")

    # ---- 控制台摘要
    print(f"[diagnose] 解包 {xlsx_path.name}: {len(wb['sheets'])} 表, "
          f"{sum(len(s.rules) for s in wb['sheets'])} 条 DV 规则")
    print(f"[diagnose] 绑定长表 {len(analysis['binding_rows'])} 行；逐格规则复核 {len(analysis['target_rows'])} 行；"
          f"相交对 {len(analysis['intersections'])}")
    s1_bad = [r for r in analysis["cycle_rows"] if r["sheet"].startswith("S1") and r["classification"] == "STALE_OLD_BASELINE_MISBIND"]
    s2_new = [r for r in analysis["cycle_rows"] if r["sheet"].startswith("S2") and r["classification"] == "NEW_RULE_BINDING"]
    print(f"[diagnose] S1 旧基准误绑格 {len(s1_bad)}: {[r['target'] for r in s1_bad]}")
    print(f"[diagnose] S2 新规则绑定格 {len(s2_new)}: {[r['target'] for r in s2_new]}")
    hl = gate.get("headline_pair_M_vs_S1_DV_CYCLE")
    print(f"[diagnose] 字面门禁 M↔S1 DV-CYCLE identical={hl['formula_literal_identical'] if hl else 'NA'}")
    print(f"[diagnose] 报告 -> {report_path}")

    if args.check:
        failures = run_self_check(analysis, gate)
        check_path = outdir / "self_check.json"
        check_path.write_text(json.dumps(
            {"passed": not failures, "failures": failures}, ensure_ascii=False, indent=2), encoding="utf-8")
        if failures:
            print("[self-check] FAIL:")
            for f in failures:
                print("  -", f)
            return 1
        print("[self-check] PASS：S1 十格旧基准、S2 十格新规则、字面误判头条、相交 E24:E26、探针对照全部符合预期")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
