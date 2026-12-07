#!/usr/bin/env python3
"""字面门禁 CLI：只按公式字面比较各表规则，输出 JSON 裁决并打印。

用法：
  python3 dv_forensics/literal_gate.py [xlsx路径] [--json 输出路径]

它故意不做坐标解析；M_母版↔S1 的 DV-CYCLE 会被判为“字面相同 → 放行”。
坐标层面的意外影响由 diagnose.py 的逐格模型报告揭露。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from dvlab.unpack import unpack_workbook, workbook_to_dict  # noqa: E402
from dvlab.literal import run_gate  # noqa: E402

DEFAULT_XLSX = HERE / "out" / "fin_dv_lab.xlsx"
DEFAULT_JSON = HERE / "out" / "literal_verdict.json"


def main() -> int:
    ap = argparse.ArgumentParser(description="仅按公式字面比较数据验证规则")
    ap.add_argument("xlsx", nargs="?", default=str(DEFAULT_XLSX))
    ap.add_argument("--json", dest="json_path", default=str(DEFAULT_JSON))
    args = ap.parse_args()

    wb = unpack_workbook(args.xlsx)
    wb_dict = workbook_to_dict(wb)
    verdict = run_gate(wb_dict)

    out_path = Path(args.json_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8")

    print("=" * 78)
    print("字面工具 literal_gate（只比较 formula1/formula2 文本，不解析坐标）")
    print("=" * 78)
    for p in verdict["pair_verdicts"]:
        flag = "SAME " if p["formula_literal_identical"] else "DIFF "
        print(f"[{flag}] {p['rule_key']:<16} {p['pair']}")
        print(f"        sqref: {p['sqref_a']}  vs  {p['sqref_b']}")
        if not p["formula_literal_identical"]:
            for field, pair in p["literal_diffs"].items():
                print(f"        字面差异 {field}: {pair[0]!r} -> {pair[1]!r}")
    hl = verdict.get("headline_pair_M_vs_S1_DV_CYCLE")
    if hl:
        print("-" * 78)
        print(f"头条对照 M_母版 ↔ S1_DV-CYCLE: {hl['naive_verdict']}")
    print("-" * 78)
    print(f"JSON 已写入: {out_path}")
    print("注意：该工具看不到 sqref 帧位移与相对引用平移；请运行 diagnose.py 看坐标模型。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
