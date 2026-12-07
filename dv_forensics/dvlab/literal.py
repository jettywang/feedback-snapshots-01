"""朴素“只看公式字面”的发布门禁工具（故意不含坐标模型）。

它只比较解包后 <formula1>/<formula2> 的文本是否逐字符相同，外加规则类型/
运算符。它不知道 sqref 落在哪些格、不知道相对引用会随目标格平移、也不知道
``$`` 锚点；因此在“复制公式但只改目标范围”的变体上会给出“结果一样”的
误判。真正的影响由 model.py 的逐格模型与报告对照揭露。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

KEY_RE = re.compile(r"^(DV-[A-Z0-9-]+)", re.IGNORECASE)


def rule_key(rule: Dict[str, Any]) -> str:
    """从 errorTitle/promptTitle 的稳定前缀提取规则 ID，如 ``DV-CYCLE``。"""
    for attr in ("errorTitle", "promptTitle"):
        title = rule.get(attr) or rule.get("attributes", {}).get(attr)
        if title:
            m = KEY_RE.match(str(title).strip())
            if m:
                return m.group(1).upper()
    return f"IDX{rule.get('index', '?')}"


def literal_fingerprint(rule: Dict[str, Any]) -> Dict[str, Optional[str]]:
    return {
        "type": rule.get("type") or rule.get("attributes", {}).get("type"),
        "operator": rule.get("operator") or rule.get("attributes", {}).get("operator") or "between(默认省略)",
        "formula1": rule.get("formula1"),
        "formula2": rule.get("formula2"),
    }


def compare_literals(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    fa, fb = literal_fingerprint(a), literal_fingerprint(b)
    f1_same = fa["formula1"] == fb["formula1"]
    f2_same = fa["formula2"] == fb["formula2"]
    text_same = f1_same and f2_same
    meta_same = fa["type"] == fb["type"] and fa["operator"] == fb["operator"]
    diffs: Dict[str, List[Any]] = {}
    for key in ("type", "operator", "formula1", "formula2"):
        if fa[key] != fb[key]:
            diffs[key] = [fa[key], fb[key]]
    if text_same:
        verdict = "FORMULA_LITERAL_IDENTICAL：公式字面完全相同 → 字面工具判定“规则结果一样”，门禁放行"
    else:
        verdict = "FORMULA_LITERAL_DIFFERENT：公式字面存在差异 → 字面工具判定规则已变更"
    return {
        "formula1_literal_equal": f1_same,
        "formula2_literal_equal": f2_same,
        "formula_literal_identical": text_same,
        "metadata_identical": meta_same,
        "literal_diffs": diffs,
        "naive_verdict": verdict,
    }


def run_gate(wb_dict: Dict[str, Any]) -> Dict[str, Any]:
    """对解包工作簿（workbook_to_dict 结构）按规则 ID 跨表两两比较。"""
    index: List[Dict[str, Any]] = []
    by_sheet_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for sheet in wb_dict["sheets"]:
        for rule in sheet["rules"]:
            key = rule_key(rule)
            rec = {
                "sheet": sheet["name"],
                "rule_key": key,
                "sqref": rule["sqref"],
                "errorTitle": rule.get("errorTitle"),
                "promptTitle": rule.get("promptTitle"),
                **literal_fingerprint(rule),
            }
            index.append(rec)
            by_sheet_key[(sheet["name"], key)] = rule

    sheet_names = [s["name"] for s in wb_dict["sheets"]]
    keys = sorted({rec["rule_key"] for rec in index})
    pair_verdicts: List[Dict[str, Any]] = []
    for key in keys:
        present = [name for name in sheet_names if (name, key) in by_sheet_key]
        for i in range(len(present)):
            for j in range(i + 1, len(present)):
                sa, sb = present[i], present[j]
                ra, rb = by_sheet_key[(sa, key)], by_sheet_key[(sb, key)]
                cmp = compare_literals(ra, rb)
                pair_verdicts.append(
                    {
                        "rule_key": key,
                        "pair": f"{sa}  ↔  {sb}",
                        "sheet_a": sa,
                        "sheet_b": sb,
                        "sqref_a": ra["sqref"],
                        "sqref_b": rb["sqref"],
                        **cmp,
                    }
                )

    headline = next(
        (
            p
            for p in pair_verdicts
            if p["rule_key"] == "DV-CYCLE"
            and p["sheet_a"].startswith("M_")
            and p["sheet_b"].startswith("S1")
        ),
        None,
    )
    return {
        "tool": "literal_gate (only formula text)",
        "principle": "仅逐字符比较 XML 解码后的 formula1/formula2 文本与 type/operator；不解析引用、不展开 sqref、不做坐标平移。",
        "rule_index": index,
        "pair_verdicts": pair_verdicts,
        "headline_pair_M_vs_S1_DV_CYCLE": headline,
        "gate_conclusion": (
            "字面门禁对 M_母版↔S1 的 DV-CYCLE 给出 FORMULA_LITERAL_IDENTICAL（放行）；"
            "该结论只对公式文本成立，不能证明逐格引用一致。"
            if headline and headline["formula_literal_identical"]
            else "未发现 M_母版↔S1 的 DV-CYCLE 字面相同对，请检查生成产物。"
        ),
    }
