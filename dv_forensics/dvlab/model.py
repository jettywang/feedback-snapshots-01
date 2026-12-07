"""独立逐格引用模型：把解包规则展开到每个目标格，产出绑定、覆盖、相交与分类。"""

from __future__ import annotations

from dataclasses import asdict
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

from . import refs as refs_mod
from .evaluate import evaluate_bool
from .literal import rule_key
from .unpack import Sheet

EXCEL_EPOCH = date(1899, 12, 30)


def excel_serial(d: date) -> int:
    return (d - EXCEL_EPOCH).days


def _cell_value_map(sheet: Sheet) -> Dict[str, Any]:
    return {coord: c.value for coord, c in sheet.cells.items()}


def _cell_iso(sheet: Sheet, coord: str) -> Optional[str]:
    cell = sheet.cells.get(coord)
    return cell.iso if cell and cell.is_date else None


def rule_target_set(rule) -> List[str]:
    out: List[str] = []
    for area in refs_mod.parse_sqref(rule.sqref):
        for r, c in refs_mod.area_cells(area):
            out.append(refs_mod.a1(r, c))
    return out


def evaluate_rule_on_target(sheet: Sheet, rule, target: str, instances_by_role) -> Dict[str, Any]:
    """用真实单元格值复核一条规则在某个目标格上的布尔结果。"""
    values = _cell_value_map(sheet)
    rtype = (rule.attributes.get("type") or "").lower()
    operator = rule.attributes.get("operator", "between")
    try:
        if rtype in ("date", "whole", "decimal", "integer") and rule.formula1 is not None:
            lo = float(rule.formula1)
            hi = float(rule.formula2) if rule.formula2 is not None else None
            v = values.get(target)
            if v is None:
                return {"evaluated": False, "result": None, "reason": "目标格无值"}
            v = float(v)
            if operator == "between" or operator is None:
                result = lo <= v <= hi if hi is not None else v >= lo
            elif operator == "notBetween":
                result = not (lo <= v <= hi) if hi is not None else not (v >= lo)
            elif operator == "greaterThan":
                result = v > lo
            elif operator == "greaterThanOrEqual":
                result = v >= lo
            elif operator == "lessThan":
                result = v < lo
            elif operator == "lessThanOrEqual":
                result = v <= lo
            elif operator == "equal":
                result = v == lo
            elif operator == "notEqual":
                result = v != lo
            else:
                result = None
            return {"evaluated": True, "result": bool(result), "kind": "constant_bounds",
                    "bound1": lo, "bound2": hi, "target_serial": v}
        if rtype == "custom" and "formula1" in instances_by_role:
            inst = instances_by_role["formula1"]
            result = evaluate_bool(inst.instance_formula, values)
            return {"evaluated": True, "result": result, "kind": "custom_instance",
                    "instance_formula": inst.instance_formula}
        return {"evaluated": False, "result": None, "reason": f"暂不求值类型 {rtype}"}
    except Exception as exc:  # 诊断工具不应因单个公式失败而中断
        return {"evaluated": False, "result": None, "reason": f"{type(exc).__name__}: {exc}"}


def analyze(wb: Dict[str, Any], manifest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """wb 为 unpack_workbook 返回的原始对象（含 Sheet dataclass）。"""
    manifest_index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    if manifest:
        for spec in manifest.get("rules", []):
            manifest_index[(spec["sheet"], spec["key"])] = spec

    binding_rows: List[Dict[str, Any]] = []
    target_rows: List[Dict[str, Any]] = []
    catalog: List[Dict[str, Any]] = []
    coverage: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    intersections: List[Dict[str, Any]] = []
    cycle_rows: List[Dict[str, Any]] = []

    for sheet in wb["sheets"]:
        coverage[sheet.name] = {}
        sheet_rule_sets: List[Tuple[str, str, set, object]] = []

        for rule in sheet.rules:
            key = rule_key(rule.to_dict())
            spec = manifest_index.get((sheet.name, key), {})
            roles: Dict[str, str] = spec.get("ref_roles", {})

            target_coords = rule_target_set(rule)
            target_set = set(target_coords)
            sheet_rule_sets.append((key, rule.sqref, target_set, rule))
            for coord in target_coords:
                coverage[sheet.name].setdefault(coord, []).append(
                    {"rule_key": key, "sqref": rule.sqref, "index": rule.index}
                )

            rule_dict = {"rule_id": key, "sqref": rule.sqref,
                         "formula1": rule.formula1, "formula2": rule.formula2}
            instances = refs_mod.expand_rule_instances(sheet.name, rule_dict)
            by_target_role: Dict[str, Dict[str, object]] = {}
            for inst in instances:
                by_target_role.setdefault(inst.target, {})[inst.formula_role] = inst

            catalog.append({
                "sheet": sheet.name,
                "key": key,
                "index": rule.index,
                "type": rule.attributes.get("type"),
                "operator": rule.attributes.get("operator", "between(默认)"),
                "errorStyle": rule.attributes.get("errorStyle", "stop(默认未写出)"),
                "sqref": rule.sqref,
                "target_count": len(target_coords),
                "targets": target_coords,
                "formula1": rule.formula1,
                "formula2": rule.formula2,
                "errorTitle": rule.attributes.get("errorTitle"),
                "error": rule.attributes.get("error"),
                "promptTitle": rule.attributes.get("promptTitle"),
                "prompt": rule.attributes.get("prompt"),
                "attributes": rule.attributes,
                "manifest": spec,
            })

            # 逐格 × 逐引用长表 + 每格规则复核
            for target in target_coords:
                inst_map = by_target_role.get(target, {})
                f1 = inst_map.get("formula1")
                eval_info = evaluate_rule_on_target(sheet, rule, target, inst_map)
                target_rows.append({
                    "sheet": sheet.name,
                    "rule_key": key,
                    "target": target,
                    "sqref": rule.sqref,
                    "frame_origin": f1.origin if f1 else "",
                    "frame_mismatch": bool(f1.frame_mismatch) if f1 else False,
                    "instance_formula1": f1.instance_formula if f1 else (rule.formula1 or ""),
                    **eval_info,
                })

                if f1 is not None:
                    for rr in f1.refs:
                        role = roles.get(rr.source_token, "")
                        cell = sheet.cells.get(rr.resolved)
                        binding_rows.append({
                            "sheet": sheet.name,
                            "rule_key": key,
                            "target_cell": target,
                            "frame_origin": f1.origin,
                            "source_token": rr.source_token,
                            "role": role,
                            "abs_row": rr.row_abs,
                            "abs_col": rr.col_abs,
                            "shift_row": rr.drow,
                            "shift_col": rr.dcol,
                            "resolved_coord": rr.resolved,
                            "resolved_value": cell.value if cell else None,
                            "resolved_iso": cell.iso if cell and cell.is_date else "",
                            "frame_mismatch": f1.frame_mismatch,
                        })

            # DV-CYCLE 专项：旧基准 / 新规则分类
            if key == "DV-CYCLE" and spec:
                correct_baseline_col = spec.get("correct_baseline_col")
                corrected_formula = spec.get("corrected_formula")
                for target in target_coords:
                    f1 = by_target_role.get(target, {}).get("formula1")
                    if f1 is None:
                        continue
                    role_refs = {roles.get(r.source_token, ""): r for r in f1.refs}
                    base_ref = role_refs.get("cycle_start_ref")
                    date_ref = role_refs.get("date_ref") or role_refs.get("date_ref_in_formula")
                    cap_ref = role_refs.get("global_cap_ref")
                    values = _cell_value_map(sheet)
                    stored_result = evaluate_bool(f1.instance_formula, values)
                    intended_result = None
                    intended_instance = None
                    if corrected_formula:
                        corr_rule = {"rule_id": key, "sqref": rule.sqref,
                                     "formula1": corrected_formula, "formula2": None}
                        corr_insts = refs_mod.expand_rule_instances(sheet.name, corr_rule)
                        corr_f1 = next(i for i in corr_insts if i.target == target and i.formula_role == "formula1")
                        intended_instance = corr_f1.instance_formula
                        intended_result = evaluate_bool(corr_f1.instance_formula, values)

                    resolved_base_coord = base_ref.resolved if base_ref else ""
                    resolved_base_col = refs_mod.num_to_col(
                        refs_mod.parse_a1(resolved_base_coord)["col"]
                    ) if resolved_base_coord else ""
                    target_bound = any(r.resolved == target for r in f1.refs)
                    if correct_baseline_col and resolved_base_col == correct_baseline_col:
                        classification = "NEW_RULE_BINDING" if sheet.name.startswith("S2") else "MASTER_BASELINE_OK"
                        note = f"基准引用逐格落到 {resolved_base_coord}（{correct_baseline_col} 列，本变体指定基准列）"
                    else:
                        classification = "STALE_OLD_BASELINE_MISBIND"
                        note = (
                            f"公式字面未随 sqref 重锚：目标 {target} 的基准位实际解析到 "
                            f"{resolved_base_coord}（{resolved_base_col} 列=旧基准列），"
                            f"而本变体新基准在 {correct_baseline_col} 列；目标格自身被引用={target_bound}"
                        )
                    cycle_rows.append({
                        "sheet": sheet.name,
                        "target": target,
                        "target_value": values.get(target),
                        "target_iso": _cell_iso(sheet, target) or "",
                        "stored_instance": f1.instance_formula,
                        "frame_origin": f1.origin,
                        "frame_mismatch": f1.frame_mismatch,
                        "date_ref_resolved": date_ref.resolved if date_ref else "",
                        "date_ref_value_iso": (_cell_iso(sheet, date_ref.resolved) if date_ref else "") or "",
                        "baseline_ref_source": base_ref.source_token if base_ref else "",
                        "baseline_ref_resolved": resolved_base_coord,
                        "baseline_value_iso": (_cell_iso(sheet, resolved_base_coord) if resolved_base_coord else "") or "",
                        "baseline_resolved_col": resolved_base_col,
                        "cap_ref_resolved": cap_ref.resolved if cap_ref else "",
                        "cap_value_iso": (_cell_iso(sheet, cap_ref.resolved) if cap_ref else "") or "",
                        "target_self_bound": target_bound,
                        "stored_eval_on_actual": stored_result,
                        "intended_instance": intended_instance or "",
                        "intended_eval_on_actual": intended_result,
                        "classification": classification,
                        "note": note,
                    })

        # 同表规则两两相交
        for i in range(len(sheet_rule_sets)):
            for j in range(i + 1, len(sheet_rule_sets)):
                ka, sa, set_a, _ = sheet_rule_sets[i]
                kb, sb, set_b, _ = sheet_rule_sets[j]
                shared = sorted(set_a & set_b, key=lambda x: (refs_mod.parse_a1(x)["row"], refs_mod.parse_a1(x)["col"]))
                a_only = sorted(set_a - set_b, key=lambda x: (refs_mod.parse_a1(x)["row"], refs_mod.parse_a1(x)["col"]))
                b_only = sorted(set_b - set_a, key=lambda x: (refs_mod.parse_a1(x)["row"], refs_mod.parse_a1(x)["col"]))
                if not shared and not (set_a & set_b):
                    relation = "disjoint"
                elif shared and len(shared) == len(set_a) == len(set_b):
                    relation = "identical"
                elif shared and len(shared) == len(set_a):
                    relation = "contained_a_in_b"
                elif shared and len(shared) == len(set_b):
                    relation = "contained_b_in_a"
                elif shared:
                    relation = "partial_intersection"
                else:
                    relation = "disjoint"
                intersections.append({
                    "sheet": sheet.name,
                    "rule_a": ka, "sqref_a": sa, "count_a": len(set_a),
                    "rule_b": kb, "sqref_b": sb, "count_b": len(set_b),
                    "relation": relation,
                    "shared_cells": shared,
                    "shared_count": len(shared),
                    "a_only_cells": a_only,
                    "b_only_cells": b_only,
                })

    probes = run_probes(wb, manifest)

    return {
        "catalog": catalog,
        "binding_rows": binding_rows,
        "target_rows": target_rows,
        "coverage": coverage,
        "intersections": intersections,
        "cycle_rows": cycle_rows,
        "probes": probes,
    }


def run_probes(wb: Dict[str, Any], manifest: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """向真实目标格注入越界探测日期，比较“复制字面规则”与“正确重锚规则”的拦截差异。"""
    if not manifest:
        return []
    spec_index: Dict[Tuple[str, str], Dict[str, Any]] = {
        (s["sheet"], s["key"]): s for s in manifest.get("rules", [])
    }
    probes: List[Dict[str, Any]] = []
    probe_dates = [date(2026, 1, 15), date(2026, 10, 15)]
    probe_labels = {date(2026, 1, 15): "早于新周期起点(越下界)", date(2026, 10, 15): "晚于年度硬界/周期窗(越上界)"}

    for sheet in wb["sheets"]:
        cyc = next((r for r in sheet.rules if rule_key(r.to_dict()) == "DV-CYCLE"), None)
        if cyc is None:
            continue
        spec = spec_index.get((sheet.name, "DV-CYCLE"), {})
        targets = rule_target_set(cyc)
        for target in ("E6", "E10", "E15", "D6", "D10", "D15"):
            if target not in targets:
                continue
            for pd in probe_dates:
                probe_serial = excel_serial(pd)
                values = _cell_value_map(sheet)
                values[target] = probe_serial  # 注入假设填报日期

                stored_rule = {"rule_id": "DV-CYCLE", "sqref": cyc.sqref,
                               "formula1": cyc.formula1, "formula2": None}
                stored_insts = refs_mod.expand_rule_instances(sheet.name, stored_rule)
                stored_f1 = next(i for i in stored_insts if i.target == target)
                stored_result = evaluate_bool(stored_f1.instance_formula, values)

                corrected_formula = spec.get("corrected_formula") or cyc.formula1
                corr_rule = {"rule_id": "DV-CYCLE", "sqref": cyc.sqref,
                             "formula1": corrected_formula, "formula2": None}
                corr_insts = refs_mod.expand_rule_instances(sheet.name, corr_rule)
                corr_f1 = next(i for i in corr_insts if i.target == target)
                corr_result = evaluate_bool(corr_f1.instance_formula, values)

                probes.append({
                    "sheet": sheet.name,
                    "target": target,
                    "probe_date": pd.isoformat(),
                    "probe_meaning": probe_labels[pd],
                    "stored_instance": stored_f1.instance_formula,
                    "stored_would_reject": (not stored_result),
                    "stored_result": stored_result,
                    "corrected_instance": corr_f1.instance_formula,
                    "corrected_would_reject": (not corr_result),
                    "corrected_result": corr_result,
                    "blind_to_target": target not in [r.resolved for r in stored_f1.refs],
                })
    return probes
