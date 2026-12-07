#!/usr/bin/env python3
"""用本机 XlsxWriter（仓库源码 3.3.5）生成数据验证诊断合成工作簿。

产物：
  out/fin_dv_lab.xlsx
  out/build_manifest.json   生成器自己的规则/坐标/变更清单（供诊断交叉核对）

故事线（全部为合成数据，不涉及任何真实报表）：
  M_母版      模板生成器的原始区域模板：填报日期在 D6:D15，逐行周期起点在 B 列；
              DV-CYCLE 公式按 D6/B6 帧书写，含 $H$2 全局硬上限绝对锚。
  S1_范围仅改目标  复制变体 A：只把 DV-CYCLE 的目标范围改成 E6:E15（新表单 D 列
              已是“新周期起点”），公式字面逐字符原样复制 —— 字面工具会判“一样”，
              逐格模型却显示基准位仍落到 B 列旧基准、日期位落到 D 列。
  S2_改起始基准    复制变体 B：日期外观与 S1 完全一致（E6:E15 同值同格式），
              但生成器明确把起始基准重锚到 D 列：公式改为 E6>=$D6 ...。
  每张变体表还含：DV-FIXED-YEAR 正常固定上下界（2026-01-01..2026-12-31，
              另带 E33:E35 多区域），以及 DV-X1 / DV-X2 两个部分相交规则
              （E20:E26 ∩ E24:E30 = E24:E26）。
"""

from __future__ import annotations

import json
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(HERE))

import xlsxwriter  # noqa: E402
from dvlab.refs import parse_a1  # noqa: E402

OUT = HERE / "out"
XLSX_PATH = OUT / "fin_dv_lab.xlsx"
MANIFEST_PATH = OUT / "build_manifest.json"

# ---------------------------------------------------------------- 合成数据

REGIONS = [
    ("R01", "华北区",   date(2026, 1, 1),  date(2026, 4, 1),  date(2026, 4, 8)),
    ("R02", "华东区",   date(2026, 1, 5),  date(2026, 4, 5),  date(2026, 4, 12)),
    ("R03", "华南区",   date(2026, 1, 10), date(2026, 4, 10), date(2026, 4, 18)),
    ("R04", "西南区",   date(2026, 1, 15), date(2026, 4, 15), date(2026, 4, 22)),
    ("R05", "西北区",   date(2026, 1, 20), date(2026, 4, 20), date(2026, 4, 28)),
    ("R06", "东北区",   date(2026, 2, 1),  date(2026, 5, 1),  date(2026, 5, 8)),
    ("R07", "华中区",   date(2026, 2, 5),  date(2026, 5, 5),  date(2026, 5, 12)),
    ("R08", "华南二区", date(2026, 2, 10), date(2026, 5, 10), date(2026, 5, 18)),
    ("R09", "华北二区", date(2026, 2, 15), date(2026, 5, 15), date(2026, 5, 22)),
    ("R10", "华东二区", date(2026, 2, 20), date(2026, 5, 20), date(2026, 5, 28)),
]

REVIEW_DATES = [
    date(2026, 1, 10), date(2026, 1, 25), date(2026, 2, 15), date(2026, 3, 10),
    date(2026, 3, 25), date(2026, 4, 10), date(2026, 4, 25), date(2026, 5, 15),
    date(2026, 6, 10), date(2026, 7, 1),  date(2026, 8, 20),
]
EXTRA_DATES = [date(2026, 1, 1), date(2026, 6, 30), date(2026, 12, 31)]
GLOBAL_CAP = date(2026, 12, 31)

SHEET_MASTER = "M_母版"
SHEET_S1 = "S1_范围仅改目标"
SHEET_S2 = "S2_改起始基准"

# 母版 / S1 复制时逐字符相同的周期公式（帧坐标 D6/B6，绝对锚 $H$2）。
CYCLE_FORMULA_OLD = "=AND(D6>=B6,D6<=B6+90,D6<=$H$2)"
# S2 明确改起始基准后的正确重锚公式（帧坐标 E6，新基准列 D 的混合锚 $D6）。
CYCLE_FORMULA_NEW = "=AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)"

ROLES_OLD = {"D6": "date_ref_in_formula", "B6": "cycle_start_ref", "$H$2": "global_cap_ref"}
ROLES_NEW = {"E6": "date_ref", "$D6": "cycle_start_ref", "$H$2": "global_cap_ref"}


def zrange(a1_range: str):
    """A1 区间 -> XlsxWriter data_validation 使用的零基 [r1,c1,r2,c2]。"""
    if ":" in a1_range:
        left, right = a1_range.split(":", 1)
        p1, p2 = parse_a1(left), parse_a1(right)
        return [
            min(int(p1["row"]), int(p2["row"])) - 1,
            min(int(p1["col"]), int(p2["col"])) - 1,
            max(int(p1["row"]), int(p2["row"])) - 1,
            max(int(p1["col"]), int(p2["col"])) - 1,
        ]
    p = parse_a1(a1_range)
    return [int(p["row"]) - 1, int(p["col"]) - 1, int(p["row"]) - 1, int(p["col"]) - 1]


def build() -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    if XLSX_PATH.exists():
        XLSX_PATH.unlink()

    wb = xlsxwriter.Workbook(str(XLSX_PATH))
    wb.set_properties({
        "title": "财务报表数据验证诊断合成工作簿",
        "author": "dv_forensics lab (XlsxWriter)",
        "comments": "仅用于数据验证范围/相对引用/绝对锚点/错误提示的解包诊断",
    })

    title_fmt = wb.add_format({"bold": True, "font_size": 13, "font_color": "#1F3864"})
    hdr_fmt = wb.add_format({"bold": True, "bg_color": "#D9E1F2", "border": 1, "align": "center", "valign": "vcenter"})
    date_fmt = wb.add_format({"num_format": "yyyy-mm-dd", "border": 1, "align": "center"})
    date_hdr_fmt = wb.add_format({"num_format": "yyyy-mm-dd", "border": 1, "align": "center", "bg_color": "#F2F2F2"})
    text_fmt = wb.add_format({"border": 1, "align": "center"})
    note_fmt = wb.add_format({"italic": True, "font_color": "#7F7F7F"})
    cap_lbl_fmt = wb.add_format({"bold": True, "align": "right"})
    section_fmt = wb.add_format({"bold": True, "font_color": "#9C0006"})

    manifest_rules: list[dict] = []

    def write_policy_block(ws):
        ws.write(1, 6, "全局年度硬上限", cap_lbl_fmt)   # G2
        ws.write_datetime(1, 7, datetime(GLOBAL_CAP.year, GLOBAL_CAP.month, GLOBAL_CAP.day), date_fmt)  # H2

    def add_common_rules(ws, sheet_name: str, date_col_letter: str, extra_col_letter: str,
                         review_col_letter: str, manifest_sheet_rules: list[dict],
                         cycle_formula: str, cycle_roles: dict, cycle_spec_extra: dict,
                         cycle_error_msg: str, cycle_prompt_msg: str):
        """添加 FIXED / X1 / X2 三条公共规则与 CYCLE 规则。"""
        main_range = f"{date_col_letter}6:{date_col_letter}15"
        extra_range = f"{extra_col_letter}33:{extra_col_letter}35"
        x1_range = f"{review_col_letter}20:{review_col_letter}26"
        x2_range = f"{review_col_letter}24:{review_col_letter}30"

        # 1) 周期起点规则（诊断主角）
        opt_cycle = {
            "validate": "custom",
            "value": cycle_formula,
            "error_type": "stop",
            "error_title": "DV-CYCLE 周期校验失败",
            "error_message": cycle_error_msg,
            "show_error": True,
            "input_title": "DV-CYCLE 填报日期",
            "input_message": cycle_prompt_msg,
            "show_input": True,
        }
        rc = ws.data_validation(*zrange(main_range), opt_cycle)
        assert rc == 0, f"CYCLE 规则写入失败 {sheet_name}: {rc}"
        manifest_sheet_rules.append({
            "sheet": sheet_name, "key": "DV-CYCLE", "kind": "custom",
            "api_range": main_range, "options": _jsonable(opt_cycle),
            "formula_literal_written": cycle_formula[1:],
            "ref_roles": cycle_roles, **cycle_spec_extra,
        })

        # 2) 正常的固定上下界（日期常量序列 + 多区域 sqref）
        opt_fixed = {
            "validate": "date",
            "criteria": "between",
            "minimum": date(2026, 1, 1),
            "maximum": date(2026, 12, 31),
            "other_cells": [zrange(extra_range)],
            "error_type": "stop",
            "error_title": "DV-FIXED 年度固定上下界",
            "error_message": "固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。",
            "show_error": True,
            "input_title": "DV-FIXED 固定界",
            "input_message": "正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 " + extra_range + " 同规则）。",
            "show_input": True,
        }
        rc = ws.data_validation(*zrange(main_range), opt_fixed)
        assert rc == 0, f"FIXED 规则写入失败 {sheet_name}: {rc}"
        manifest_sheet_rules.append({
            "sheet": sheet_name, "key": "DV-FIXED-YEAR", "kind": "date_between_constants",
            "api_range": main_range, "other_ranges": [extra_range],
            "options": _jsonable(opt_fixed),
            "formula1_serial": "46023", "formula2_serial": "46387",
            "bounds_iso": ["2026-01-01", "2026-12-31"],
        })

        # 3) 部分相交规则 A（warning）
        opt_x1 = {
            "validate": "date",
            "criteria": "between",
            "minimum": date(2026, 1, 15),
            "maximum": date(2026, 6, 30),
            "error_type": "warning",
            "error_title": "DV-X1 复核窗A",
            "error_message": f"复核窗A（{x1_range}）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 {x2_range} 部分相交于 {review_col_letter}24:{review_col_letter}26。",
            "show_error": True,
            "input_title": "DV-X1 窗口A",
            "input_message": "窗口A：2026-01-15..2026-06-30，范围 " + x1_range + "。",
            "show_input": True,
        }
        rc = ws.data_validation(*zrange(x1_range), opt_x1)
        assert rc == 0, f"X1 规则写入失败 {sheet_name}: {rc}"
        manifest_sheet_rules.append({
            "sheet": sheet_name, "key": "DV-X1-REVIEW-A", "kind": "date_between_constants",
            "api_range": x1_range, "options": _jsonable(opt_x1),
            "bounds_iso": ["2026-01-15", "2026-06-30"],
            "overlaps_with": "DV-X2-REVIEW-B",
            "intersection_expected": f"{review_col_letter}24:{review_col_letter}26",
        })

        # 4) 部分相交规则 B（information）
        opt_x2 = {
            "validate": "date",
            "criteria": "between",
            "minimum": date(2026, 4, 1),
            "maximum": date(2026, 9, 30),
            "error_type": "information",
            "error_title": "DV-X2 复核窗B",
            "error_message": f"复核窗B（{x2_range}）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 {x1_range} 部分相交于 {review_col_letter}24:{review_col_letter}26，相交格同时受两套界约束。",
            "show_error": True,
            "input_title": "DV-X2 窗口B",
            "input_message": "窗口B：2026-04-01..2026-09-30，范围 " + x2_range + "。",
            "show_input": True,
        }
        rc = ws.data_validation(*zrange(x2_range), opt_x2)
        assert rc == 0, f"X2 规则写入失败 {sheet_name}: {rc}"
        manifest_sheet_rules.append({
            "sheet": sheet_name, "key": "DV-X2-REVIEW-B", "kind": "date_between_constants",
            "api_range": x2_range, "options": _jsonable(opt_x2),
            "bounds_iso": ["2026-04-01", "2026-09-30"],
            "overlaps_with": "DV-X1-REVIEW-A",
            "intersection_expected": f"{review_col_letter}24:{review_col_letter}26",
        })

    # ------------------------------------------------------------ M_母版
    ws_m = wb.add_worksheet(SHEET_MASTER)
    ws_m.set_column("A:A", 12)
    ws_m.set_column("B:C", 16)
    ws_m.set_column("D:D", 14)
    ws_m.set_column("F:F", 12)
    ws_m.set_column("G:G", 16)
    ws_m.set_column("H:H", 13)
    ws_m.write(0, 0, "财务报表填报日期校验 · 母版 M（模板生成器原始区域模板；每区域按 B 列自身周期起点校验 D 列填报日期）", title_fmt)
    write_policy_block(ws_m)
    for col, text in enumerate(["区域代码", "周期起点", "周期截止(起点+90)", "填报日期", "", "区域名称"]):
        if text:
            ws_m.write(2, col, text, hdr_fmt)
    for i, (code, name, old, _new, _filing) in enumerate(REGIONS):
        row = 5 + i  # 零基 -> 第 6 行
        master_filing = old + timedelta(days=7)  # 母版样本属于旧周期窗口（起点+7天）
        ws_m.write(row, 0, code, text_fmt)
        ws_m.write_datetime(row, 1, datetime(old.year, old.month, old.day), date_fmt)
        ws_m.write_datetime(row, 2, datetime((old + timedelta(days=90)).year, (old + timedelta(days=90)).month, (old + timedelta(days=90)).day), date_fmt)
        ws_m.write_datetime(row, 3, datetime(master_filing.year, master_filing.month, master_filing.day), date_fmt)
        ws_m.write(row, 5, name, text_fmt)
    ws_m.write(18, 0, "期限复核区：DV-X1(D20:D26) 与 DV-X2(D24:D30) 部分相交于 D24:D26", section_fmt)
    ws_m.write(18, 3, "复核日期", date_hdr_fmt)
    for i, d in enumerate(REVIEW_DATES):
        ws_m.write_datetime(19 + i, 3, datetime(d.year, d.month, d.day), date_fmt)
    ws_m.write(31, 3, "年度固定界·附加区", note_fmt)
    for i, d in enumerate(EXTRA_DATES):
        ws_m.write_datetime(32 + i, 3, datetime(d.year, d.month, d.day), date_fmt)

    m_rules: list[dict] = []
    add_common_rules(
        ws_m, SHEET_MASTER, "D", "D", "D", m_rules,
        cycle_formula=CYCLE_FORMULA_OLD, cycle_roles=ROLES_OLD,
        cycle_spec_extra={
            "mutation": "master_source",
            "target_semantics": "D6:D15 填报列；B6:B15 本区域周期起点（旧模板基准列）；$H$2 全局硬上限。",
            "correct_baseline_col": "B",
        },
        cycle_error_msg="母版原始规则：自定义公式 AND(D6>=B6,D6<=B6+90,D6<=$H$2) 按 sqref 左上角 D6 帧书写；相对引用逐行平移，$H$2 绝对锚不动。",
        cycle_prompt_msg="母版：D 列填报日期须在 B 列本区域周期起点后 90 天内，且不晚于 H2 全局上限。",
    )
    manifest_rules.extend(m_rules)

    # ------------------------------------------------------------ S1
    ws_s1 = wb.add_worksheet(SHEET_S1)
    ws_s1.set_column("A:A", 12)
    ws_s1.set_column("B:C", 17)
    ws_s1.set_column("D:D", 15)
    ws_s1.set_column("E:E", 14)
    ws_s1.set_column("F:F", 12)
    ws_s1.set_column("G:G", 16)
    ws_s1.set_column("H:H", 13)
    ws_s1.write(0, 0, "合成表 S1 · 复制变体 A：模板调整只改目标范围（DV-CYCLE sqref D6:D15→E6:E15），公式字面原样复制", title_fmt)
    write_policy_block(ws_s1)
    for col, text in enumerate(["区域代码", "旧周期起点(模板自带B列)", "旧窗口截止(+90)", "新周期起点(本变体应有D列)", "填报日期", "区域名称"]):
        ws_s1.write(2, col, text, hdr_fmt)
    for i, (code, name, old, new, filing) in enumerate(REGIONS):
        row = 5 + i
        ws_s1.write(row, 0, code, text_fmt)
        ws_s1.write_datetime(row, 1, datetime(old.year, old.month, old.day), date_fmt)
        old_end = old + timedelta(days=90)
        ws_s1.write_datetime(row, 2, datetime(old_end.year, old_end.month, old_end.day), date_fmt)
        ws_s1.write_datetime(row, 3, datetime(new.year, new.month, new.day), date_fmt)
        ws_s1.write_datetime(row, 4, datetime(filing.year, filing.month, filing.day), date_fmt)
        ws_s1.write(row, 5, name, text_fmt)
    ws_s1.write(18, 0, "期限复核区：DV-X1(E20:E26) 与 DV-X2(E24:E30) 部分相交于 E24:E26；相交格同时受两套固定界约束", section_fmt)
    ws_s1.write(18, 4, "复核日期", date_hdr_fmt)
    for i, d in enumerate(REVIEW_DATES):
        ws_s1.write_datetime(19 + i, 4, datetime(d.year, d.month, d.day), date_fmt)
    ws_s1.write(31, 4, "年度固定界·附加区", note_fmt)
    for i, d in enumerate(EXTRA_DATES):
        ws_s1.write_datetime(32 + i, 4, datetime(d.year, d.month, d.day), date_fmt)

    s1_rules: list[dict] = []
    add_common_rules(
        ws_s1, SHEET_S1, "E", "E", "E", s1_rules,
        cycle_formula=CYCLE_FORMULA_OLD,  # 与母版逐字符相同 —— 陷阱本体
        cycle_roles=ROLES_OLD,
        cycle_spec_extra={
            "mutation": "range_only_formula_copied_verbatim",
            "change_ticket": "只修改 data_validation 的目标范围参数（D6:D15 -> E6:E15），未重写公式。",
            "correct_baseline_col": "D",
            "correct_target_col": "E",
            "corrected_formula": CYCLE_FORMULA_NEW[1:],
            "expected_model_finding": "E6:E15 每个目标格的公式实例仍引用 Dn（日期位）与 Bn（旧基准列），E 列真实填报格不被该规则引用。",
        },
        cycle_error_msg="S1 复制陷阱：sqref 已是 E6:E15，但公式字面仍是母版的 AND(D6>=B6,D6<=B6+90,D6<=$H$2)；逐格模型显示实际校验 D 列与 B 列旧基准，E 列输入未被本规则覆盖。",
        cycle_prompt_msg="S1 外观与 S2 相同；正确做法应像 S2 一样把帧重锚到 E6 与 $D6。本提示来自复制后未调整的旧公式。",
    )
    manifest_rules.extend(s1_rules)

    # ------------------------------------------------------------ S2
    ws_s2 = wb.add_worksheet(SHEET_S2)
    ws_s2.set_column("A:A", 12)
    ws_s2.set_column("B:C", 17)
    ws_s2.set_column("D:D", 15)
    ws_s2.set_column("E:E", 14)
    ws_s2.set_column("F:F", 12)
    ws_s2.set_column("G:G", 16)
    ws_s2.set_column("H:H", 13)
    ws_s2.write(0, 0, "合成表 S2 · 复制变体 B：明确改变起始基准（周期公式重锚到 D 列新基准 $D6，填报位 E6 自引用）", title_fmt)
    write_policy_block(ws_s2)
    for col, text in enumerate(["区域代码", "旧周期起点(模板自带B列)", "旧窗口截止(+90)", "新周期起点(本变体基准D列)", "填报日期", "区域名称"]):
        ws_s2.write(2, col, text, hdr_fmt)
    for i, (code, name, old, new, filing) in enumerate(REGIONS):
        row = 5 + i
        ws_s2.write(row, 0, code, text_fmt)
        ws_s2.write_datetime(row, 1, datetime(old.year, old.month, old.day), date_fmt)
        old_end = old + timedelta(days=90)
        ws_s2.write_datetime(row, 2, datetime(old_end.year, old_end.month, old_end.day), date_fmt)
        ws_s2.write_datetime(row, 3, datetime(new.year, new.month, new.day), date_fmt)
        ws_s2.write_datetime(row, 4, datetime(filing.year, filing.month, filing.day), date_fmt)
        ws_s2.write(row, 5, name, text_fmt)
    ws_s2.write(18, 0, "期限复核区：DV-X1(E20:E26) 与 DV-X2(E24:E30) 部分相交于 E24:E26；相交格同时受两套固定界约束", section_fmt)
    ws_s2.write(18, 4, "复核日期", date_hdr_fmt)
    for i, d in enumerate(REVIEW_DATES):
        ws_s2.write_datetime(19 + i, 4, datetime(d.year, d.month, d.day), date_fmt)
    ws_s2.write(31, 4, "年度固定界·附加区", note_fmt)
    for i, d in enumerate(EXTRA_DATES):
        ws_s2.write_datetime(32 + i, 4, datetime(d.year, d.month, d.day), date_fmt)

    s2_rules: list[dict] = []
    add_common_rules(
        ws_s2, SHEET_S2, "E", "E", "E", s2_rules,
        cycle_formula=CYCLE_FORMULA_NEW,
        cycle_roles=ROLES_NEW,
        cycle_spec_extra={
            "mutation": "baseline_explicitly_repointed",
            "change_ticket": "明确把起始基准从母版 B 列旧基准改为 D 列新周期起点；公式帧同步重锚到 E6/$D6。",
            "correct_baseline_col": "D",
            "correct_target_col": "E",
            "corrected_formula": CYCLE_FORMULA_NEW[1:],
            "expected_model_finding": "E6:E15 每格日期位自引用 En，基准位混合锚 $Dn（列绝对、行相对平移），全部绑定 D 列新基准。",
        },
        cycle_error_msg="S2 已显式改起始基准：AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)；$D6 锁 D 列并随逐格行号平移，$H$2 为全表绝对锚。",
        cycle_prompt_msg="S2：E 列填报日期须在 D 列本区域新周期起点后 90 天内，且不晚于 H2=2026-12-31。",
    )
    manifest_rules.extend(s2_rules)

    wb.close()

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "generator": "dv_forensics/build_lab.py",
        "xlsxwriter_version": xlsxwriter.__version__,
        "xlsxwriter_source": str(Path(xlsxwriter.__file__).resolve()),
        "python": sys.version.split()[0],
        "workbook": str(XLSX_PATH.relative_to(HERE.parent)),
        "design": {
            "two_synthetic_sheets": [SHEET_S1, SHEET_S2],
            "same_date_appearance": "S1 与 S2 的 E6:E15 使用完全相同的 10 个日期值与 yyyy-mm-dd 格式、相同行位与列宽",
            "master": SHEET_MASTER,
            "rule_inventory": "每表 4 条 DV：DV-CYCLE(自定义周期) + DV-FIXED-YEAR(固定上下界+多区域) + DV-X1/DV-X2(部分相交)",
            "intersection_expected": "S1/S2: E24:E26；M_母版: D24:D26",
        },
        "data": {
            "regions": [
                {"code": c, "name": n, "old_start": o.isoformat(), "new_start": nw.isoformat(),
                 "filing_s1_s2": f.isoformat(), "master_filing": (o + timedelta(days=7)).isoformat()}
                for c, n, o, nw, f in REGIONS
            ],
            "review_dates": [d.isoformat() for d in REVIEW_DATES],
            "extra_dates": [d.isoformat() for d in EXTRA_DATES],
            "global_cap": GLOBAL_CAP.isoformat(),
        },
        "mutations": [
            {
                "id": "CHANGE-A-RANGE-ONLY",
                "kind": "only_target_range_changed",
                "from_sheet": SHEET_MASTER,
                "to_sheet": SHEET_S1,
                "rule_key": "DV-CYCLE",
                "sqref_before": "D6:D15",
                "sqref_after": "E6:E15",
                "formula_literal_before": CYCLE_FORMULA_OLD[1:],
                "formula_literal_after": CYCLE_FORMULA_OLD[1:],
                "formula_literal_unchanged": True,
                "touched_cells": {
                    "removed_from_cycle_sqref": [f"D{r}" for r in range(6, 16)],
                    "added_to_cycle_sqref": [f"E{r}" for r in range(6, 16)],
                },
            },
            {
                "id": "CHANGE-B-BASELINE-SHIFT",
                "kind": "start_baseline_explicitly_changed",
                "from_sheet": SHEET_MASTER,
                "to_sheet": SHEET_S2,
                "rule_key": "DV-CYCLE",
                "sqref_before": "D6:D15",
                "sqref_after": "E6:E15",
                "formula_literal_before": CYCLE_FORMULA_OLD[1:],
                "formula_literal_after": CYCLE_FORMULA_NEW[1:],
                "formula_literal_unchanged": False,
                "baseline_anchor_before": "B6 (fully relative frame; per-row Bn)",
                "baseline_anchor_after": "$D6 (column-absolute mixed; per-row $Dn)",
                "touched_cells": {
                    "removed_from_cycle_sqref": [f"D{r}" for r in range(6, 16)],
                    "added_to_cycle_sqref": [f"E{r}" for r in range(6, 16)],
                    "baseline_bindings_changed": [f"E{r} -> D{r} (new)" for r in range(6, 16)],
                },
            },
        ],
        "rules": manifest_rules,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _jsonable(obj):
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    return obj


def main() -> int:
    manifest = build()
    print(f"[build_lab] xlsxwriter {manifest['xlsxwriter_version']} @ {manifest['xlsxwriter_source']}")
    print(f"[build_lab] wrote {XLSX_PATH}")
    print(f"[build_lab] wrote {MANIFEST_PATH} ({len(manifest['rules'])} rule specs across 3 sheets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
