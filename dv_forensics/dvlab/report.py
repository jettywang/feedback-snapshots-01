"""把解包 + 逐格模型 + 字面门禁的结果渲染成中文 Markdown 诊断报告。"""

from __future__ import annotations

from typing import Any, Dict, List

SHEET_MASTER = "M_母版"
SHEET_S1 = "S1_范围仅改目标"
SHEET_S2 = "S2_改起始基准"


def _fmt_num(v: Any) -> str:
    if isinstance(v, (int, float)):
        return str(int(v)) if float(v).is_integer() else str(v)
    return "" if v is None else str(v)


def md_table(headers: List[str], rows: List[List[Any]]) -> str:
    def cell(v: Any) -> str:
        s = "" if v is None else str(v)
        return s.replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(cell(v) for v in row) + " |")
    return "\n".join(lines)


def _classification_cn(c: str) -> str:
    return {
        "STALE_OLD_BASELINE_MISBIND": "⚠ 仍绑旧基准（公式帧未重锚）",
        "NEW_RULE_BINDING": "✔ 确有新规则（绑定 D 列新基准）",
        "MASTER_BASELINE_OK": "✔ 母版原始绑定（B 列自身基准）",
    }.get(c, c)


def render_report(ctx: Dict[str, Any]) -> str:
    """按是否为内置实验室清单，分派到完整实验报告或通用工作簿报告。"""
    manifest = ctx.get("manifest") or {}
    if manifest.get("design") and manifest.get("data"):
        return render_lab_report(ctx)
    return render_generic_report(ctx)


def render_generic_report(ctx: Dict[str, Any]) -> str:
    """对任意 xlsx（无 build_manifest）输出通用解包诊断报告。"""
    wb_dict = ctx["wb_dict"]
    an = ctx["analysis"]
    gate = ctx["gate"]
    paths = ctx["paths"]
    L: List[str] = []
    add = L.append
    add("# 数据验证解包诊断报告（通用模式）")
    add("")
    add(f"- 受检工作簿：`{paths['xlsx_rel']}`")
    add(f"- 工作表 {len(wb_dict['sheets'])} 个，数据验证规则 "
        f"{sum(len(s['rules']) for s in wb_dict['sheets'])} 条；仅 ZIP/XML 解包，未使用办公软件。")
    add("- 本工作簿没有 `build_manifest.json` 角色清单，因此不做旧/新基准角色分类；"
        "逐格引用展开、覆盖、相交与字面裁决均已生成，可直接据此人工判定。")
    add("")
    add("## 1. 规则清单（解包事实）")
    add("")
    rows = [[c["sheet"], c["key"], c["type"], c["operator"], c["errorStyle"], c["sqref"],
             c["formula1"] or "", c["formula2"] or "", c["errorTitle"] or ""] for c in an["catalog"]]
    add(md_table(["工作表", "规则键", "type", "operator", "errorStyle", "sqref", "formula1", "formula2", "errorTitle"], rows))
    add("")
    add("## 2. 逐格公式实例与独立求值（含 frame_mismatch 信号）")
    add("")
    tr_rows = [[r["sheet"], r["rule_key"], r["target"], r.get("frame_origin", ""),
                "是" if r.get("frame_mismatch") else "否", r.get("instance_formula1", ""),
                "通过" if r.get("result") else ("不通过" if r.get("evaluated") else r.get("reason", ""))]
               for r in an["target_rows"]]
    add(md_table(["工作表", "规则", "目标格", "帧原点", "帧失配", "实例公式/常量", "独立复核"], tr_rows))
    add("")
    add("## 3. 规则范围相交 / 包含")
    add("")
    ix_rows = [[ix["sheet"], f"{ix['rule_a']}({ix['sqref_a']})", f"{ix['rule_b']}({ix['sqref_b']})",
                ix["relation"], ix["shared_count"], ", ".join(ix["shared_cells"]) or "—"]
               for ix in an["intersections"] if ix["relation"] != "disjoint"]
    if ix_rows:
        add(md_table(["工作表", "规则 A", "规则 B", "关系", "交集数", "共同格"], ix_rows))
    else:
        add("各表规则范围两两不相交。")
    add("")
    add("## 4. 字面门禁（仅公式文本）")
    add("")
    if gate["pair_verdicts"]:
        g_rows = [[p["rule_key"], p["pair"], "相同" if p["formula_literal_identical"] else "不同",
                   p["sqref_a"], p["sqref_b"]] for p in gate["pair_verdicts"]]
        add(md_table(["规则", "表对", "字面公式", "sqref A", "sqref B"], g_rows))
    else:
        add("工作簿仅含单个工作表或规则 ID 无法跨表配对；规则公式指纹见 `literal_verdict.json` 的 `rule_index`。")
    add("")
    add("## 5. 产物与方法")
    add("")
    add("完整机器结果见同目录 `dv_rules.json`、`analysis.json`、`cell_bindings.csv`、"
        "`rule_targets.csv`、`intersections.csv`、`literal_verdict.json` 与 `unpacked/`、`evidence/`。")
    add("")
    add("模型语义：以每条规则 sqref 区域左上角为公式帧原点，对每个目标格按位移平移非绝对引用，"
        "`$` 锚定分量不动；公式中首个裸引用与帧原点不一致即标记 `frame_mismatch`。")
    add("")
    return "\n".join(L)


def render_lab_report(ctx: Dict[str, Any]) -> str:
    m = ctx["manifest"]
    gate = ctx["gate"]
    an = ctx["analysis"]
    wb_dict = ctx["wb_dict"]
    paths = ctx["paths"]

    cycle = an["cycle_rows"]
    s1_cycle = [r for r in cycle if r["sheet"].startswith("S1")]
    s2_cycle = [r for r in cycle if r["sheet"].startswith("S2")]
    m_cycle = [r for r in cycle if r["sheet"].startswith("M_")]
    s1_bad = [r for r in s1_cycle if r["classification"] == "STALE_OLD_BASELINE_MISBIND"]
    s2_new = [r for r in s2_cycle if r["classification"] == "NEW_RULE_BINDING"]
    hl = gate["headline_pair_M_vs_S1_DV_CYCLE"]

    L: List[str] = []
    add = L.append

    add("# 财务报表填报日期数据验证 · 可重验诊断报告")
    add("")
    add(f"- 生成时间（清单记录）：`{m.get('generated_at_utc')}`")
    add(f"- 生成器：`{m['generator']}`；XlsxWriter `{m['xlsxwriter_version']}`（`{m['xlsxwriter_source']}`）；Python `{m['python']}`")
    add(f"- 受检工作簿：`{paths['xlsx_rel']}`（只做 ZIP/XML 解包，未启动 Excel/LibreOffice）")
    add(f"- 复现入口：`bash dv_forensics/run_diagnostic.sh`（或依次运行 `build_lab.py`、`diagnose.py`、`literal_gate.py`）")
    add("")
    add("## 1. 一句话结论")
    add("")
    add(
        "发布门禁里“只比公式字面”的工具对 **母版 M ↔ 变体 S1 的 `DV-CYCLE`** 给出 "
        "**`FORMULA_LITERAL_IDENTICAL`（公式逐字符相同，判定结果一样、放行）**；"
        "但独立逐格引用模型证明：S1 的目标范围已从 `D6:D15` 改成 `E6:E15`，公式帧却仍锚在母版的 "
        "`D6/B6` 坐标系上，导致 **S1 的 `E6:E15` 共 10 个填报格没有被周期规则真正引用**，"
        "规则实例实际把日期位解析到 `D6:D15`、把周期基准位解析到 **B 列旧基准 `B6:B15`**（10/10 格仍用旧基准）。"
        "另一张同日期外观的表 S2 显式把起始基准改到 D 列，其 `E6:E15` 10/10 格逐格绑定 `$D6` 平移出的 "
        "**新基准 `D6:D15`**，且日期位自引用 `En`，确有新规则。"
    )
    add("")
    add("关键计数：")
    add("")
    add(md_table(
        ["对象", "字面工具结论", "坐标模型结论（真实坐标）"],
        [
            ["M_母版 DV-CYCLE vs S1 DV-CYCLE",
             "formula1 文本完全相同 → 放行",
             f"sqref `D6:D15`→`E6:E15`；S1 {len(s1_bad)}/{len(s1_cycle)} 格 `STALE_OLD_BASELINE_MISBIND`，目标格自引用=False"],
            ["S1 DV-CYCLE（E6:E15）", "—（与母版同字面）",
             "基准位 → `B6:B15`（旧基准列）；日期位 → `D6:D15`（新基准列的值被当成填报日期校验）"],
            ["S2 DV-CYCLE（E6:E15）", "与母版字面不同（显式改公式）",
             f"{len(s2_new)}/{len(s2_cycle)} 格 `NEW_RULE_BINDING`：日期位 `E6:E15` 自引用，基准位 `$D6`→`D6:D15` 新基准"],
            ["DV-X1 ∩ DV-X2", "两条公式字面不同（常量界不同）",
             "部分相交 `E24:E26`（3 格）；另有 E20:E23、E27:E30 各自独占"],
        ],
    ))
    add("")

    add("## 2. 实验物件（两张同日期外观的合成表 + 母版）")
    add("")
    add("工作簿含 3 个工作表（XML 映射：`xl/workbook.xml` 的 rId → `xl/worksheets/sheet1..3.xml`）：")
    add("")
    add(md_table(
        ["工作表", "角色", "XML 部件", "日期外观"],
        [[s["name"],
          {"M_母版": "模板生成器原始母版", SHEET_S1: "合成表①：一处只改目标范围", SHEET_S2: "合成表②：另一处明确改起始基准"}.get(s["name"], ""),
          s["xml_path"],
          "E6:E15（S1/S2）10 个相同日期、相同 `yyyy-mm-dd` 格式与行位" if s["name"].startswith("S") else "D6:D15 同批样本日期"]
         for s in wb_dict["sheets"]],
    ))
    add("")
    add("S1 与 S2 的主填报区坐标完全同构（A 区域代码 / B 旧周期起点 / C 旧窗口截止 / D 新周期起点 / E 填报日期 / F 区域名称；`H2` 为 `$H$2` 全局年度硬上限 2026-12-31）：")
    add("")
    date_rows = []
    s1_by_t = {r["target"]: r for r in s1_cycle}
    s2_by_t = {r["target"]: r for r in s2_cycle}
    for i, reg in enumerate(m["data"]["regions"]):
        t = f"E{6 + i}"
        filing = reg.get("filing_s1_s2") or reg.get("filing", "")
        date_rows.append([t, reg["code"], reg["name"], reg["old_start"], reg["new_start"],
                          filing, s1_by_t.get(t, {}).get("target_iso", ""),
                          s2_by_t.get(t, {}).get("target_iso", "")])
    add(md_table(
        ["坐标", "区域", "名称", "B 旧基准", "D 新基准", "E 填报日期(设定)", "S1 E 格读出", "S2 E 格读出"],
        date_rows,
    ))
    add("")
    add("最后两列来自解包 `sheet2.xml`/`sheet3.xml` 的单元格值与样式（`styles.xml` 中 `yyyy-mm-dd` 为自定义日期格式），证明两张表日期外观与底层序列号完全一致。")
    add("")

    add("## 3. XlsxWriter 数据验证出口：四类要素各自如何写入")
    add("")
    add("以下结论直接对照本机仓库源码（XlsxWriter `%s`，即被检工作簿的实际生成库）与解包 XML。" % m["xlsxwriter_version"])
    add("")
    add("- **目标范围（sqref）**：`data_validation(first_row, first_col, last_row, last_col, …)` 的零基行列被存入 `options['cells']`，写出时经 `xl_range()` 拼成 A1，最后作为 `sqref` 属性写到 `<dataValidation>` 上（`xlsxwriter/worksheet.py:7804`、`xlsxwriter/worksheet.py:7749`）。多区域用空格连接（`xlsxwriter/worksheet.py:7751`），`other_cells` 追加区域（`xlsxwriter/worksheet.py:2954`），`multi_range` 会剥掉 `$`（`xlsxwriter/worksheet.py:2958`）。本实验固定界规则的原始属性为 `sqref=\"E6:E15 E33:E35\"`。")
    add("- **相对引用 / 绝对锚点**：公式字符串经 `_prepare_formula(..., True)` 仅去掉开头的 `=` 并处理未来函数前缀，**不做任何引用平移或坐标修正**（`xlsxwriter/worksheet.py:1144`、调用点 `xlsxwriter/worksheet.py:7832`）；`$` 原样保留，XML 转义后 `>=` 变成 `&gt;=`。因此“公式字面”与“逐格真实引用”之间的关系完全由读者按 sqref 帧模型推导——这正是本诊断工具的独立模型。")
    add("- **日期上下界**：`validate='date'` 的 `date` 值会被 `_convert_date_time` 转成 Excel 序列号并格式化为 `.16g` 字符串（`xlsxwriter/worksheet.py:2884`），随后在 `_write_formula_1/2` 中因 `float()` 成功而按数字原样写入 `<formula1>`/`<formula2>`（`xlsxwriter/worksheet.py:7820`）。所以固定界 `2026-01-01..2026-12-31` 在 XML 里是 `46023` / `46387`；X1 的 `2026-01-15..2026-06-30` 是 `46037` / `46203`；X2 的 `2026-04-01..2026-09-30` 是 `46113` / `46295`。")
    add("- **错误提示**：`error_title/error_message` 写成 `errorTitle/error` 属性，`input_title/input_message` 写成 `promptTitle/prompt` 属性，均经 XML 属性转义（`xlsxwriter/worksheet.py:7792`、`xlsxwriter/xmlwriter.py:80`）；长度在入库前按 UTF-16 码元校验（标题 32、正文 255，`xlsxwriter/worksheet.py:2899`）。`error_type='stop'`（默认 0）**不写** `errorStyle`（即 OOXML 默认 stop）；`warning` 写 `errorStyle=\"warning\"`，`information` 写 `errorStyle=\"information\"`（`xlsxwriter/worksheet.py:7774`）。默认 `ignore_blank=1` → 每条都写 `allowBlank=\"1\"`（`xlsxwriter/worksheet.py:2941`、`:7780`）；默认 `dropdown=1` 时不写 `showDropDown`，只有传 `dropdown=False` 才写 `showDropDown=\"1\"`——该属性在 schema 里语义反转（`showDropDown=1` 表示隐藏下拉箭头，`xlsxwriter/worksheet.py:7783`）。`show_input/show_error` 默认 1，故 XML 常见 `showInputMessage=\"1\" showErrorMessage=\"1\"`（`xlsxwriter/worksheet.py:2945`、`:7786`）。")
    add("")
    add("**原始 XML 证据（逐字来自解包文件，未改写）：**")
    add("")
    for blk in ctx["raw_rule_blocks"]:
        add(f"*{blk['sheet']} · {blk['key']}*（源文件 `{blk['xml_path']}`，证据副本 `dv_forensics/out/evidence/{blk['evidence_file']}`）")
        add("")
        add("```xml")
        add(blk["xml"])
        add("```")
        add("")

    add("## 4. 实际规则清单（12 条 = 3 表 × 4）")
    add("")
    rows = []
    for c in an["catalog"]:
        rows.append([
            c["sheet"], c["key"], c["type"], c["operator"], c["errorStyle"],
            c["sqref"], c["formula1"] or "", c["formula2"] or "",
        ])
    add(md_table(["工作表", "规则ID(标题前缀)", "type", "operator", "errorStyle", "sqref 目标范围", "formula1（XML 解码后）", "formula2"], rows))
    add("")
    add("错误提示 / 输入提示原文（发布人员可直接核对弹窗文案与截断）：")
    add("")
    msg_rows = []
    for c in an["catalog"]:
        msg_rows.append([c["sheet"], c["errorTitle"], c["error"] or "", c["promptTitle"] or "", c["prompt"] or ""])
    add(md_table(["工作表", "errorTitle", "error（错误正文）", "promptTitle", "prompt（输入提示）"], msg_rows))
    add("")
    add("结构化全量数据：`dv_forensics/out/dv_rules.json`（含全部属性与原始 XML）、`dv_forensics/out/analysis.json`。")
    add("")

    add("## 5. 独立逐格引用模型（不依赖办公软件）")
    add("")
    add("算法（实现见 `dv_forensics/dvlab/refs.py`、`dvlab/model.py`）：")
    add("")
    add("1. 把每条规则的 `sqref` 拆成区域并展开为目标格集合；每个区域以左上角 `O` 为公式帧原点。")
    add("2. 解析 `formula1/formula2` 中的全部 A1 引用（识别 `$` 行列锚定、区间、可选表前缀；跳过字符串字面量）。")
    add("3. 对每个目标格 `T` 计算位移 `Δ=T−O`：非绝对分量按 `Δ` 平移，`$` 锚定分量不动，得到该格的公式实例与每个引用的真实坐标。")
    add("4. 用解包出的单元格值（共享字符串 + 样式日期格式 + 序列号）独立求值公式实例，复核通过/拦截。")
    add("5. 若公式中首个裸引用坐标与 sqref 左上角不一致，标记 `frame_mismatch=true`——复制公式后只改范围未重锚的结构性信号。")
    add("")
    add("> 语义依据：OOXML 数据验证公式以 sqref 区域左上角为书写帧，逐格按填充约定平移相对引用（与条件格式/公式填充同一模型）；XlsxWriter 只逐字写出调用方给的公式，不做调整。本工具是该约定的独立实现，未运行任何 Office 组件。")
    add("")

    add("## 6. 逐格绑定结果：哪些格还用旧基准，哪些确有新规则")
    add("")
    add("### 6.1 S1（只改目标范围，公式原样复制）—— `E6:E15` 全部仍解析到旧基准列 B")
    add("")
    rows = []
    for r in s1_cycle:
        rows.append([
            r["target"], r["target_iso"], r["stored_instance"],
            f"{r['date_ref_resolved']} ({r['date_ref_value_iso']})",
            f"{r['baseline_ref_resolved']} ({r['baseline_value_iso']})",
            r["cap_ref_resolved"],
            "是" if r["target_self_bound"] else "**否**",
            r["stored_eval_on_actual"],
            _classification_cn(r["classification"]),
        ])
    add(md_table(
        ["目标格", "E 列真实日期", "该格公式实例（模型展开）", "日期位实际指向(值)", "基准位实际指向(值)", "绝对上限", "引用了目标格自身?", "实际值求值", "分类"],
        rows,
    ))
    add("")
    add(f"名单：**仍用旧基准的格 = {', '.join(r['target'] for r in s1_bad)}**（基准引用逐格为 `B6,B7,…,B15`，即 B 列“旧周期起点”）。"
        f"同时日期位逐格落到 `D6:D15`（S1 表中 D 列恰是“新周期起点”日期），即规则拿新基准日期去对旧基准窗口；"
        f"真实填报格 `E6:E15` 没有一个被该自定义规则引用（`target_self_bound` 全为否）。"
        "样本数据下实例求值仍多为 `True`（新旧基准刻意相差约 90 天、边界相接），所以界面不会报错——这正是字面检查与人工肉眼都容易漏掉的静默错位。")
    add("")
    add("### 6.2 S2（明确改变起始基准）—— `E6:E15` 全部绑定 D 列新基准")
    add("")
    rows = []
    for r in s2_cycle:
        rows.append([
            r["target"], r["target_iso"], r["stored_instance"],
            f"{r['date_ref_resolved']} ({r['date_ref_value_iso']})",
            f"{r['baseline_ref_resolved']} ({r['baseline_value_iso']})",
            r["cap_ref_resolved"],
            "是" if r["target_self_bound"] else "否",
            r["stored_eval_on_actual"],
            _classification_cn(r["classification"]),
        ])
    add(md_table(
        ["目标格", "E 列真实日期", "该格公式实例（模型展开）", "日期位指向(值)", "基准位指向(值)", "绝对上限", "引用目标自身?", "实际值求值", "分类"],
        rows,
    ))
    add("")
    add(f"名单：**确有新规则的格 = {', '.join(r['target'] for r in s2_new)}**。"
        "公式 `AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)` 中：`E6` 全相对 → 逐格自引用 `E6:E15`；"
        "`$D6` 为列绝对、行相对的混合锚 → 列锁 D、行平移为 `D6:D15`（每个区域用自己的新周期起点）；"
        "`$H$2` 全绝对 → 10 格恒定指向全局硬上限。10 个样本日期全部满足新窗口，求值为 `True`。")
    add("")
    add("### 6.3 母版 M 对照（原始正确帧）")
    add("")
    rows = []
    for r in m_cycle:
        rows.append([r["target"], r["target_iso"], r["stored_instance"],
                     f"{r['date_ref_resolved']} ({r['date_ref_value_iso']})",
                     f"{r['baseline_ref_resolved']} ({r['baseline_value_iso']})",
                     r["cap_ref_resolved"], r["stored_eval_on_actual"], _classification_cn(r["classification"])])
    add(md_table(["目标格", "D 列日期", "公式实例", "日期位(值)", "基准位(值)", "绝对上限", "求值", "分类"], rows))
    add("")

    add("## 7. 正常固定上下界与两个部分相交规则")
    add("")
    add("**正常固定界 `DV-FIXED-YEAR`**：`type=date operator=between`，常量界 `46023=2026-01-01`、`46387=2026-12-31`；"
        "主范围覆盖主填报区（M:`D6:D15`；S1/S2:`E6:E15`），并用 `other_cells` 追加附加区（M:`D33:D35`；S1/S2:`E33:E35`），"
        "XML sqref 为两个空格分隔区域。该规则不引用任何基准列，复制时字面与坐标语义都稳定。")
    add("")
    pair_rows = []
    for ix in an["intersections"]:
        pair_rows.append([
            ix["sheet"], f"{ix['rule_a']} ({ix['sqref_a']})", f"{ix['rule_b']} ({ix['sqref_b']})",
            ix["relation"], ix["shared_count"], ", ".join(ix["shared_cells"]) or "—",
            f"{len(ix['a_only_cells'])}格独占: {', '.join(ix['a_only_cells'])}" if ix["a_only_cells"] else "—",
            f"{len(ix['b_only_cells'])}格独占: {', '.join(ix['b_only_cells'])}" if ix["b_only_cells"] else "—",
        ])
    add(md_table(["工作表", "规则 A", "规则 B", "相交关系", "交集格数", "共同覆盖格", "A 独占", "B 独占"], pair_rows))
    add("")
    add("两个部分相交规则的窗口与样本复核（S1/S2 同构；M 为 D 列镜像）：")
    add("")
    inter_rows = []
    for tr in an["target_rows"]:
        if tr["rule_key"] in ("DV-X1", "DV-X2") and tr["sheet"].startswith("S"):
            verdict = "通过" if tr.get("result") else ("不通过" if tr.get("evaluated") else tr.get("reason", ""))
            inter_rows.append([tr["sheet"], tr["rule_key"], tr["target"],
                               _fmt_num(tr.get("target_serial", "")), _fmt_num(tr.get("bound1", "")),
                               _fmt_num(tr.get("bound2", "")), verdict])
    add(md_table(["工作表", "规则", "目标格", "目标序列号", "下界 serial", "上界 serial", "对样本值复核"], inter_rows))
    add("")
    add("相交区 `E24:E26` 同时落在 `DV-X1`（窗 2026-01-15..2026-06-30，warning）与 `DV-X2`（窗 2026-04-01..2026-09-30，information）内："
        "`E24=2026-03-25` 落在 A 窗但早于 B 窗下界（X2 会以 information 提示）；`E25=2026-04-10`、`E26=2026-04-25` 两窗均满足。"
        "`E20:E23` 仅受 X1 约束（其中 `E20=2026-01-10` 早于 A 下界），`E27:E30` 仅受 X2 约束。"
        "解包诊断会把每条规则覆盖到的每个格与全部相交坐标列出，避免发布时只看单条 sqref。")
    add("")

    add("## 8. 模板调整触及的单元格（变更影响清单）")
    add("")
    for imp in ctx["template_impact"]["changes"]:
        add(f"### {imp['id']} — {imp['kind_cn']}")
        add("")
        add(md_table(["项目", "内容"], [
            ["来源/目标表", f"{imp['from_sheet']} → {imp['to_sheet']}（规则 {imp['rule_key']}）"],
            ["sqref 变化", f"`{imp['sqref_before']}` → `{imp['sqref_after']}`"],
            ["公式字面变化", "无（逐字符相同）" if imp["formula_unchanged"] else "有：`" + imp["formula_before"] + "` → `" + imp["formula_after"] + "`"],
            ["移出周期规则范围的格", ", ".join(imp["removed_cells"])],
            ["移入周期规则范围的格", ", ".join(imp["added_cells"])],
            ["逐格绑定影响", imp["binding_impact"]],
        ]))
        add("")
    add("此外，复制变体时四条规则的 sqref 列坐标整体从 D 平移到 E（FIXED 附加区 `D33:D35→E33:E35`，X1 `D20:D26→E20:E26`，X2 `D24:D30→E24:E30`）；"
        "常量界公式不含引用，语义不变，但规则挂载的真实单元格全部换列，需用第 7 节的覆盖/相交表逐格复核。")
    add("")

    add("## 9. 字面工具 vs 坐标模型（门禁误判对照）")
    add("")
    gate_rows = []
    for p in gate["pair_verdicts"]:
        gate_rows.append([p["rule_key"], p["pair"],
                         "相同" if p["formula_literal_identical"] else "不同",
                         p["sqref_a"], p["sqref_b"],
                         "—" if p["formula_literal_identical"] else "; ".join(f"{k}: {v[0]}→{v[1]}" for k, v in p["literal_diffs"].items())])
    add(md_table(["规则", "表对", "字面公式", "sqref A", "sqref B", "字面差异"], gate_rows))
    add("")
    add(f"字面工具的头条裁决原文：**{hl['naive_verdict']}**。")
    add("")
    add("它的盲区是：把公式当成无坐标的字符串指纹，既不展开 `sqref`，也不做相对引用平移，更不检测公式帧与区域左上角是否一致。"
        "因此它对 CHANGE-A 给出“结果一样”的放行，而坐标模型在真实坐标上指出全部 10 个目标格的基准仍指向旧列。"
        "建议发布门禁在字面指纹之外增加三条坐标检查（本报告工具已实现）：")
    add("")
    add("1. **帧一致性**：自定义 DV 公式中首个相对格引用坐标应等于 sqref 左上角，否则报 `frame_mismatch`；")
    add("2. **逐格绑定 diff**：对复制前后同 ID 规则展开逐格实例，比较每个目标格解析出的引用坐标与基准列；")
    add("3. **覆盖与相交清单**：列出每条规则实际覆盖格、多规则相交格与多区域 sqref，人工/自动复核冲突窗口。")
    add("")

    add("## 10. 可重验探针（向真实坐标注入越界日期）")
    add("")
    add("`diagnose.py` 用独立求值器对代表格注入两个假设填报日期（`2026-01-15` 早于新周期起点、`2026-10-15` 越上界），"
        "分别回放“S1 复制字面规则”与“S1 应有的重锚规则”，结果见 `dv_forensics/out/probe_results.json`。摘要：")
    add("")
    probe_rows = []
    for p in an["probes"]:
        if p["sheet"].startswith("S1") and p["target"] == "E6":
            probe_rows.append([p["sheet"], p["target"], p["probe_date"], p["probe_meaning"],
                               p["stored_instance"], "拦截" if p["stored_would_reject"] else "**不拦截(静默放行)**",
                               p["corrected_instance"], "拦截" if p["corrected_would_reject"] else "不拦截"])
    add(md_table(["表", "目标", "注入日期", "意图", "S1 现存字面实例", "现存规则反应", "重锚后实例", "重锚规则反应"], probe_rows))
    add("")
    probe_summary_rows = []
    for sheet_name in (SHEET_MASTER, SHEET_S1, SHEET_S2):
        ps = [p for p in an["probes"] if p["sheet"] == sheet_name]
        if not ps:
            continue
        probe_summary_rows.append([
            sheet_name, len(ps),
            sum(1 for p in ps if p["blind_to_target"]),
            sum(1 for p in ps if p["stored_would_reject"]),
            sum(1 for p in ps if p["corrected_would_reject"]),
        ])
    add(md_table(["工作表", "探针数", "现存规则对注入目标无感", "现存规则拦截数", "重锚规则拦截数"], probe_summary_rows))
    add("")
    s1_probes = [p for p in an["probes"] if p["sheet"] == SHEET_S1]
    add(f"CHANGE-A 的 S1 共 {len(s1_probes)} 个探针（E6/E10/E15 × 两个越界日期）：现存复制字面规则"
        f"因实例不引用 `E` 列目标，**{sum(1 for p in s1_probes if p['blind_to_target'])} 个全部静默放行（拦截 0）**；"
        f"同一批探针交给 S2 式重锚公式后 **{sum(1 for p in s1_probes if p['corrected_would_reject'])} 个全部拦截**。"
        "母版行中唯一“重锚也不拦截”的探针是 `M_母版 D6` 注入 `2026-01-15`——该日期本就落在母版旧窗口 "
        "`B6=2026-01-01` 起 90 天（至 2026-04-01）之内，放行是正确行为；这反衬出 S1 的问题不是界太宽，而是规则挂错了坐标帧。")
    add("")

    add("## 11. 产物与复现")
    add("")
    add("```bash")
    add("# 一键重建 + 全量诊断（仅需 Python 标准库；生成器使用仓库内 XlsxWriter 3.3.5）")
    add("bash dv_forensics/run_diagnostic.sh")
    add("")
    add("# 或分步：")
    add("python3 dv_forensics/build_lab.py          # 生成 out/fin_dv_lab.xlsx 与 build_manifest.json")
    add("python3 dv_forensics/diagnose.py           # 解包→逐格模型→CSV/JSON→本报告")
    add("python3 dv_forensics/literal_gate.py       # 单独运行“只看字面”的门禁")
    add("```")
    add("")
    add("产物索引（均在 `dv_forensics/out/`）：")
    add("")
    for name, desc in [
        ("fin_dv_lab.xlsx", "合成工作簿（3 表 12 条 DV 规则）"),
        ("build_manifest.json", "生成器清单：实际规则/公式/范围/变更与触及单元格"),
        ("unpacked/", "完整解包目录（`xl/worksheets/sheet1..3.xml` 等原始 XML）"),
        ("evidence/*.dataValidations.xml", "每个工作表 `<dataValidations>` 原始块逐字副本"),
        ("dv_rules.json", "解包得到的全部规则属性、公式与原始 XML"),
        ("analysis.json", "逐格实例、绑定、覆盖、相交、分类、探针的完整模型结果"),
        ("cell_bindings.csv", "逐格×逐引用长表（源 token、锚定标志、平移量、解析坐标、值）"),
        ("rule_targets.csv", "每条规则在每个目标格上的实例公式与独立求值结果"),
        ("intersections.csv", "同表规则两两相交/包含/独占坐标"),
        ("literal_verdict.json", "字面门禁完整裁决（朴素工具输出）"),
        ("probe_results.json", "越界日期重验探针回放"),
        ("template_impact.json", "两次模板调整触及单元格的结构化清单"),
        ("DIAGNOSTIC_REPORT.md", "本报告"),
    ]:
        add(f"- `{name}` — {desc}")
    add("")
    add("## 12. 边界与声明")
    add("")
    add("- 全程仅用 `zipfile` + `xml.etree` 解包检查与自研引用/求值模型；未使用 openpyxl、LibreOffice、Excel 或任何 GUI 自动化。")
    add("- 逐格语义采用 OOXML 通用的“sqref 左上角帧 + 相对平移 + `$` 锚定”模型；本实验的关键结论（S1 公式帧与 sqref 原点不一致）是 XML 结构事实，不依赖具体办公软件的求值差异。")
    add("- 迷你求值器只覆盖本实验公式子集；布尔结论用于探针佐证，规则有效性的权威依据是第 4–6 节的规则与坐标绑定表。")
    add("- 所有区域、日期、人员均为合成数据；本工具包可直接套用到真实模板：把 `diagnose.py` 的 `--xlsx` 指向任意含数据验证的工作簿即可得到规则/相交/字面对照；周期基准角色分类可通过 `build_manifest` 同款清单或扩展角色映射接入。")
    add("")
    return "\n".join(L)
