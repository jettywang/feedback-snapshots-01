# 财务报表填报日期数据验证 · 可重验诊断报告

- 生成时间（清单记录）：`2026-12-07T18:00:51Z`
- 生成器：`dv_forensics/build_lab.py`；XlsxWriter `3.3.5`（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58652/workspace/xlsxwriter/__init__.py`）；Python `3.12.11`
- 受检工作簿：`dv_forensics/out/fin_dv_lab.xlsx`（只做 ZIP/XML 解包，未启动 Excel/LibreOffice）
- 复现入口：`bash dv_forensics/run_diagnostic.sh`（或依次运行 `build_lab.py`、`diagnose.py`、`literal_gate.py`）

## 1. 一句话结论

发布门禁里“只比公式字面”的工具对 **母版 M ↔ 变体 S1 的 `DV-CYCLE`** 给出 **`FORMULA_LITERAL_IDENTICAL`（公式逐字符相同，判定结果一样、放行）**；但独立逐格引用模型证明：S1 的目标范围已从 `D6:D15` 改成 `E6:E15`，公式帧却仍锚在母版的 `D6/B6` 坐标系上，导致 **S1 的 `E6:E15` 共 10 个填报格没有被周期规则真正引用**，规则实例实际把日期位解析到 `D6:D15`、把周期基准位解析到 **B 列旧基准 `B6:B15`**（10/10 格仍用旧基准）。另一张同日期外观的表 S2 显式把起始基准改到 D 列，其 `E6:E15` 10/10 格逐格绑定 `$D6` 平移出的 **新基准 `D6:D15`**，且日期位自引用 `En`，确有新规则。

关键计数：

| 对象 | 字面工具结论 | 坐标模型结论（真实坐标） |
| --- | --- | --- |
| M_母版 DV-CYCLE vs S1 DV-CYCLE | formula1 文本完全相同 → 放行 | sqref `D6:D15`→`E6:E15`；S1 10/10 格 `STALE_OLD_BASELINE_MISBIND`，目标格自引用=False |
| S1 DV-CYCLE（E6:E15） | —（与母版同字面） | 基准位 → `B6:B15`（旧基准列）；日期位 → `D6:D15`（新基准列的值被当成填报日期校验） |
| S2 DV-CYCLE（E6:E15） | 与母版字面不同（显式改公式） | 10/10 格 `NEW_RULE_BINDING`：日期位 `E6:E15` 自引用，基准位 `$D6`→`D6:D15` 新基准 |
| DV-X1 ∩ DV-X2 | 两条公式字面不同（常量界不同） | 部分相交 `E24:E26`（3 格）；另有 E20:E23、E27:E30 各自独占 |

## 2. 实验物件（两张同日期外观的合成表 + 母版）

工作簿含 3 个工作表（XML 映射：`xl/workbook.xml` 的 rId → `xl/worksheets/sheet1..3.xml`）：

| 工作表 | 角色 | XML 部件 | 日期外观 |
| --- | --- | --- | --- |
| M_母版 | 模板生成器原始母版 | xl/worksheets/sheet1.xml | D6:D15 同批样本日期 |
| S1_范围仅改目标 | 合成表①：一处只改目标范围 | xl/worksheets/sheet2.xml | E6:E15（S1/S2）10 个相同日期、相同 `yyyy-mm-dd` 格式与行位 |
| S2_改起始基准 | 合成表②：另一处明确改起始基准 | xl/worksheets/sheet3.xml | E6:E15（S1/S2）10 个相同日期、相同 `yyyy-mm-dd` 格式与行位 |

S1 与 S2 的主填报区坐标完全同构（A 区域代码 / B 旧周期起点 / C 旧窗口截止 / D 新周期起点 / E 填报日期 / F 区域名称；`H2` 为 `$H$2` 全局年度硬上限 2026-12-31）：

| 坐标 | 区域 | 名称 | B 旧基准 | D 新基准 | E 填报日期(设定) | S1 E 格读出 | S2 E 格读出 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E6 | R01 | 华北区 | 2026-01-01 | 2026-04-01 | 2026-04-08 | 2026-04-08 | 2026-04-08 |
| E7 | R02 | 华东区 | 2026-01-05 | 2026-04-05 | 2026-04-12 | 2026-04-12 | 2026-04-12 |
| E8 | R03 | 华南区 | 2026-01-10 | 2026-04-10 | 2026-04-18 | 2026-04-18 | 2026-04-18 |
| E9 | R04 | 西南区 | 2026-01-15 | 2026-04-15 | 2026-04-22 | 2026-04-22 | 2026-04-22 |
| E10 | R05 | 西北区 | 2026-01-20 | 2026-04-20 | 2026-04-28 | 2026-04-28 | 2026-04-28 |
| E11 | R06 | 东北区 | 2026-02-01 | 2026-05-01 | 2026-05-08 | 2026-05-08 | 2026-05-08 |
| E12 | R07 | 华中区 | 2026-02-05 | 2026-05-05 | 2026-05-12 | 2026-05-12 | 2026-05-12 |
| E13 | R08 | 华南二区 | 2026-02-10 | 2026-05-10 | 2026-05-18 | 2026-05-18 | 2026-05-18 |
| E14 | R09 | 华北二区 | 2026-02-15 | 2026-05-15 | 2026-05-22 | 2026-05-22 | 2026-05-22 |
| E15 | R10 | 华东二区 | 2026-02-20 | 2026-05-20 | 2026-05-28 | 2026-05-28 | 2026-05-28 |

最后两列来自解包 `sheet2.xml`/`sheet3.xml` 的单元格值与样式（`styles.xml` 中 `yyyy-mm-dd` 为自定义日期格式），证明两张表日期外观与底层序列号完全一致。

## 3. XlsxWriter 数据验证出口：四类要素各自如何写入

以下结论直接对照本机仓库源码（XlsxWriter `3.3.5`，即被检工作簿的实际生成库）与解包 XML。

- **目标范围（sqref）**：`data_validation(first_row, first_col, last_row, last_col, …)` 的零基行列被存入 `options['cells']`，写出时经 `xl_range()` 拼成 A1，最后作为 `sqref` 属性写到 `<dataValidation>` 上（`xlsxwriter/worksheet.py:7804`、`xlsxwriter/worksheet.py:7749`）。多区域用空格连接（`xlsxwriter/worksheet.py:7751`），`other_cells` 追加区域（`xlsxwriter/worksheet.py:2954`），`multi_range` 会剥掉 `$`（`xlsxwriter/worksheet.py:2958`）。本实验固定界规则的原始属性为 `sqref="E6:E15 E33:E35"`。
- **相对引用 / 绝对锚点**：公式字符串经 `_prepare_formula(..., True)` 仅去掉开头的 `=` 并处理未来函数前缀，**不做任何引用平移或坐标修正**（`xlsxwriter/worksheet.py:1144`、调用点 `xlsxwriter/worksheet.py:7832`）；`$` 原样保留，XML 转义后 `>=` 变成 `&gt;=`。因此“公式字面”与“逐格真实引用”之间的关系完全由读者按 sqref 帧模型推导——这正是本诊断工具的独立模型。
- **日期上下界**：`validate='date'` 的 `date` 值会被 `_convert_date_time` 转成 Excel 序列号并格式化为 `.16g` 字符串（`xlsxwriter/worksheet.py:2884`），随后在 `_write_formula_1/2` 中因 `float()` 成功而按数字原样写入 `<formula1>`/`<formula2>`（`xlsxwriter/worksheet.py:7820`）。所以固定界 `2026-01-01..2026-12-31` 在 XML 里是 `46023` / `46387`；X1 的 `2026-01-15..2026-06-30` 是 `46037` / `46203`；X2 的 `2026-04-01..2026-09-30` 是 `46113` / `46295`。
- **错误提示**：`error_title/error_message` 写成 `errorTitle/error` 属性，`input_title/input_message` 写成 `promptTitle/prompt` 属性，均经 XML 属性转义（`xlsxwriter/worksheet.py:7792`、`xlsxwriter/xmlwriter.py:80`）；长度在入库前按 UTF-16 码元校验（标题 32、正文 255，`xlsxwriter/worksheet.py:2899`）。`error_type='stop'`（默认 0）**不写** `errorStyle`（即 OOXML 默认 stop）；`warning` 写 `errorStyle="warning"`，`information` 写 `errorStyle="information"`（`xlsxwriter/worksheet.py:7774`）。默认 `ignore_blank=1` → 每条都写 `allowBlank="1"`（`xlsxwriter/worksheet.py:2941`、`:7780`）；默认 `dropdown=1` 时不写 `showDropDown`，只有传 `dropdown=False` 才写 `showDropDown="1"`——该属性在 schema 里语义反转（`showDropDown=1` 表示隐藏下拉箭头，`xlsxwriter/worksheet.py:7783`）。`show_input/show_error` 默认 1，故 XML 常见 `showInputMessage="1" showErrorMessage="1"`（`xlsxwriter/worksheet.py:2945`、`:7786`）。

**原始 XML 证据（逐字来自解包文件，未改写）：**

*M_母版 · DV-CYCLE（周期相对引用+绝对锚）*（源文件 `xl/worksheets/sheet1.xml`，证据副本 `dv_forensics/out/evidence/M_母版.dataValidations.xml`）

```xml
<dataValidation type="custom" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-CYCLE 周期校验失败" error="母版原始规则：自定义公式 AND(D6&gt;=B6,D6&lt;=B6+90,D6&lt;=$H$2) 按 sqref 左上角 D6 帧书写；相对引用逐行平移，$H$2 绝对锚不动。" promptTitle="DV-CYCLE 填报日期" prompt="母版：D 列填报日期须在 B 列本区域周期起点后 90 天内，且不晚于 H2 全局上限。" sqref="D6:D15"><formula1>AND(D6&gt;=B6,D6&lt;=B6+90,D6&lt;=$H$2)</formula1></dataValidation>
```

*M_母版 · DV-FIXED-YEAR（固定上下界+多区域）*（源文件 `xl/worksheets/sheet1.xml`，证据副本 `dv_forensics/out/evidence/M_母版.dataValidations.xml`）

```xml
<dataValidation type="date" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-FIXED 年度固定上下界" error="固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。" promptTitle="DV-FIXED 固定界" prompt="正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 D33:D35 同规则）。" sqref="D6:D15 D33:D35"><formula1>46023</formula1><formula2>46387</formula2></dataValidation>
```

*M_母版 · DV-X1（部分相交规则 A / warning）*（源文件 `xl/worksheets/sheet1.xml`，证据副本 `dv_forensics/out/evidence/M_母版.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="warning" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X1 复核窗A" error="复核窗A（D20:D26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 D24:D30 部分相交于 D24:D26。" promptTitle="DV-X1 窗口A" prompt="窗口A：2026-01-15..2026-06-30，范围 D20:D26。" sqref="D20:D26"><formula1>46037</formula1><formula2>46203</formula2></dataValidation>
```

*M_母版 · DV-X2（部分相交规则 B / information）*（源文件 `xl/worksheets/sheet1.xml`，证据副本 `dv_forensics/out/evidence/M_母版.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="information" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X2 复核窗B" error="复核窗B（D24:D30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 D20:D26 部分相交于 D24:D26，相交格同时受两套界约束。" promptTitle="DV-X2 窗口B" prompt="窗口B：2026-04-01..2026-09-30，范围 D24:D30。" sqref="D24:D30"><formula1>46113</formula1><formula2>46295</formula2></dataValidation>
```

*S1_范围仅改目标 · DV-CYCLE（周期相对引用+绝对锚）*（源文件 `xl/worksheets/sheet2.xml`，证据副本 `dv_forensics/out/evidence/S1_范围仅改目标.dataValidations.xml`）

```xml
<dataValidation type="custom" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-CYCLE 周期校验失败" error="S1 复制陷阱：sqref 已是 E6:E15，但公式字面仍是母版的 AND(D6&gt;=B6,D6&lt;=B6+90,D6&lt;=$H$2)；逐格模型显示实际校验 D 列与 B 列旧基准，E 列输入未被本规则覆盖。" promptTitle="DV-CYCLE 填报日期" prompt="S1 外观与 S2 相同；正确做法应像 S2 一样把帧重锚到 E6 与 $D6。本提示来自复制后未调整的旧公式。" sqref="E6:E15"><formula1>AND(D6&gt;=B6,D6&lt;=B6+90,D6&lt;=$H$2)</formula1></dataValidation>
```

*S1_范围仅改目标 · DV-FIXED-YEAR（固定上下界+多区域）*（源文件 `xl/worksheets/sheet2.xml`，证据副本 `dv_forensics/out/evidence/S1_范围仅改目标.dataValidations.xml`）

```xml
<dataValidation type="date" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-FIXED 年度固定上下界" error="固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。" promptTitle="DV-FIXED 固定界" prompt="正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 E33:E35 同规则）。" sqref="E6:E15 E33:E35"><formula1>46023</formula1><formula2>46387</formula2></dataValidation>
```

*S1_范围仅改目标 · DV-X1（部分相交规则 A / warning）*（源文件 `xl/worksheets/sheet2.xml`，证据副本 `dv_forensics/out/evidence/S1_范围仅改目标.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="warning" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X1 复核窗A" error="复核窗A（E20:E26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 E24:E30 部分相交于 E24:E26。" promptTitle="DV-X1 窗口A" prompt="窗口A：2026-01-15..2026-06-30，范围 E20:E26。" sqref="E20:E26"><formula1>46037</formula1><formula2>46203</formula2></dataValidation>
```

*S1_范围仅改目标 · DV-X2（部分相交规则 B / information）*（源文件 `xl/worksheets/sheet2.xml`，证据副本 `dv_forensics/out/evidence/S1_范围仅改目标.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="information" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X2 复核窗B" error="复核窗B（E24:E30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 E20:E26 部分相交于 E24:E26，相交格同时受两套界约束。" promptTitle="DV-X2 窗口B" prompt="窗口B：2026-04-01..2026-09-30，范围 E24:E30。" sqref="E24:E30"><formula1>46113</formula1><formula2>46295</formula2></dataValidation>
```

*S2_改起始基准 · DV-CYCLE（周期相对引用+绝对锚）*（源文件 `xl/worksheets/sheet3.xml`，证据副本 `dv_forensics/out/evidence/S2_改起始基准.dataValidations.xml`）

```xml
<dataValidation type="custom" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-CYCLE 周期校验失败" error="S2 已显式改起始基准：AND(E6&gt;=$D6,E6&lt;=$D6+90,E6&lt;=$H$2)；$D6 锁 D 列并随逐格行号平移，$H$2 为全表绝对锚。" promptTitle="DV-CYCLE 填报日期" prompt="S2：E 列填报日期须在 D 列本区域新周期起点后 90 天内，且不晚于 H2=2026-12-31。" sqref="E6:E15"><formula1>AND(E6&gt;=$D6,E6&lt;=$D6+90,E6&lt;=$H$2)</formula1></dataValidation>
```

*S2_改起始基准 · DV-FIXED-YEAR（固定上下界+多区域）*（源文件 `xl/worksheets/sheet3.xml`，证据副本 `dv_forensics/out/evidence/S2_改起始基准.dataValidations.xml`）

```xml
<dataValidation type="date" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-FIXED 年度固定上下界" error="固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。" promptTitle="DV-FIXED 固定界" prompt="正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 E33:E35 同规则）。" sqref="E6:E15 E33:E35"><formula1>46023</formula1><formula2>46387</formula2></dataValidation>
```

*S2_改起始基准 · DV-X1（部分相交规则 A / warning）*（源文件 `xl/worksheets/sheet3.xml`，证据副本 `dv_forensics/out/evidence/S2_改起始基准.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="warning" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X1 复核窗A" error="复核窗A（E20:E26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 E24:E30 部分相交于 E24:E26。" promptTitle="DV-X1 窗口A" prompt="窗口A：2026-01-15..2026-06-30，范围 E20:E26。" sqref="E20:E26"><formula1>46037</formula1><formula2>46203</formula2></dataValidation>
```

*S2_改起始基准 · DV-X2（部分相交规则 B / information）*（源文件 `xl/worksheets/sheet3.xml`，证据副本 `dv_forensics/out/evidence/S2_改起始基准.dataValidations.xml`）

```xml
<dataValidation type="date" errorStyle="information" allowBlank="1" showInputMessage="1" showErrorMessage="1" errorTitle="DV-X2 复核窗B" error="复核窗B（E24:E30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 E20:E26 部分相交于 E24:E26，相交格同时受两套界约束。" promptTitle="DV-X2 窗口B" prompt="窗口B：2026-04-01..2026-09-30，范围 E24:E30。" sqref="E24:E30"><formula1>46113</formula1><formula2>46295</formula2></dataValidation>
```

## 4. 实际规则清单（12 条 = 3 表 × 4）

| 工作表 | 规则ID(标题前缀) | type | operator | errorStyle | sqref 目标范围 | formula1（XML 解码后） | formula2 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M_母版 | DV-CYCLE | custom | between(默认) | stop(默认未写出) | D6:D15 | AND(D6>=B6,D6<=B6+90,D6<=$H$2) |  |
| M_母版 | DV-FIXED | date | between(默认) | stop(默认未写出) | D6:D15 D33:D35 | 46023 | 46387 |
| M_母版 | DV-X1 | date | between(默认) | warning | D20:D26 | 46037 | 46203 |
| M_母版 | DV-X2 | date | between(默认) | information | D24:D30 | 46113 | 46295 |
| S1_范围仅改目标 | DV-CYCLE | custom | between(默认) | stop(默认未写出) | E6:E15 | AND(D6>=B6,D6<=B6+90,D6<=$H$2) |  |
| S1_范围仅改目标 | DV-FIXED | date | between(默认) | stop(默认未写出) | E6:E15 E33:E35 | 46023 | 46387 |
| S1_范围仅改目标 | DV-X1 | date | between(默认) | warning | E20:E26 | 46037 | 46203 |
| S1_范围仅改目标 | DV-X2 | date | between(默认) | information | E24:E30 | 46113 | 46295 |
| S2_改起始基准 | DV-CYCLE | custom | between(默认) | stop(默认未写出) | E6:E15 | AND(E6>=$D6,E6<=$D6+90,E6<=$H$2) |  |
| S2_改起始基准 | DV-FIXED | date | between(默认) | stop(默认未写出) | E6:E15 E33:E35 | 46023 | 46387 |
| S2_改起始基准 | DV-X1 | date | between(默认) | warning | E20:E26 | 46037 | 46203 |
| S2_改起始基准 | DV-X2 | date | between(默认) | information | E24:E30 | 46113 | 46295 |

错误提示 / 输入提示原文（发布人员可直接核对弹窗文案与截断）：

| 工作表 | errorTitle | error（错误正文） | promptTitle | prompt（输入提示） |
| --- | --- | --- | --- | --- |
| M_母版 | DV-CYCLE 周期校验失败 | 母版原始规则：自定义公式 AND(D6>=B6,D6<=B6+90,D6<=$H$2) 按 sqref 左上角 D6 帧书写；相对引用逐行平移，$H$2 绝对锚不动。 | DV-CYCLE 填报日期 | 母版：D 列填报日期须在 B 列本区域周期起点后 90 天内，且不晚于 H2 全局上限。 |
| M_母版 | DV-FIXED 年度固定上下界 | 固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。 | DV-FIXED 固定界 | 正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 D33:D35 同规则）。 |
| M_母版 | DV-X1 复核窗A | 复核窗A（D20:D26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 D24:D30 部分相交于 D24:D26。 | DV-X1 窗口A | 窗口A：2026-01-15..2026-06-30，范围 D20:D26。 |
| M_母版 | DV-X2 复核窗B | 复核窗B（D24:D30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 D20:D26 部分相交于 D24:D26，相交格同时受两套界约束。 | DV-X2 窗口B | 窗口B：2026-04-01..2026-09-30，范围 D24:D30。 |
| S1_范围仅改目标 | DV-CYCLE 周期校验失败 | S1 复制陷阱：sqref 已是 E6:E15，但公式字面仍是母版的 AND(D6>=B6,D6<=B6+90,D6<=$H$2)；逐格模型显示实际校验 D 列与 B 列旧基准，E 列输入未被本规则覆盖。 | DV-CYCLE 填报日期 | S1 外观与 S2 相同；正确做法应像 S2 一样把帧重锚到 E6 与 $D6。本提示来自复制后未调整的旧公式。 |
| S1_范围仅改目标 | DV-FIXED 年度固定上下界 | 固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。 | DV-FIXED 固定界 | 正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 E33:E35 同规则）。 |
| S1_范围仅改目标 | DV-X1 复核窗A | 复核窗A（E20:E26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 E24:E30 部分相交于 E24:E26。 | DV-X1 窗口A | 窗口A：2026-01-15..2026-06-30，范围 E20:E26。 |
| S1_范围仅改目标 | DV-X2 复核窗B | 复核窗B（E24:E30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 E20:E26 部分相交于 E24:E26，相交格同时受两套界约束。 | DV-X2 窗口B | 窗口B：2026-04-01..2026-09-30，范围 E24:E30。 |
| S2_改起始基准 | DV-CYCLE 周期校验失败 | S2 已显式改起始基准：AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)；$D6 锁 D 列并随逐格行号平移，$H$2 为全表绝对锚。 | DV-CYCLE 填报日期 | S2：E 列填报日期须在 D 列本区域新周期起点后 90 天内，且不晚于 H2=2026-12-31。 |
| S2_改起始基准 | DV-FIXED 年度固定上下界 | 固定上下界规则：填报日期必须介于 2026-01-01 与 2026-12-31；公式槽写入的是 Excel 日期序列号，不引用任何基准列。 | DV-FIXED 固定界 | 正常固定上下界：2026-01-01 ≤ 填报日期 ≤ 2026-12-31（附加区 E33:E35 同规则）。 |
| S2_改起始基准 | DV-X1 复核窗A | 复核窗A（E20:E26）：日期须在 2026-01-15 至 2026-06-30；与 DV-X2 的 E24:E30 部分相交于 E24:E26。 | DV-X1 窗口A | 窗口A：2026-01-15..2026-06-30，范围 E20:E26。 |
| S2_改起始基准 | DV-X2 复核窗B | 复核窗B（E24:E30）：日期须在 2026-04-01 至 2026-09-30；与 DV-X1 的 E20:E26 部分相交于 E24:E26，相交格同时受两套界约束。 | DV-X2 窗口B | 窗口B：2026-04-01..2026-09-30，范围 E24:E30。 |

结构化全量数据：`dv_forensics/out/dv_rules.json`（含全部属性与原始 XML）、`dv_forensics/out/analysis.json`。

## 5. 独立逐格引用模型（不依赖办公软件）

算法（实现见 `dv_forensics/dvlab/refs.py`、`dvlab/model.py`）：

1. 把每条规则的 `sqref` 拆成区域并展开为目标格集合；每个区域以左上角 `O` 为公式帧原点。
2. 解析 `formula1/formula2` 中的全部 A1 引用（识别 `$` 行列锚定、区间、可选表前缀；跳过字符串字面量）。
3. 对每个目标格 `T` 计算位移 `Δ=T−O`：非绝对分量按 `Δ` 平移，`$` 锚定分量不动，得到该格的公式实例与每个引用的真实坐标。
4. 用解包出的单元格值（共享字符串 + 样式日期格式 + 序列号）独立求值公式实例，复核通过/拦截。
5. 若公式中首个裸引用坐标与 sqref 左上角不一致，标记 `frame_mismatch=true`——复制公式后只改范围未重锚的结构性信号。

> 语义依据：OOXML 数据验证公式以 sqref 区域左上角为书写帧，逐格按填充约定平移相对引用（与条件格式/公式填充同一模型）；XlsxWriter 只逐字写出调用方给的公式，不做调整。本工具是该约定的独立实现，未运行任何 Office 组件。

## 6. 逐格绑定结果：哪些格还用旧基准，哪些确有新规则

### 6.1 S1（只改目标范围，公式原样复制）—— `E6:E15` 全部仍解析到旧基准列 B

| 目标格 | E 列真实日期 | 该格公式实例（模型展开） | 日期位实际指向(值) | 基准位实际指向(值) | 绝对上限 | 引用了目标格自身? | 实际值求值 | 分类 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E6 | 2026-04-08 | AND(D6>=B6,D6<=B6+90,D6<=H2) | D6 (2026-04-01) | B6 (2026-01-01) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E7 | 2026-04-12 | AND(D7>=B7,D7<=B7+90,D7<=H2) | D7 (2026-04-05) | B7 (2026-01-05) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E8 | 2026-04-18 | AND(D8>=B8,D8<=B8+90,D8<=H2) | D8 (2026-04-10) | B8 (2026-01-10) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E9 | 2026-04-22 | AND(D9>=B9,D9<=B9+90,D9<=H2) | D9 (2026-04-15) | B9 (2026-01-15) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E10 | 2026-04-28 | AND(D10>=B10,D10<=B10+90,D10<=H2) | D10 (2026-04-20) | B10 (2026-01-20) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E11 | 2026-05-08 | AND(D11>=B11,D11<=B11+90,D11<=H2) | D11 (2026-05-01) | B11 (2026-02-01) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E12 | 2026-05-12 | AND(D12>=B12,D12<=B12+90,D12<=H2) | D12 (2026-05-05) | B12 (2026-02-05) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E13 | 2026-05-18 | AND(D13>=B13,D13<=B13+90,D13<=H2) | D13 (2026-05-10) | B13 (2026-02-10) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E14 | 2026-05-22 | AND(D14>=B14,D14<=B14+90,D14<=H2) | D14 (2026-05-15) | B14 (2026-02-15) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |
| E15 | 2026-05-28 | AND(D15>=B15,D15<=B15+90,D15<=H2) | D15 (2026-05-20) | B15 (2026-02-20) | H2 | **否** | True | ⚠ 仍绑旧基准（公式帧未重锚） |

名单：**仍用旧基准的格 = E6, E7, E8, E9, E10, E11, E12, E13, E14, E15**（基准引用逐格为 `B6,B7,…,B15`，即 B 列“旧周期起点”）。同时日期位逐格落到 `D6:D15`（S1 表中 D 列恰是“新周期起点”日期），即规则拿新基准日期去对旧基准窗口；真实填报格 `E6:E15` 没有一个被该自定义规则引用（`target_self_bound` 全为否）。样本数据下实例求值仍多为 `True`（新旧基准刻意相差约 90 天、边界相接），所以界面不会报错——这正是字面检查与人工肉眼都容易漏掉的静默错位。

### 6.2 S2（明确改变起始基准）—— `E6:E15` 全部绑定 D 列新基准

| 目标格 | E 列真实日期 | 该格公式实例（模型展开） | 日期位指向(值) | 基准位指向(值) | 绝对上限 | 引用目标自身? | 实际值求值 | 分类 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E6 | 2026-04-08 | AND(E6>=D6,E6<=D6+90,E6<=H2) | E6 (2026-04-08) | D6 (2026-04-01) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E7 | 2026-04-12 | AND(E7>=D7,E7<=D7+90,E7<=H2) | E7 (2026-04-12) | D7 (2026-04-05) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E8 | 2026-04-18 | AND(E8>=D8,E8<=D8+90,E8<=H2) | E8 (2026-04-18) | D8 (2026-04-10) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E9 | 2026-04-22 | AND(E9>=D9,E9<=D9+90,E9<=H2) | E9 (2026-04-22) | D9 (2026-04-15) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E10 | 2026-04-28 | AND(E10>=D10,E10<=D10+90,E10<=H2) | E10 (2026-04-28) | D10 (2026-04-20) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E11 | 2026-05-08 | AND(E11>=D11,E11<=D11+90,E11<=H2) | E11 (2026-05-08) | D11 (2026-05-01) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E12 | 2026-05-12 | AND(E12>=D12,E12<=D12+90,E12<=H2) | E12 (2026-05-12) | D12 (2026-05-05) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E13 | 2026-05-18 | AND(E13>=D13,E13<=D13+90,E13<=H2) | E13 (2026-05-18) | D13 (2026-05-10) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E14 | 2026-05-22 | AND(E14>=D14,E14<=D14+90,E14<=H2) | E14 (2026-05-22) | D14 (2026-05-15) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |
| E15 | 2026-05-28 | AND(E15>=D15,E15<=D15+90,E15<=H2) | E15 (2026-05-28) | D15 (2026-05-20) | H2 | 是 | True | ✔ 确有新规则（绑定 D 列新基准） |

名单：**确有新规则的格 = E6, E7, E8, E9, E10, E11, E12, E13, E14, E15**。公式 `AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)` 中：`E6` 全相对 → 逐格自引用 `E6:E15`；`$D6` 为列绝对、行相对的混合锚 → 列锁 D、行平移为 `D6:D15`（每个区域用自己的新周期起点）；`$H$2` 全绝对 → 10 格恒定指向全局硬上限。10 个样本日期全部满足新窗口，求值为 `True`。

### 6.3 母版 M 对照（原始正确帧）

| 目标格 | D 列日期 | 公式实例 | 日期位(值) | 基准位(值) | 绝对上限 | 求值 | 分类 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D6 | 2026-01-08 | AND(D6>=B6,D6<=B6+90,D6<=H2) | D6 (2026-01-08) | B6 (2026-01-01) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D7 | 2026-01-12 | AND(D7>=B7,D7<=B7+90,D7<=H2) | D7 (2026-01-12) | B7 (2026-01-05) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D8 | 2026-01-17 | AND(D8>=B8,D8<=B8+90,D8<=H2) | D8 (2026-01-17) | B8 (2026-01-10) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D9 | 2026-01-22 | AND(D9>=B9,D9<=B9+90,D9<=H2) | D9 (2026-01-22) | B9 (2026-01-15) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D10 | 2026-01-27 | AND(D10>=B10,D10<=B10+90,D10<=H2) | D10 (2026-01-27) | B10 (2026-01-20) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D11 | 2026-02-08 | AND(D11>=B11,D11<=B11+90,D11<=H2) | D11 (2026-02-08) | B11 (2026-02-01) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D12 | 2026-02-12 | AND(D12>=B12,D12<=B12+90,D12<=H2) | D12 (2026-02-12) | B12 (2026-02-05) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D13 | 2026-02-17 | AND(D13>=B13,D13<=B13+90,D13<=H2) | D13 (2026-02-17) | B13 (2026-02-10) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D14 | 2026-02-22 | AND(D14>=B14,D14<=B14+90,D14<=H2) | D14 (2026-02-22) | B14 (2026-02-15) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |
| D15 | 2026-02-27 | AND(D15>=B15,D15<=B15+90,D15<=H2) | D15 (2026-02-27) | B15 (2026-02-20) | H2 | True | ✔ 母版原始绑定（B 列自身基准） |

## 7. 正常固定上下界与两个部分相交规则

**正常固定界 `DV-FIXED-YEAR`**：`type=date operator=between`，常量界 `46023=2026-01-01`、`46387=2026-12-31`；主范围覆盖主填报区（M:`D6:D15`；S1/S2:`E6:E15`），并用 `other_cells` 追加附加区（M:`D33:D35`；S1/S2:`E33:E35`），XML sqref 为两个空格分隔区域。该规则不引用任何基准列，复制时字面与坐标语义都稳定。

| 工作表 | 规则 A | 规则 B | 相交关系 | 交集格数 | 共同覆盖格 | A 独占 | B 独占 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M_母版 | DV-CYCLE (D6:D15) | DV-FIXED (D6:D15 D33:D35) | contained_a_in_b | 10 | D6, D7, D8, D9, D10, D11, D12, D13, D14, D15 | — | 3格独占: D33, D34, D35 |
| M_母版 | DV-CYCLE (D6:D15) | DV-X1 (D20:D26) | disjoint | 0 | — | 10格独占: D6, D7, D8, D9, D10, D11, D12, D13, D14, D15 | 7格独占: D20, D21, D22, D23, D24, D25, D26 |
| M_母版 | DV-CYCLE (D6:D15) | DV-X2 (D24:D30) | disjoint | 0 | — | 10格独占: D6, D7, D8, D9, D10, D11, D12, D13, D14, D15 | 7格独占: D24, D25, D26, D27, D28, D29, D30 |
| M_母版 | DV-FIXED (D6:D15 D33:D35) | DV-X1 (D20:D26) | disjoint | 0 | — | 13格独占: D6, D7, D8, D9, D10, D11, D12, D13, D14, D15, D33, D34, D35 | 7格独占: D20, D21, D22, D23, D24, D25, D26 |
| M_母版 | DV-FIXED (D6:D15 D33:D35) | DV-X2 (D24:D30) | disjoint | 0 | — | 13格独占: D6, D7, D8, D9, D10, D11, D12, D13, D14, D15, D33, D34, D35 | 7格独占: D24, D25, D26, D27, D28, D29, D30 |
| M_母版 | DV-X1 (D20:D26) | DV-X2 (D24:D30) | partial_intersection | 3 | D24, D25, D26 | 4格独占: D20, D21, D22, D23 | 4格独占: D27, D28, D29, D30 |
| S1_范围仅改目标 | DV-CYCLE (E6:E15) | DV-FIXED (E6:E15 E33:E35) | contained_a_in_b | 10 | E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | — | 3格独占: E33, E34, E35 |
| S1_范围仅改目标 | DV-CYCLE (E6:E15) | DV-X1 (E20:E26) | disjoint | 0 | — | 10格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | 7格独占: E20, E21, E22, E23, E24, E25, E26 |
| S1_范围仅改目标 | DV-CYCLE (E6:E15) | DV-X2 (E24:E30) | disjoint | 0 | — | 10格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | 7格独占: E24, E25, E26, E27, E28, E29, E30 |
| S1_范围仅改目标 | DV-FIXED (E6:E15 E33:E35) | DV-X1 (E20:E26) | disjoint | 0 | — | 13格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E33, E34, E35 | 7格独占: E20, E21, E22, E23, E24, E25, E26 |
| S1_范围仅改目标 | DV-FIXED (E6:E15 E33:E35) | DV-X2 (E24:E30) | disjoint | 0 | — | 13格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E33, E34, E35 | 7格独占: E24, E25, E26, E27, E28, E29, E30 |
| S1_范围仅改目标 | DV-X1 (E20:E26) | DV-X2 (E24:E30) | partial_intersection | 3 | E24, E25, E26 | 4格独占: E20, E21, E22, E23 | 4格独占: E27, E28, E29, E30 |
| S2_改起始基准 | DV-CYCLE (E6:E15) | DV-FIXED (E6:E15 E33:E35) | contained_a_in_b | 10 | E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | — | 3格独占: E33, E34, E35 |
| S2_改起始基准 | DV-CYCLE (E6:E15) | DV-X1 (E20:E26) | disjoint | 0 | — | 10格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | 7格独占: E20, E21, E22, E23, E24, E25, E26 |
| S2_改起始基准 | DV-CYCLE (E6:E15) | DV-X2 (E24:E30) | disjoint | 0 | — | 10格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 | 7格独占: E24, E25, E26, E27, E28, E29, E30 |
| S2_改起始基准 | DV-FIXED (E6:E15 E33:E35) | DV-X1 (E20:E26) | disjoint | 0 | — | 13格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E33, E34, E35 | 7格独占: E20, E21, E22, E23, E24, E25, E26 |
| S2_改起始基准 | DV-FIXED (E6:E15 E33:E35) | DV-X2 (E24:E30) | disjoint | 0 | — | 13格独占: E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E33, E34, E35 | 7格独占: E24, E25, E26, E27, E28, E29, E30 |
| S2_改起始基准 | DV-X1 (E20:E26) | DV-X2 (E24:E30) | partial_intersection | 3 | E24, E25, E26 | 4格独占: E20, E21, E22, E23 | 4格独占: E27, E28, E29, E30 |

两个部分相交规则的窗口与样本复核（S1/S2 同构；M 为 D 列镜像）：

| 工作表 | 规则 | 目标格 | 目标序列号 | 下界 serial | 上界 serial | 对样本值复核 |
| --- | --- | --- | --- | --- | --- | --- |
| S1_范围仅改目标 | DV-X1 | E20 | 46032 | 46037 | 46203 | 不通过 |
| S1_范围仅改目标 | DV-X1 | E21 | 46047 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X1 | E22 | 46068 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X1 | E23 | 46091 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X1 | E24 | 46106 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X1 | E25 | 46122 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X1 | E26 | 46137 | 46037 | 46203 | 通过 |
| S1_范围仅改目标 | DV-X2 | E24 | 46106 | 46113 | 46295 | 不通过 |
| S1_范围仅改目标 | DV-X2 | E25 | 46122 | 46113 | 46295 | 通过 |
| S1_范围仅改目标 | DV-X2 | E26 | 46137 | 46113 | 46295 | 通过 |
| S1_范围仅改目标 | DV-X2 | E27 | 46157 | 46113 | 46295 | 通过 |
| S1_范围仅改目标 | DV-X2 | E28 | 46183 | 46113 | 46295 | 通过 |
| S1_范围仅改目标 | DV-X2 | E29 | 46204 | 46113 | 46295 | 通过 |
| S1_范围仅改目标 | DV-X2 | E30 | 46254 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X1 | E20 | 46032 | 46037 | 46203 | 不通过 |
| S2_改起始基准 | DV-X1 | E21 | 46047 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X1 | E22 | 46068 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X1 | E23 | 46091 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X1 | E24 | 46106 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X1 | E25 | 46122 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X1 | E26 | 46137 | 46037 | 46203 | 通过 |
| S2_改起始基准 | DV-X2 | E24 | 46106 | 46113 | 46295 | 不通过 |
| S2_改起始基准 | DV-X2 | E25 | 46122 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X2 | E26 | 46137 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X2 | E27 | 46157 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X2 | E28 | 46183 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X2 | E29 | 46204 | 46113 | 46295 | 通过 |
| S2_改起始基准 | DV-X2 | E30 | 46254 | 46113 | 46295 | 通过 |

相交区 `E24:E26` 同时落在 `DV-X1`（窗 2026-01-15..2026-06-30，warning）与 `DV-X2`（窗 2026-04-01..2026-09-30，information）内：`E24=2026-03-25` 落在 A 窗但早于 B 窗下界（X2 会以 information 提示）；`E25=2026-04-10`、`E26=2026-04-25` 两窗均满足。`E20:E23` 仅受 X1 约束（其中 `E20=2026-01-10` 早于 A 下界），`E27:E30` 仅受 X2 约束。解包诊断会把每条规则覆盖到的每个格与全部相交坐标列出，避免发布时只看单条 sqref。

## 8. 模板调整触及的单元格（变更影响清单）

### CHANGE-A-RANGE-ONLY — 只改目标范围（复制公式未重锚）

| 项目 | 内容 |
| --- | --- |
| 来源/目标表 | M_母版 → S1_范围仅改目标（规则 DV-CYCLE） |
| sqref 变化 | `D6:D15` → `E6:E15` |
| 公式字面变化 | 无（逐字符相同） |
| 移出周期规则范围的格 | D6, D7, D8, D9, D10, D11, D12, D13, D14, D15 |
| 移入周期规则范围的格 | E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 |
| 逐格绑定影响 | 公式字面 0 字符变化，但 sqref 帧原点随目标范围从 D6 移到 E6；10/10 个移入格（E6, E7, E8, E9, E10, E11, E12, E13, E14, E15）的基准引用仍解析到 B 列旧基准，日期位解析到 D 列；这些格均未自引用 E 列输入。 |

### CHANGE-B-BASELINE-SHIFT — 明确改变起始基准（公式与帧同步重锚）

| 项目 | 内容 |
| --- | --- |
| 来源/目标表 | M_母版 → S2_改起始基准（规则 DV-CYCLE） |
| sqref 变化 | `D6:D15` → `E6:E15` |
| 公式字面变化 | 有：`AND(D6>=B6,D6<=B6+90,D6<=$H$2)` → `AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)` |
| 移出周期规则范围的格 | D6, D7, D8, D9, D10, D11, D12, D13, D14, D15 |
| 移入周期规则范围的格 | E6, E7, E8, E9, E10, E11, E12, E13, E14, E15 |
| 逐格绑定影响 | 公式显式重锚为 E6>=$D6...；10/10 个格（E6, E7, E8, E9, E10, E11, E12, E13, E14, E15）逐格绑定 D 列新基准，日期位自引用；$H$2 绝对锚保持不变。 |

此外，复制变体时四条规则的 sqref 列坐标整体从 D 平移到 E（FIXED 附加区 `D33:D35→E33:E35`，X1 `D20:D26→E20:E26`，X2 `D24:D30→E24:E30`）；常量界公式不含引用，语义不变，但规则挂载的真实单元格全部换列，需用第 7 节的覆盖/相交表逐格复核。

## 9. 字面工具 vs 坐标模型（门禁误判对照）

| 规则 | 表对 | 字面公式 | sqref A | sqref B | 字面差异 |
| --- | --- | --- | --- | --- | --- |
| DV-CYCLE | M_母版  ↔  S1_范围仅改目标 | 相同 | D6:D15 | E6:E15 | — |
| DV-CYCLE | M_母版  ↔  S2_改起始基准 | 不同 | D6:D15 | E6:E15 | formula1: AND(D6>=B6,D6<=B6+90,D6<=$H$2)→AND(E6>=$D6,E6<=$D6+90,E6<=$H$2) |
| DV-CYCLE | S1_范围仅改目标  ↔  S2_改起始基准 | 不同 | E6:E15 | E6:E15 | formula1: AND(D6>=B6,D6<=B6+90,D6<=$H$2)→AND(E6>=$D6,E6<=$D6+90,E6<=$H$2) |
| DV-FIXED | M_母版  ↔  S1_范围仅改目标 | 相同 | D6:D15 D33:D35 | E6:E15 E33:E35 | — |
| DV-FIXED | M_母版  ↔  S2_改起始基准 | 相同 | D6:D15 D33:D35 | E6:E15 E33:E35 | — |
| DV-FIXED | S1_范围仅改目标  ↔  S2_改起始基准 | 相同 | E6:E15 E33:E35 | E6:E15 E33:E35 | — |
| DV-X1 | M_母版  ↔  S1_范围仅改目标 | 相同 | D20:D26 | E20:E26 | — |
| DV-X1 | M_母版  ↔  S2_改起始基准 | 相同 | D20:D26 | E20:E26 | — |
| DV-X1 | S1_范围仅改目标  ↔  S2_改起始基准 | 相同 | E20:E26 | E20:E26 | — |
| DV-X2 | M_母版  ↔  S1_范围仅改目标 | 相同 | D24:D30 | E24:E30 | — |
| DV-X2 | M_母版  ↔  S2_改起始基准 | 相同 | D24:D30 | E24:E30 | — |
| DV-X2 | S1_范围仅改目标  ↔  S2_改起始基准 | 相同 | E24:E30 | E24:E30 | — |

字面工具的头条裁决原文：**FORMULA_LITERAL_IDENTICAL：公式字面完全相同 → 字面工具判定“规则结果一样”，门禁放行**。

它的盲区是：把公式当成无坐标的字符串指纹，既不展开 `sqref`，也不做相对引用平移，更不检测公式帧与区域左上角是否一致。因此它对 CHANGE-A 给出“结果一样”的放行，而坐标模型在真实坐标上指出全部 10 个目标格的基准仍指向旧列。建议发布门禁在字面指纹之外增加三条坐标检查（本报告工具已实现）：

1. **帧一致性**：自定义 DV 公式中首个相对格引用坐标应等于 sqref 左上角，否则报 `frame_mismatch`；
2. **逐格绑定 diff**：对复制前后同 ID 规则展开逐格实例，比较每个目标格解析出的引用坐标与基准列；
3. **覆盖与相交清单**：列出每条规则实际覆盖格、多规则相交格与多区域 sqref，人工/自动复核冲突窗口。

## 10. 可重验探针（向真实坐标注入越界日期）

`diagnose.py` 用独立求值器对代表格注入两个假设填报日期（`2026-01-15` 早于新周期起点、`2026-10-15` 越上界），分别回放“S1 复制字面规则”与“S1 应有的重锚规则”，结果见 `dv_forensics/out/probe_results.json`。摘要：

| 表 | 目标 | 注入日期 | 意图 | S1 现存字面实例 | 现存规则反应 | 重锚后实例 | 重锚规则反应 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S1_范围仅改目标 | E6 | 2026-01-15 | 早于新周期起点(越下界) | AND(D6>=B6,D6<=B6+90,D6<=H2) | **不拦截(静默放行)** | AND(E6>=D6,E6<=D6+90,E6<=H2) | 拦截 |
| S1_范围仅改目标 | E6 | 2026-10-15 | 晚于年度硬界/周期窗(越上界) | AND(D6>=B6,D6<=B6+90,D6<=H2) | **不拦截(静默放行)** | AND(E6>=D6,E6<=D6+90,E6<=H2) | 拦截 |

| 工作表 | 探针数 | 现存规则对注入目标无感 | 现存规则拦截数 | 重锚规则拦截数 |
| --- | --- | --- | --- | --- |
| M_母版 | 6 | 0 | 5 | 5 |
| S1_范围仅改目标 | 6 | 6 | 0 | 6 |
| S2_改起始基准 | 6 | 0 | 6 | 6 |

CHANGE-A 的 S1 共 6 个探针（E6/E10/E15 × 两个越界日期）：现存复制字面规则因实例不引用 `E` 列目标，**6 个全部静默放行（拦截 0）**；同一批探针交给 S2 式重锚公式后 **6 个全部拦截**。母版行中唯一“重锚也不拦截”的探针是 `M_母版 D6` 注入 `2026-01-15`——该日期本就落在母版旧窗口 `B6=2026-01-01` 起 90 天（至 2026-04-01）之内，放行是正确行为；这反衬出 S1 的问题不是界太宽，而是规则挂错了坐标帧。

## 11. 产物与复现

```bash
# 一键重建 + 全量诊断（仅需 Python 标准库；生成器使用仓库内 XlsxWriter 3.3.5）
bash dv_forensics/run_diagnostic.sh

# 或分步：
python3 dv_forensics/build_lab.py          # 生成 out/fin_dv_lab.xlsx 与 build_manifest.json
python3 dv_forensics/diagnose.py           # 解包→逐格模型→CSV/JSON→本报告
python3 dv_forensics/literal_gate.py       # 单独运行“只看字面”的门禁
```

产物索引（均在 `dv_forensics/out/`）：

- `fin_dv_lab.xlsx` — 合成工作簿（3 表 12 条 DV 规则）
- `build_manifest.json` — 生成器清单：实际规则/公式/范围/变更与触及单元格
- `unpacked/` — 完整解包目录（`xl/worksheets/sheet1..3.xml` 等原始 XML）
- `evidence/*.dataValidations.xml` — 每个工作表 `<dataValidations>` 原始块逐字副本
- `dv_rules.json` — 解包得到的全部规则属性、公式与原始 XML
- `analysis.json` — 逐格实例、绑定、覆盖、相交、分类、探针的完整模型结果
- `cell_bindings.csv` — 逐格×逐引用长表（源 token、锚定标志、平移量、解析坐标、值）
- `rule_targets.csv` — 每条规则在每个目标格上的实例公式与独立求值结果
- `intersections.csv` — 同表规则两两相交/包含/独占坐标
- `literal_verdict.json` — 字面门禁完整裁决（朴素工具输出）
- `probe_results.json` — 越界日期重验探针回放
- `template_impact.json` — 两次模板调整触及单元格的结构化清单
- `DIAGNOSTIC_REPORT.md` — 本报告

## 12. 边界与声明

- 全程仅用 `zipfile` + `xml.etree` 解包检查与自研引用/求值模型；未使用 openpyxl、LibreOffice、Excel 或任何 GUI 自动化。
- 逐格语义采用 OOXML 通用的“sqref 左上角帧 + 相对平移 + `$` 锚定”模型；本实验的关键结论（S1 公式帧与 sqref 原点不一致）是 XML 结构事实，不依赖具体办公软件的求值差异。
- 迷你求值器只覆盖本实验公式子集；布尔结论用于探针佐证，规则有效性的权威依据是第 4–6 节的规则与坐标绑定表。
- 所有区域、日期、人员均为合成数据；本工具包可直接套用到真实模板：把 `diagnose.py` 的 `--xlsx` 指向任意含数据验证的工作簿即可得到规则/相交/字面对照；周期基准角色分类可通过 `build_manifest` 同款清单或扩展角色映射接入。
