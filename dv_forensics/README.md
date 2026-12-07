# 数据验证复制变体 · 解包诊断工具包（dv_forensics）

针对一个具体陷阱的可重验实验室：财务报表每个区域按**自己的周期起点**校验填报日期；
模板生成器复制变体时，规则公式字面没变，但 `sqref` 目标范围换了列，相对引用的
逐格解析坐标随之错位——只比公式字面的发布工具会误判“结果一样”。

本包用仓库内 XlsxWriter 生成合成工作簿，再**只解包 ZIP/XML**（不依赖 Excel/
LibreOffice/openpyxl），用独立的逐格引用模型给出真实坐标级结论。

## 一键运行

```bash
bash dv_forensics/run_diagnostic.sh
```

分步：

```bash
python3 dv_forensics/build_lab.py        # 生成 out/fin_dv_lab.xlsx + build_manifest.json
python3 dv_forensics/diagnose.py --check # 解包/建模/出报告/自检（失败退出码 1）
python3 dv_forensics/literal_gate.py     # 朴素字面门禁，打印“相同/不同”裁决
```

## 实验设计

- `M_母版`（`xl/worksheets/sheet1.xml`）：原始模板。填报日期 `D6:D15`，逐行周期
  起点在 `B6:B15`；周期规则 `DV-CYCLE` 公式 `AND(D6>=B6,D6<=B6+90,D6<=$H$2)`，
  帧原点 = sqref 左上角 `D6`；`$H$2` 为全表绝对硬上限。
- `S1_范围仅改目标`（sheet2）：两张同日期外观合成表之一。日期仍为 10 个相同值、
  相同 `yyyy-mm-dd` 格式，位于 `E6:E15`；布局中 `D` 列是新周期起点、`B` 列是
  复制带来的旧基准。生成器**只把 sqref 改成 `E6:E15`，公式字面逐字符复制**
  （仍是 `AND(D6>=B6,...)`）。逐格模型判定 10/10 目标格仍解析到旧基准 `B6:B15`，
  日期位错指 `D6:D15`，真实输入格 `E6:E15` 不被该规则引用。
- `S2_改起始基准`（sheet3）：另一张同日期外观表。生成器**明确重锚起始基准**：
  公式改为 `AND(E6>=$D6,E6<=$D6+90,E6<=$H$2)`；模型判定 10/10 格自引用 `En`、
  基准逐格绑定新列 `$D6→D6:D15`。
- 每表另有：`DV-FIXED-YEAR` 正常固定上下界（日期序列号 `46023/46387`，
  `E6:E15` + 多区域 `E33:E35`，stop 弹窗）；`DV-X1`（`E20:E26`，
  2026-01-15..2026-06-30，warning）与 `DV-X2`（`E24:E30`，
  2026-04-01..2026-09-30，information）两条**部分相交**规则，交集 `E24:E26`。

## 关键产物（`out/`）

| 文件 | 内容 |
| --- | --- |
| `fin_dv_lab.xlsx` | XlsxWriter 生成的受检工作簿 |
| `build_manifest.json` | 生成器侧实际规则、公式、范围、变更与触及单元格 |
| `unpacked/`、`evidence/` | 完整解包目录与每表 `<dataValidations>` 原始 XML 副本 |
| `dv_rules.json` | 解包得到的 12 条规则：属性、公式、提示文案、原始 XML |
| `analysis.json` | 逐格实例、引用解析、覆盖、相交、分类、探针 |
| `cell_bindings.csv` | 逐格×逐引用长表（锚定标志/平移量/解析坐标/值） |
| `rule_targets.csv` | 每规则每目标格的实例公式与独立求值 |
| `intersections.csv` | 18 对规则的相交/包含/独占坐标 |
| `literal_verdict.json` | 朴素字面门禁裁决（M↔S1 误判 SAME 的证据） |
| `probe_results.json` | 注入越界日期的重验回放 |
| `template_impact.json` | 两次模板调整触及单元格清单 |
| `self_check.json` | `--check` 不变量自检结果 |
| `DIAGNOSTIC_REPORT.md` | 面向发布人员的完整诊断报告（中文） |

## 复用方法

`diagnose.py --xlsx /path/to/any.xlsx` 可对任意含数据验证的工作簿跑通用解包、
规则清单、逐格引用展开与相交分析；`literal_gate.py` 同理。周期基准的
“旧/新”角色分类依赖 `build_manifest.json` 中的 `ref_roles` 映射，真实模板可按
同样结构提供清单，或在 `dvlab/model.py` 中扩展角色识别。

## 边界

仅用 Python 标准库解包与自研模型，未使用任何办公软件；逐格语义采用 OOXML
通用的“sqref 左上角帧 + 相对平移 + `$` 锚定”约定。结论中的结构事实（公式帧与
sqref 原点不一致、引用解析坐标）可直接从 XML 与本包脚本复算。
