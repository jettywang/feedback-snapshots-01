# 区域/来源遮蔽的组合导出契约 — 验收样例

本目录对应任务 `FB-20261202-WORK-58263` 的端到端验收：把 PDF 的结构化提取
交给外部检查时，只放行**公告文字**与**页结构**；在 pdfplumber 的共享导出中按
来源限制全局 `metadata` 与页级 `annotations` 字段，同时按输出格式限制实际列、
保留页码与可定位诊断；没有明示注记资料时，处理结果仍可查询。

## 文件

- `synthetic_pdf.py` — 仅用标准库生成合成 PDF（CJK 使用内置
  `STSong-Light` / `UniGB-UCS2-H`，pdfminer 可直接解码）。
  - `announcement-a.pdf`：公告正文两页；占位作者 `占位作者·甲（Placeholder Author A）`；
    每页一条私有文本注记（含 `PRIVATE-NOTE-A-77/88` 标记）。
  - `announcement-b.pdf`：与 A **可见文字和布局完全相同**；占位作者改为
    `占位作者·乙（Placeholder Author B）`；私有注记改为 B 系列
    （`PRIVATE-NOTE-B-77/88`）。
  - `announcement-clean.pdf`：同样的公告文字，**无任何注记**。
- `acceptance_check.py` — 一键验收脚本：重建夹具 → 跑导出矩阵 → 逐项比对 →
  写 `out/comparison-result.json`，全部通过时退出码为 0。
- `fixtures/` — 已生成的三份合成 PDF（脚本每次运行会重建）。
- `out/` — 最近一次运行的全部导出、处理报告与 `comparison-result.json`。

## 复现

在仓库根目录使用项目虚拟环境：

```sh
.venv/bin/python examples/export_contract/acceptance_check.py
```

只跑单元测试（含同一夹具的契约断言与 CLI 路由）：

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_export_contract.py
```

手动复现三种导出（A 文档示例；B 文档同理）：

```sh
pdfplumber examples/export_contract/fixtures/announcement-a.pdf \
  --profile public --format csv \
  --out examples/export_contract/out/manual-a.public.csv \
  --report examples/export_contract/out/manual-a.public.csv.report.json

pdfplumber examples/export_contract/fixtures/announcement-a.pdf \
  --profile public --format json \
  --out examples/export_contract/out/manual-a.public.json \
  --report examples/export_contract/out/manual-a.public.json.report.json

pdfplumber examples/export_contract/fixtures/announcement-a.pdf \
  --profile internal --format json \
  --out examples/export_contract/out/manual-a.internal.json \
  --report examples/export_contract/out/manual-a.internal.json.report.json
```

也可以直接用 API：

```python
import pdfplumber
from pdfplumber.export import load_processing_report

with pdfplumber.open("examples/export_contract/fixtures/announcement-a.pdf") as pdf:
    public_csv = pdf.shared_export(profile="public", fmt="csv")
    public_json = pdf.shared_export(profile="public", fmt="json")
    internal_json = pdf.shared_export(profile="internal", fmt="json")

report = load_processing_report(
    "examples/export_contract/out/announcement-clean.public.json.report.json"
)
assert report["sources"]["annotations"]["result"] == "no_annotation_material"
```

## 验收结论（最近一次运行：29/29 检查通过）

- 两种公开导出（`*.public.csv` 与 `*.public.json`）在 A/B 之间**逐字节一致**；
  CSV 表头固定为 `page_number,width,height,rotation,text`，页码 `1,2` 保留。
- 四份公开产物（A/B × CSV/JSON）均扫描不到占位作者与私有注记字符串；公开
  JSON 不含 `metadata` / `annotations` 段，仅携带不含私密值的诊断摘要。
- 公开运行的处理报告只保留来源决策与**可定位条目**
  （`page_number`、`annot_index`、`subtype`），不含注记正文。
- 一种内部导出（`*.internal.json`）中 A/B 的递归差异路径恰好为：
  - `metadata.Author`
  - `pages[0].annotations[0].title` / `.contents`
  - `pages[1].annotations[0].title` / `.contents`

  与种植的“改动占位作者 + 私有注记”选择逐项吻合；内部导出各自包含本方私密
  来源、不含对方私密字符串。
- 无注记的 `announcement-clean.pdf` 的报告显式记录
  `annotations.present=false`、`count=0`、`result="no_annotation_material"`，
  并可通过 `pdfplumber.export.load_processing_report` 查询。
- 不带 `--profile` 的原有 `pdfplumber` 导出路径与全部既有测试保持不变。

完整机读结果见 `out/comparison-result.json`；契约字段与 API 说明见
[`../../docs/export-contract.md`](../../docs/export-contract.md)。
