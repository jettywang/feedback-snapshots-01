# 合并单元格分级归属验收

审核表原稿用合并单元格标注分级（跨行 `w:vMerge`），同时存在仅用于排版的横向合并
（`w:gridSpan`）。经 mammoth 转换后只剩标准 HTML 表（`rowspan`/`colspan`），本目录提供
可离线复查的验收件，核对“分级归属”和“审批身份”在转换后如何对证。

## 产物

| 文件 | 用途 |
| --- | --- |
| `audit-review.docx` | 原始审核表：跨行分级标签、横向排版合并、可重复标题 |
| `word_document.xml` | 原稿 document.xml，每个 `w:tc` 带 `src tc: R*C*` 身份注释，审批身份回原稿核对 |
| `converted.html` | mammoth 转换出的实际标准 HTML 表 |
| `logical-index.html` | 逻辑网格索引：按实际落点 (r,c) 展开，标注归属锚点与保留/丢弃内容 |
| `acceptance-report.html` | 单文件短表 + 实际 HTML + 索引 + 独立坐标核对表，浏览器直接打开 |
| `coordinate_check.csv` | 两个独立坐标核对点（机器可读） |
| `build_acceptance.py` | 构建脚本（生成 docx、转换、建索引、出报告） |
| `acceptance_tests.py` | 可执行验收测试（9 条） |

## 重新生成与测试

```sh
PYTHONPATH=. .venv/bin/python acceptance/merged-table-grading/build_acceptance.py
PYTHONPATH=. .venv/bin/python -m pytest acceptance/merged-table-grading -v
```

## 索引如何计算跨行数据

复刻 `mammoth/docx/body_xml.py` 中 `calculate_row_spans` 的规则：

1. 每行从逻辑列号 0 开始扫描原稿 `w:tc`，列号增量是该格的 `gridSpan`（即 colspan），
   不是“第几个 tc”。因此横向合并会改变后续格的逻辑列号。
2. 遇到 `w:vMerge` 续行格时，在该逻辑列号上找到锚点格，锚点 `rowspan += 1`，
   续行格本身不产生 HTML 单元，其文字不保留。
3. 索引按单元**实际落在的逻辑位置 (r,c)** 核对；分级归属沿 vMerge 回溯到锚点 `src_id`。

## 两个独立坐标核对点

- **合并下游数据 `(r=2,c=0)`**：原稿 `R2C0` 是续行，实际落点在第 0 列，归属锚点 `R1C0`
  （A级）。HTML 只保留 `<td rowspan="3">A级</td>`，续行里的占位文字必须消失。
- **旁边普通格 `(r=3,c=1)`**：原稿 `R3C1` 与 `R1C1` 列位置相同，但 `src_id` 不同、身份独立，
  不因其同列而继承 A级；分级只能由第 0 列锚点回溯。HTML 为普通 `<td>整改回函</td>`。

## 边界规则

- 标题行 `w:tblHeader` 输出到 `<thead>`；两个标题文本都叫“项目”是允许的，列位置相同
  不直接等同于同一分类，身份以 `src_id` 为准。
- 横向 `gridSpan` 只产生 `colspan`，用于排版，不携带任何分级语义。
