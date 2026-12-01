# 取证复核最小诊断：pdfplumber 表格参数 × 旋转裁切页 × 边界来源

本目录是一个**最小、可重复、纯本地**的取证复核诊断，用来回答一个具体问题：

> 两组 pdfplumber 表格提取参数得到相同文本，但在裁过边的旋转页面上，
> 一组边界来自原件表格线（`lines` 策略），另一组只依据文字排列推导
> （`text` 策略）。复核报告如何逐格核对原字符与边界来源、如何把裁切
> 局部坐标映射回原页坐标、并标记现有对象无法证明的边线？

它不是 pdfplumber 库的改动，而是一套独立的诊断夹具 + 溯源脚本 + 报告。

## 一键运行

在仓库根目录（含 `.venv/`）执行：

```bash
./forensic_diag/run.sh
```

或分步：

```bash
.venv/bin/python forensic_diag/make_fixture.py     # 生成夹具 PDF + manifest
.venv/bin/python forensic_diag/diagnose.py          # 六运行诊断 + 报告/图/CSV
.venv/bin/python -m pytest forensic_diag/test_diagnostic.py -o addopts='' -q
```

依赖：`pdfplumber`（本仓库以可编辑安装提供 0.11.11 源码）、`pdfminer.six`、
`pypdfium2`、`Pillow`、`pytest`。夹具生成只用 Python 标准库；不需要联网。

## 产物

- `fixture/rotated_repeated_headers.pdf`：单页 `/Rotate 90`（原始 MediaBox
  `[0 0 612 792]`，显示 792×612 横向），14 条真实矢量表格线（6 竖 8 横），
  5 列 × 7 行；首列 `ROW-HDR-A/B/C` 各重复两次（重复行标题）；含标题与页脚。
- `fixture/rotated_repeated_headers_crop.pdf`：同一逻辑表区
  `R=(48,102,744,548)` 的**物理裁切页**（MediaBox `[0 0 446 696]`，
  `/Rotate 90`），其页内坐标加 `(48,102)` 回到完整页坐标。
- `fixture/manifest.json`：构造侧网格、期望字符串、画线清单、坐标映射
  （仅作意图锚点；诊断的所有事实都从 PDF 页对象重新推导）。
- `out/诊断报告.md`：中文复核报告（结论分类、坐标映射、逐格溯源、
  132 个无对象支撑边次清单）。
- `out/report.json`：全部结构化结果（每运行边审计、逐字符坐标、匹配记录、
  pdfplumber↔pypdfium2 双解析器核对）。
- `out/selected_cell_trace.csv`：11 个选定格 × 6 运行的字符串/字符/坐标/证据。
- `out/edge_provenance.csv`：选定格 4 边 × 6 运行的逐条匹配与文字聚类依据。
- `out/overlay_*.png`、`out/coordinate_map.png`：绿边=画线可证、红边=文字
  推断无对象、蓝框=权威逻辑格；`out/*_render.png` 为夹具渲染核对图。

## 诊断矩阵

| 视图 | 说明 |
|---|---|
| `full` | 完整旋转页 |
| `crop_mem` | `page.crop((48,102,744,548))` 内存裁切；`CroppedPage` 只过滤/裁剪对象，**坐标仍在原页框架** |
| `crop_file` | 独立物理裁切 PDF；页内局部坐标 + `(48,102)` 映射回原页 |

| 参数组 | 设置 | 边界来源 |
|---|---|---|
| `lines` | `{"vertical_strategy":"lines","horizontal_strategy":"lines"}` | `page.edges`（`page.lines`/`rects`/`curves`）原件画线 |
| `text` | `{"vertical_strategy":"text","horizontal_strategy":"text"}` | `words_to_edges_h/v` 的词位置聚类（文字上/下沿、x0/x1/中心对齐） |

## 本夹具上的关键结果（预期不变量，由测试锁定）

- `lines` 组在三视图都恢复精确 7×5、35 单元格，矩阵与 `manifest.cells`
  逐字相等；14 条最终边全部能匹配到页内画线（偏差 0pt）。
- `text` 组原始矩阵为 13×5（7 个内容行各夹带 1 个空行），但其 7 个非空行
  与 `lines` 组逐字相同——即“相同文本、不同边界来源”的受控复现。
- 11 个选定格 × 3 个 `text` 运行 × 4 边 = 132 边次全部无重合画线
  （容差 2pt），标记 `text_inferred`，并记录生成该边的词聚类依据。
- 裁切 PDF 的 14 条线平移后与完整页 14 条线 14/14 配对（≤1.5pt）；
  pypdfium2 路径/字符对象与 pdfplumber 中心线 14/14 一致；pdfium 对选定
  格的独立文本核对全部通过。

## 坐标约定

pdfplumber 逻辑坐标原点在显示页左上角、`top` 向下。对本夹具
`/Rotate 90` + 零原点 MediaBox，净映射为
`(x_logical, top_logical) = (raw_pdf_y, raw_pdf_x)`（pdfminer 旋转 CTM
`(0,-1,1,0,-y0,x1)` 与 pdfplumber y 翻转的合成结果，已用渲染像素与
pypdfium2 字符框双向验证）。

## 如何把这套方法用到真实复核

1. 用 `make_fixture.py` 的思路先固定一个带旋转/裁切/重复标题的样本；
   真实 PDF 直接让 `diagnose.py` 的分析函数接受任意路径即可（把
   `run_diagnostic(fixture_dir, out_dir)` 中的路径换成你的文件，并在
   `manifest` 中提供选定格与裁切框；或直接复用 `analyze_run`）。
2. 证据判定阈值在 `diagnose.EDGE_MATCH_TOL`（默认 2pt），可按扫描分辨率
   与画线粗细校准。
3. “无匹配画线”只在枚举到的 `lines/rects/curves` 与容差范围内成立；
   若边线可能是曲线、填充矩形、注释或扫描像素，需扩展对象枚举与渲染
   叠加核对（报告第 7 节 C 类限制已说明）。
