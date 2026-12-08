# 流分段不变性检查 · 用例覆盖记录

## 执行信息

- 离线检查命令：`./.venv/bin/python scripts/check_stream_segments.py`
- 生成时间（UTC）：2026-12-08T00:39:37Z
- Python：3.12.11（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58640/workspace-002/.venv/bin/python`）
- tinyhtml5：2.1.0（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58640/workspace-002/tinyhtml5/__init__.py`）
- webencodings：0.6.1
- git HEAD：`fdf94d2255dc7c4dbe9c284be7821bd00816079e`
- 结果汇总：共 504 个组合；✓ 通过 504；✗ 差异 0；! 异常 0
- 结论：**全部组合一致**——改变流按段返回的位置，不改变实际树结构与审阅值。

## 不变量与评估层级

- 树结构：对 `xml.etree.ElementTree` 做确定性规范化（完整命名空间标签、排序属性、text/tail 全量比较）。
- 审阅值：抽取段落 `p` 文本、`figcaption` 图形标题、`figure` 子结构、标题与 `table` 的 caption/行列/单元格文本及 `colspan/rowspan`。
- 参照：每个 `(样例, 换行, 编码来源)` 用整段载荷经 `HTMLParser.parse` 得到非流式参照；所有分段运行使用同一解析器配置与编码参数。

## 样例批次（小规模合法语法）

| 样例 ID | 覆盖结构 | 说明 | GBK 来源 |
| --- | --- | --- | --- |
| `paragraphs` | paragraph, heading, inline | 段落批次（<p>/<strong>/<a>） | 适用 |
| `figure-caption` | figure, figcaption | 图形标题批次（<figure>/<figcaption>/<img>） | 适用 |
| `table-grid` | table, caption, grid | 表格批次（<table>/<caption>/<thead>/<tr>/<th>/<td colspan>） | 适用 |
| `combined-review` | paragraph, figure, table | 综合批次（段落+图题+表格） | 适用 |
| `emoji-nonbmp` | paragraph, figcaption, non-bmp | 非 BMP/UTF 专用批次（😀） | 不适用（含非 GBK 字符 😀） |

所有样例均含非 ASCII（中文、`café`、中文标点/破折号，emoji 批次含 U+1F600）；
换行变体由同一 LF 模板确定性派生：`lf` 为 `\n`，`crlf` 为 `\r\n`。

## 编码来源（按约定独立检查）

| 来源 ID | 约定 | 期望编码 | 参照实测 |
| --- | --- | --- | --- |
| `unicode` | 直接提供 str；解析器按 Unicode 流处理，切分单位为码位 | `utf-8` | `utf-8` |
| `utf8-meta` | UTF-8 字节，文档内 <meta charset="utf-8"> 声明，靠预扫描独立判定 | `utf-8` | `utf-8` |
| `utf8-bom` | UTF-8 字节带 EF BB BF BOM，BOM 优先级最高 | `utf-8` | `utf-8` |
| `gbk-meta` | GBK 字节，文档内 <meta charset="gbk"> 声明（非 UTF 编码来源独立检查） | `gbk` | `gbk` |
| `gbk-transport` | GBK 字节且无 charset meta，编码由传输层参数 transport_encoding 约定提供 | `gbk` | `gbk` |
| `utf16-bom` | UTF-16LE 字节带 FF FE BOM，覆盖双字节编码与 BOM 路径 | `utf-16le` | `utf-16le` |

## 固定切分策略（切分点固定、可复跑）

| 策略 ID | 规则 |
| --- | --- |
| `whole` | cuts=[n]，整段一次返回 |
| `unit` | cuts=1..n，最大化碎片 |
| `fixed-2` | 每 2 个码位/字节一个边界 |
| `fixed-3` | 每 3 个码位/字节一个边界 |
| `fixed-5` | 每 5 个码位/字节一个边界 |
| `fixed-7` | 每 7 个码位/字节一个边界 |
| `fixed-13` | 每 13 个码位/字节一个边界 |
| `crlf-pair` | 每个 \r\n 的 CR 与 LF 之间设边界 |
| `anchor` | 在 < > CR LF 及非 ASCII 单位之后设边界 |

切分点为每段结束的绝对偏移；文本来源单位为码位，字节来源单位为字节。
策略是纯函数，可用 `tests/stream_segment_check.py` 中的同一定义确定性重算；
`coverage.json` 记录每组合的边界数量、首批边界与 SHA-256；差异分诊包的 `boundaries.json` 含完整 cuts。

## 覆盖矩阵（单元格为该调度下的树/值一致性）

| 样例 | 换行 | 编码来源 | 编码一致 | `whole` | `unit` | `fixed-2` | `fixed-3` | `fixed-5` | `fixed-7` | `fixed-13` | `crlf-pair` | `anchor` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `paragraphs` | lf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | lf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | lf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | lf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | lf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | lf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `paragraphs` | crlf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | lf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `figure-caption` | crlf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | lf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `table-grid` | crlf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | lf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `gbk-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `gbk-transport` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `combined-review` | crlf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | lf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | lf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | lf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | lf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | crlf | `unicode` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | crlf | `utf8-meta` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | crlf | `utf8-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `emoji-nonbmp` | crlf | `utf16-bom` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

图例：✓ 树结构与审阅值均一致；✗ 存在差异（见 `findings/`）；! 解析异常；– 未运行。

## 非流式参照快照

每个 `(样例, 换行, 编码来源)` 的非流式审阅值快照写入 `review-baseline.json`。摘要：

| case_id | 编码 | 段落数 | 图题数 | 表格数 |
| --- | --- | --- | --- | --- |
| `paragraphs--lf--unicode` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--lf--utf8-meta` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--lf--utf8-bom` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--lf--gbk-meta` | `gbk` | 3 | 0 | 0 |
| `paragraphs--lf--gbk-transport` | `gbk` | 3 | 0 | 0 |
| `paragraphs--lf--utf16-bom` | `utf-16le` | 3 | 0 | 0 |
| `paragraphs--crlf--unicode` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--crlf--utf8-meta` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--crlf--utf8-bom` | `utf-8` | 3 | 0 | 0 |
| `paragraphs--crlf--gbk-meta` | `gbk` | 3 | 0 | 0 |
| `paragraphs--crlf--gbk-transport` | `gbk` | 3 | 0 | 0 |
| `paragraphs--crlf--utf16-bom` | `utf-16le` | 3 | 0 | 0 |
| `figure-caption--lf--unicode` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--lf--utf8-meta` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--lf--utf8-bom` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--lf--gbk-meta` | `gbk` | 0 | 2 | 0 |
| `figure-caption--lf--gbk-transport` | `gbk` | 0 | 2 | 0 |
| `figure-caption--lf--utf16-bom` | `utf-16le` | 0 | 2 | 0 |
| `figure-caption--crlf--unicode` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--crlf--utf8-meta` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--crlf--utf8-bom` | `utf-8` | 0 | 2 | 0 |
| `figure-caption--crlf--gbk-meta` | `gbk` | 0 | 2 | 0 |
| `figure-caption--crlf--gbk-transport` | `gbk` | 0 | 2 | 0 |
| `figure-caption--crlf--utf16-bom` | `utf-16le` | 0 | 2 | 0 |
| `table-grid--lf--unicode` | `utf-8` | 0 | 0 | 1 |
| `table-grid--lf--utf8-meta` | `utf-8` | 0 | 0 | 1 |
| `table-grid--lf--utf8-bom` | `utf-8` | 0 | 0 | 1 |
| `table-grid--lf--gbk-meta` | `gbk` | 0 | 0 | 1 |
| `table-grid--lf--gbk-transport` | `gbk` | 0 | 0 | 1 |
| `table-grid--lf--utf16-bom` | `utf-16le` | 0 | 0 | 1 |
| `table-grid--crlf--unicode` | `utf-8` | 0 | 0 | 1 |
| `table-grid--crlf--utf8-meta` | `utf-8` | 0 | 0 | 1 |
| `table-grid--crlf--utf8-bom` | `utf-8` | 0 | 0 | 1 |
| `table-grid--crlf--gbk-meta` | `gbk` | 0 | 0 | 1 |
| `table-grid--crlf--gbk-transport` | `gbk` | 0 | 0 | 1 |
| `table-grid--crlf--utf16-bom` | `utf-16le` | 0 | 0 | 1 |
| `combined-review--lf--unicode` | `utf-8` | 2 | 1 | 1 |
| `combined-review--lf--utf8-meta` | `utf-8` | 2 | 1 | 1 |
| `combined-review--lf--utf8-bom` | `utf-8` | 2 | 1 | 1 |
| `combined-review--lf--gbk-meta` | `gbk` | 2 | 1 | 1 |
| `combined-review--lf--gbk-transport` | `gbk` | 2 | 1 | 1 |
| `combined-review--lf--utf16-bom` | `utf-16le` | 2 | 1 | 1 |
| `combined-review--crlf--unicode` | `utf-8` | 2 | 1 | 1 |
| `combined-review--crlf--utf8-meta` | `utf-8` | 2 | 1 | 1 |
| `combined-review--crlf--utf8-bom` | `utf-8` | 2 | 1 | 1 |
| `combined-review--crlf--gbk-meta` | `gbk` | 2 | 1 | 1 |
| `combined-review--crlf--gbk-transport` | `gbk` | 2 | 1 | 1 |
| `combined-review--crlf--utf16-bom` | `utf-16le` | 2 | 1 | 1 |
| `emoji-nonbmp--lf--unicode` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--lf--utf8-meta` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--lf--utf8-bom` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--lf--utf16-bom` | `utf-16le` | 1 | 1 | 0 |
| `emoji-nonbmp--crlf--unicode` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--crlf--utf8-meta` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--crlf--utf8-bom` | `utf-8` | 1 | 1 | 0 |
| `emoji-nonbmp--crlf--utf16-bom` | `utf-16le` | 1 | 1 | 0 |

## 差异分诊与最短复现

本次运行未发现差异。维护者可用下列最小合法种子随时单独复核分段不变量：

| 差异 | 样例/换行/来源 | 调度 | 首个树分歧 | 分诊包 | 最小化 |
| --- | --- | --- | --- | --- | --- |

## 最小合法复现种子（维护者单独复核）

下列种子已固化为 `tests/test_stream_segments.py` 回归用例；`tree_equal` 反映当前被测解析器：

| repro_id | 输入 | 边界（绝对偏移） | 参照编码 | 分段编码 | 树一致 |
| --- | --- | --- | --- | --- | --- |
| `crlf-lone-cr-segment` | `'<p>\r\n</p>'` | `[1, 2, 3, 4, 5, 6, 7, 8, 9]` | `utf-8` | `utf-8` | ✓ |
| `utf8-bom-tiny-byte-segments` | `b'\xef\xbb\xbf<p></p>'` | `[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]` | `utf-8` | `utf-8` | ✓ |
| `utf16-bom-tiny-byte-segments` | `b'\xff\xfe<\x00p\x00>\x00-N\x87e<\x00/\x00p\x00>\x00'` | `[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]…` | `utf-16le` | `utf-16le` | ✓ |

## 单独复核方式

```sh
# 全量离线检查（生成 coverage.md / coverage.json / findings/）
./.venv/bin/python scripts/check_stream_segments.py

# 只复跑某个用例 + 某个切分策略（分诊包仍会写入 findings/）
./.venv/bin/python scripts/check_stream_segments.py \
  --only combined-review--crlf--unicode --schedule unit

# pytest 回归（同一矩阵 + 最小合法种子断言）
./.venv/bin/python -m pytest tests/test_stream_segments.py -q -o addopts=
```

> 修复前的首次失败基线与完整分诊包保存在 `reports/stream-segments-initial/`；
> 问题根因与修复说明见 `reports/stream-segments/FINDINGS.md`。
