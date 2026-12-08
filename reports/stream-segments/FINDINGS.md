# 流分段不变性 · 差异分诊与修复记录

- 离线检查命令：`./.venv/bin/python scripts/check_stream_segments.py`
- 最新覆盖记录（修复后，504/504 通过）：`reports/stream-segments/coverage.md`、`reports/stream-segments/coverage.json`
- 首次失败基线（解析器未改动，git HEAD `fdf94d2`）：`reports/stream-segments-initial/coverage.md`
- 分诊包根目录：`reports/stream-segments-initial/findings/`（86 个差异组合各一包，其中 12 个代表类别带 `minimal/` 最小化复现）

## 结论

确定性矩阵对同一批正常 HTML 样例改变流按段返回的位置，在基线 `tinyhtml5` 上发现 **2 类共 86 个组合**的实际树/值差异（504 组合中 418 通过、86 差异、0 异常）。两类根因都在 `tinyhtml5/inputstream.py` 的跨段边界处理，与“安全预览接收文件流”的分段场景直接相关。已做最小根因修复并把最小合法复现固化为 pytest 回归；修复后交付命令 504/504、退出码 0，仓库全量测试 10085 passed / 405 xfailed（基线为 10077 passed / 405 xfailed，差值即新增 8 个测试）。

## 矩阵与口径

- 5 个小规模合法 HTML 样例：`paragraphs`（段落/内联）、`figure-caption`（figure/figcaption/img）、`table-grid`（caption/thead/tbody/tr/th/td[colspan]）、`combined-review`（三者综合）、`emoji-nonbmp`（含 U+1F600，仅 UTF 系来源）。
- 两种换行：`lf`（`\n`）与 `crlf`（由同一 LF 模板确定性派生为 `\r\n`）；所有样例含非 ASCII（中文、`café`、中文标点/破折号、emoji）。
- 6 个编码来源按仓库 `tests/test_encoding.py` 的约定独立检查：`unicode`（str）、`utf8-meta`（`<meta charset>`）、`utf8-bom`、`gbk-meta`、`gbk-transport`（`transport_encoding`）、`utf16-bom`；GBK 来源只跑 4 个 GBK 可编码样例。
- 9 个固定切分策略：`whole`、`unit`（每码位/每字节一段）、`fixed-2/3/5/7/13`、`crlf-pair`（CR 与 LF 之间下刀）、`anchor`（`< > CR LF` 及非 ASCII 单位之后下刀）。切分点是绝对结束偏移，纯函数生成、可复跑；完整 cuts 与 SHA-256 入 `coverage.json`/分诊包 `boundaries.json`。
- 两层评估：完整 `ElementTree` 规范化树（命名空间标签+排序属性+text/tail）严格比对；审阅值视图抽取段落文本、`figcaption` 标题、`figure` 子结构、标题与表格 caption/行/单元格文本及 `colspan/rowspan`。参照为同一载荷整段解析的非流式结果，配置与编码参数完全一致。

## F1 · CRLF 的 CR 被单独成段时换行重复（26 组合）

**机制**：`HTMLUnicodeInputStream.read_chunk()` 原本只在 `len(data) > 1` 时把段尾 CR（或高代理项）缓存到下一段合并。当流返回的某一段恰好只有一个 `\r`（`unit` 策略下每个码位一段；`anchor` 策略在 `>` 等边界后也会切出孤立 CR 段）时，该守卫跳过缓冲，`data.replace("\r", "\n")` 立即把 CR 计为一个换行，下一段的 `\n` 再计一个，`\r\n` 被看成两个换行。文本源（`unicode`）与 GBK 字节源（GBK 解码后逐字符送块）都会触发；UTF-8 字节源的解码层会吸收小字节读，故未表现。

**最短合法输入与边界**（已固化为 `tests/test_stream_segments.py::test_crlf_pair_split_with_lone_cr_segment_is_invariant`）：

- 输入：`<p>\r\n</p>`（9 个码位，合法 HTML 段落）
- 分段边界：`[1, 2, 3, 4, 5, 6, 7, 8, 9]`，即每码位一段；第 4 段为孤立 `\r`（偏移 3→4），第 5 段为 `\n`。
- 非流式参照：`parse("<p>\r\n</p>")` 得 `p.text == '\n'`（CRLF 归一为单个 LF）。
- 基线分段结果：`p.text == '\n\n'`（段落审阅值多一个换行；标题/图题/表格单元格同理，首处分歧见各包 `DIFF.md`）。
- 最小化器找到的机器最短触发载荷为 `'>\r\n'`、cuts `[1,2,3]`：裸 `\r\n` 会被 initial 插入阶段当空白忽略而不产生树差异，故需一个非空白前导字符。详见 `reports/stream-segments-initial/findings/paragraphs--crlf--unicode__unit/minimal/NOTES.md`。

**受影响组合**：`unicode` 的 crlf × `unit`/`anchor`（5 样例 ×2 策略 = 10）；`gbk-meta` 与 `gbk-transport` 的 crlf × `unit`/`anchor`（各 4 样例 ×2 策略 = 8+8）。代表包：`reports/stream-segments-initial/findings/paragraphs--crlf--unicode__unit/`、`.../paragraphs--crlf--gbk-transport__unit/`、`.../paragraphs--crlf--gbk-meta__anchor/`。

## F2 · 编码预扫描短读导致 BOM/meta 漏判与 UTF-16 定位错位（60 组合）

**机制**：`HTMLBinaryInputStream.detect_bom()` 用 `raw_stream.read(4)`、`detect_encoding_meta()` 用 `raw_stream.read(1024)` 读取预扫描头部，默认一次读满。分段文件源按固定小段返回时（`unit`/`fixed-2`/`anchor`），这些读调用只拿到 1–2 字节：

- UTF-8 BOM（`EF BB BF`）在 `unit`/`fixed-2`/`anchor` 下 `read(4)` 仅得 1–2 字节，BOM 漏检；meta 预扫描同样短读，编码回退 `windows-1252`，随后虽由 `<meta charset="utf-8">` 触发重解析，但 BOM 字节从未被消费，解码为 `U+FEFF` 进入正文并诱发早期 html/head/body 插入错位（树中 `body.text='ï»¿\n...'`、meta/title/p 被挂到 body 下）。
- UTF-16LE BOM（`FF FE`）在 `unit`/`anchor` 下 BOM 漏检 → 回退 `windows-1252`，中文与标记全部乱码；`fixed-2` 下 `read(4)` 恰得 2 字节 BOM，而原 `for seek in (3, 4, 2)` 用 `string[:3]` 命中 2 字节 BOM 后执行 `seek(3)`，跳过首个内容字节，造成 UTF-16 解码错位。

**最短合法种子**（均已固化为 pytest 回归）：

| repro_id | 输入（字节） | 边界 | 参照（非流式） | 基线分段 |
| --- | --- | --- | --- | --- |
| `utf8-bom-tiny-byte-segments` | `EF BB BF 3C 70 3E 3C 2F 70 3E`（BOM+`<p></p>`，10 字节） | `[1..10]` 每字节一段 | encoding `utf-8`，`body>p` 无文本、无 BOM 字符 | encoding `windows-1252`，`body.text='ï»¿'`，树结构错位 |
| `utf16-bom-tiny-byte-segments` | `FF FE` + `<p>中文</p>` 的 UTF-16LE（20 字节） | `[1..20]` | encoding `utf-16le`，`p.text='中文'` | encoding `windows-1252`，树为 `'ÿþ<p>-N‡e</p>'` 类乱码 |
| 机器最小 BOM 种子 | `EF BB BF`（3 字节）/ `FF FE`（2 字节） | `[1,2,3]` / `[1,2]` | 空文档、编码分别 `utf-8`/`utf-16le` | 编码回退 `windows-1252`，正文出现 BOM 解码字符 |

代表包：`reports/stream-segments-initial/findings/paragraphs--lf--utf8-bom__unit/`（含 `INPUT.bin`、`boundaries.json`、`reference.tree.txt`、`streamed.tree.txt`、`reference.review.json`、`streamed.review.json`、`DIFF.md`、`minimal/`）、`.../paragraphs--lf--utf16-bom__unit/`、`.../paragraphs--lf--utf16-bom__fixed-2/`、`.../paragraphs--lf--utf8-bom__fixed-2/`、`.../paragraphs--lf--utf8-bom__anchor/`。

**受影响组合**：`utf8-bom` 与 `utf16-bom` 各自的 `unit`/`fixed-2`/`anchor` × 5 样例 × 2 换行 = 30+30 = 60。

## 已应用的根因修复（`tinyhtml5/inputstream.py`）

1. `HTMLUnicodeInputStream.read_chunk()`：尾 CR/高代理项的跨段缓冲不再受 `len(data) > 1` 限制；改为循环读取，只要本次读非 EOF 就缓存段尾边界字符并取下一段合并，EOF 时冲刷已缓存字符；循环保证 `read_chunk()` 返回 `True` 时块非空（修复 F1，且消除单字符段导致 `character()` 索引空块的隐患）。
2. 新增模块级 `read_exactly(stream, size)`：对短读循环累积到 `size` 字节或 EOF；`detect_bom()` 与 `detect_encoding_meta()` 改用它（修复 F2）。BOM 匹配与 seek 长度逻辑保持不变，常规文件/BytesIO 路径行为不变。
3. `pyproject.toml` 仅为新增的两个检查/引擎文件添加 `E501`（CLI 另加 `T201`）的 per-file ruff 豁免；包代码与既有测试的 lint 规则不变。

## 维护者单独复核步骤

```sh
# 1) 阅读修复前覆盖矩阵与任一差异包（输入/边界/双参照树/审阅值）
#    reports/stream-segments-initial/coverage.md
#    reports/stream-segments-initial/findings/paragraphs--crlf--unicode__unit/

# 2) 临时还原解析器修复，原样复现基线：预期退出码 1、86 diff
git stash push -- tinyhtml5/inputstream.py
./.venv/bin/python scripts/check_stream_segments.py \
  --report-dir "$TMPDIR/stream-recheck" --no-minimize
git stash pop

# 3) 修复后针对单个用例/策略复核：预期 1/1 通过、退出码 0
./.venv/bin/python scripts/check_stream_segments.py \
  --only paragraphs--crlf--unicode --schedule unit \
  --report-dir "$TMPDIR/one-crlf"

# 4) 跑回归与全量测试、查看根因改动
./.venv/bin/python -m pytest tests/test_stream_segments.py -q -o addopts=
./.venv/bin/python -m pytest -q -o addopts=
git diff tinyhtml5/inputstream.py
```

第 2 步已在本工作区实测：stash 后命令输出 `pass=418 diff=86 error=0`、退出码 1；`git stash pop` 后修复文件与备份逐字节一致。

## 交付物清单

- `scripts/check_stream_segments.py`：唯一离线入口；运行矩阵、写覆盖记录、对差异自动写分诊包与最小化复现；支持 `--only`、`--schedule`、`--no-minimize`、`--json`、`--report-dir`。
- `tests/stream_segment_check.py`：样例批次、编码来源、固定策略、分段读取器、树/审阅值规范化与对比、ddmin 式最小化、最小种子校验。
- `tests/test_stream_segments.py`：全矩阵不变量闸门、F1/F2 三个最小合法种子断言、策略确定性、审阅抽取、交付命令端到端（8 个测试）。
- `reports/stream-segments/coverage.md` / `coverage.json`：修复后覆盖记录（56 单元 × 9 策略矩阵、编码实测、参照快照索引、种子状态）。
- `reports/stream-segments/review-baseline.json`：56 个单元的非流式段落/图题/表格值快照。
- `reports/stream-segments/legal-repros.json`：3 个最小合法种子在当前解析器下的边界与双树对比（全部一致）。
- `reports/stream-segments-initial/`：修复前首次运行的完整记录与 86 个分诊包（含 12 组 `minimal/`），供维护者独立复核原始差异。
