# 报告聚合页链接定位 · 安全验收

本目录是一组**纯本地、无外部服务、不打开应用**的端到端安全验收，覆盖“报告聚合页并排展示两个 Mammoth 输出时，同名章节目录仍回到各自报告”的场景。

## 验收场景

用标准库即时生成两个最小 `.docx` 夹具（不落二进制夹具、不需要 Word）：

- `report-alpha.docx` 与 `report-beta.docx` 都包含同名正文书签 `chapter-overview`，以及指向它的内部目录超链接 `w:hyperlink w:anchor="chapter-overview"`。
- `report-alpha.docx` 额外包含真实的 `word/comments.xml` 系统注释（两条），并在正文带 `w:commentReference`；转换时启用 `comment-reference => sup` 样式映射，Mammoth 才会生成 `#comment-<id>` 注释目标与 `#comment-ref-<id>` 回链引用。
- `report-beta.docx` 额外有一条“合法但目标暂缺”的目录引用 `chapter-pending`（有 `w:hyperlink w:anchor`，无对应书签），用于验证拼接核对时的缺失上报。
- `control-missing.docx` 是**单独的未找到目标对照**：目录链接 `chapter-ghost` 无目标，另有 `chapter-real` 正常书签。

执行两轮真实转换：

1. **一次独立导出**：每个文档以 `id_prefix=""` 调用公开 API `mammoth.convert_to_html`，外发单文档时保持原始定位语义（裸 `#chapter-overview`、`#comment-0`）。
2. **一次并排生成**：按用户配置给 Alpha/Beta 分别设置前缀（默认 `alpha__`、`beta__`），各自带 `id_prefix` 转换后包进 `<section data-report-id="..." data-id-prefix="...">`，组成并排 `report-aggregation.html`。

随后解析**最终写盘的 HTML**，为每个实际 `href="#..."` 链接在最终 DOM 的 `id` 索引中查目标，记录：来源报告、目标文档、目标标签、目标类型（`body-bookmark` / `comment-target` / `comment-back-reference`）、状态（`resolved` / `missing`）。

## 运行方式

仓库虚拟环境已具备 pytest 与 mammoth 运行依赖时：

```sh
# 推荐：pytest 验收（12 个用例，含 CLI 子进程冒烟）
.venv/bin/python -m pytest -q tests/acceptance/report_links_acceptance_tests.py

# 或按仓库约定的文件名模式收集整个目录
.venv/bin/python -m pytest -q -o 'python_files=*_tests.py' tests/acceptance

# 一键端到端验收：生成夹具 -> 独立导出 -> 并排生成 -> 链接溯源 -> 文本/JSON 报告
.venv/bin/python tests/acceptance/report_link_acceptance.py
```

CLI 退出码 `0` 表示 8 项核对全部通过（含“预期缺失被合理上报”和“未找到对照被标记”）；产物默认写入 `$TMPDIR/mammoth-report-link-acceptance/`，可用 `--output-dir` 指定。

自定义用户前缀配置（JSON，结构同内置 `DEFAULT_CONFIG`）：

```sh
.venv/bin/python tests/acceptance/report_link_acceptance.py \
  --output-dir "$TMPDIR/my-run" --config my-prefix-config.json
```

每次运行产出：

- `fixtures/*.docx`：生成的两个同名书签文档与对照文档；
- `exports/<report>.standalone.html`、`exports/missing-control.html`：独立导出最终链接；
- `aggregated/report-aggregation.html`：并排聚合最终页面；
- `report/acceptance-report.txt`：逐链接溯源表与核对结论；
- `report/acceptance-report.json`：结构化结果（含 `rows` / `resolved` / `missing` / `checks`）；
- `config/user-config.json`：本次实际使用的前缀配置。

## 核对项与需求对应

| 核对项 | 覆盖的需求 |
| --- | --- |
| `user-prefix-configured` | 用户配置的互不相同前缀写入最终并排页的 `data-id-prefix`、书签 `id` 与目录 `href` |
| `standalone-original-semantics` | 单文档外发时空前缀，链接/锚点保持 `#chapter-overview`、`#comment-*` 原语义且无前缀泄漏 |
| `same-name-bookmark-routing` | 两个同名 `chapter-overview` 在并排页分别解析到 `alpha` / `beta` 面板的 `body-bookmark` |
| `combined-bookmark-and-comment-audit` | 拼接时正文书签与转换器生成的注释引用（`comment-target` 的 `<dt>` 与 `comment-back-reference` 的 `<a>` 回链）一起核对 |
| `no-cross-report-navigation` | 所有已解析链接的来源面板与目标面板一致，前缀命名空间隔离 |
| `temporary-missing-target-reported` | Beta 的合法目录引用 `#beta__chapter-pending` 暂缺目标时输出结构化 `missing` 发现，不崩溃、不命中他报 |
| `not-found-control` | 单独对照 `#chapter-ghost` 被明确标记为 `missing`，同页 `#chapter-real` 正常解析 |
| `conversion-messages-clean` | 带最小 styles 部件的夹具转换无 warning/error |

## 集成约定（供聚合页实现参考）

- 前缀必须在**转换期**通过 Mammoth 公开参数 `mammoth.convert_to_html(fileobj, id_prefix=<prefix>, style_map="comment-reference => sup")` 注入；Mammoth 会同时改写书签锚点、指向书签的内部超链接、注释/脚注目标与回链 id，不能只在拼接后替换 `href` 而漏改 `id`。
- 注释引用默认被忽略（`comment_reference` 的默认路径是 `ignore`）；需要“转换器生成的注释引用”时必须在样式映射中显式启用 `comment-reference => sup`（或其他包裹路径）。
- 拼接后的链接审计应基于**最终 DOM**（解析写盘的聚合 HTML），而不是各转换片段的内存字符串；缺失目标应作为报告级发现（warning/finding）返回，由聚合页决定展示“目标待生成”，不应让整条验收或页面生成失败。

## 安全性

- 只在 `--output-dir`（默认系统临时目录）内写文件；夹具与报告均为本地生成。
- 不发起网络请求、不调用 `open`/AppleScript、不绑定端口、不修改仓库内任何既有文件。
- 仅依赖 Python 标准库与仓库自身的 `mammoth` 包；pytest 用例使用 `tmp_path`/`tmp_path_factory`，互不污染。
