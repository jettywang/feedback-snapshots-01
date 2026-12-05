# 跨输出链接可见性 · 样例集

同一份 `link-visibility-report.docx` 同时面向内网知识库与合作方。Mammoth 新增的
`link_policy` 选择在 HTML 与 Markdown 两个导出格式上使用同一套判定：

- `link_policy="all"`（默认，内部版）：保留全部链接目的地。
- `link_policy="document_anchors"`（外发版 / 合作方）：只保留文件内书签导航
  （目录 `_Toc_*` 与文内锚点）；按链接的**实际来源**收起站外目的地——
  显式关系链接（`w:hyperlink r:id`）、`HYPERLINK` 字段、图片点击
  （`wp:docPr/a:hlinkClick`）——但链接文字、图注、图片字节与替代文字全部保留。

## 源文档包含的链接来源

| 项 | OOXML 来源 | 目的地 | 内部版 | 外发版 |
| --- | --- | --- | --- | --- |
| 目录 4 条 + 文内跳转 2 处 | `w:hyperlink w:anchor="_Toc_*"` | 同文件书签 | 可点 | 可点 |
| 导航（关系入口） | `w:hyperlink r:id="rIdRelNav"` + `.rels`（External） | `https://portal.intranet.example/knowledge/link-visibility` | 活链接 | 仅文字 |
| 导航（字段入口） | 复杂域 `HYPERLINK "…"`（`w:instrText`） | 与上相同 | 活链接 | 仅文字 |
| 公开可点图片 | `wp:inline` + `wp:docPr@descr`（替代文字）+ `a:hlinkClick r:id="rIdImgClick"` | `https://public.example.org/approved/cc0-figure` | 图片带链接 | 独立图片 + alt |
| 公开链接文字 | `w:hyperlink r:id="rIdPubText"` | 与图片点击相同 | 活链接 | 仅文字 |

图片、图注与链接文字属于同一个公开条目，在图注和 `docProps/custom.xml` 中按
`CC0-1.0` 单独授权；被收起的只是站外目的地，不是这些获准公开的内容。

## 四份导出样例

| 文件 | 格式 | 策略 | 用途 |
| --- | --- | --- | --- |
| `internal.html` | HTML | `all` | 内网知识库：全部链接与图片点击可用 |
| `external.html` | HTML | `document_anchors` | 合作方：仅目录/书签跳转可点 |
| `internal.md` | Markdown | `all` | 内网 Markdown |
| `external.md` | Markdown | `document_anchors` | 外发 Markdown，图片与替代文字保留 |

图片在样例中以内联 data URI 输出，因此每份样例自包含，可直接重读核对图片字节。

## 重新生成与复核

```sh
# 1. 生成 DOCX 并导出四份样例（会重写 docx 与四个输出、export-manifest.json）
.venv/bin/python samples/export_samples.py

# 2. 重读四份结果 + 源 DOCX，执行 79 项核对并写出报告
.venv/bin/python samples/verify_samples.py
```

复核脚本 `verify_samples.py` 用 `HTMLParser`/正则重新解析结果，逐项核对：

- 目录链接 `#_Toc_Chapter1..4` 在 HTML 中有同名 `<a id="_Toc_*">` 书签；
  Markdown 中有原始 `<a id="_Toc_*"></a>` 与转义后可还原的 `(#_Toc_*)` 目标，
  所有锚点目标都能解析到同文件书签。
- 四个输出中的图片 `alt` 与源 `wp:docPr@descr` 完全一致；data URI 解码字节与
  `word/media/figure.png`（构建器生成的原 PNG）逐字节相同。
- 外发 HTML 的所有 `href` 均为 `#…`，外发 Markdown 已无任何 `http(s)` 目的地，
  两个站外 URL 字符串均不出现；两处导航文字、公开链接文字、图注、替代文字仍在。
- 内部 HTML/Markdown 保留门户目的地 2 处（关系 + 字段，同一 URL）与公开目的地
  2 处（图片点击外层 + 链接文字）。
- 用当前代码重新转换源 DOCX，结果与已提交的四份样例逐字节一致（源文件可重复使用）。

最近一次运行结果：**79/79 全部通过**，详见 `samples/VERIFICATION.md` 与
`samples/verification-report.json`。

## 作为库/CLI 使用

```python
import mammoth

with open("samples/link-visibility-report.docx", "rb") as docx_file:
    internal_html = mammoth.convert_to_html(docx_file, link_policy="all").value
    external_html = mammoth.convert_to_html(docx_file, link_policy="document_anchors").value
    external_md = mammoth.convert_to_markdown(docx_file, link_policy="document_anchors").value
```

```sh
.venv/bin/python -m mammoth.cli samples/link-visibility-report.docx external.html \
    --link-policy=document_anchors
.venv/bin/python -m mammoth.cli samples/link-visibility-report.docx \
    --output-format=markdown --link-policy=document_anchors
```

自定义规则可传可调用对象，按链接实际来源决定：

```python
def only_relationship_destinations(hyperlink):
    return hyperlink.source == mammoth.documents.LINK_SOURCE_RELATIONSHIP

mammoth.convert_to_html(docx_file, link_policy=only_relationship_destinations)
```
