# 知识库摘要：结构与可见文本联动回归对照

- 页面来源：`KnowledgeSummary::TreeModel`（独立树模型，非手写 HTML 断言）
- 覆盖机制：HTML4/HTML5 完整文档、HTML4/HTML5 片段、自定义顺序颠倒清理替身
- 生成时间（UTC）：2026-12-05T16:59:01Z

## 1. 路由总览

| 路由 | 区块数 | 空结构锚点 | 可访问纯文本字符数 | 联动校验 |
| --- | ---: | ---: | ---: | --- |
| `document:html4` | 5 | 2 | 145 | PASS |
| `document:html5` | 5 | 2 | 145 | PASS |
| `fragment:html4` | 5 | 2 | 145 | PASS |
| `fragment:html5` | 5 | 2 | 145 | PASS |
| `custom-scrubber:reversed-double:html4` | 5 | 2 | 145 | PASS |
| `custom-scrubber:reversed-double:html5` | 5 | 2 | 145 | PASS |

## 2. 片段 × 路由：真实 DOM 路径、可访问文本与预期位置

偏移为区块内字符偏移（Ruby 字符计数，含 RLM 与代码缩进）。

| 路由 | 区块 | 片段 | 文字系统 | 预期偏移 | 实际偏移 | 真实 DOM 路径（父链推导） | 库原生 path | 可访问文本 |
| --- | --- | --- | --- | ---: | ---: | --- | --- | --- |
| `document:html4` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/html[1]/body[1]/h2[@id="ks-title"][1]` | `/html/body/h2` | 知识库摘要  |
| `document:html4` | `ks-title` | `title.strong` | zh | 6 | 6 | `/html[1]/body[1]/h2[@id="ks-title"][1]/strong[1]` | `/html/body/h2/strong` | 多语言 |
| `document:html4` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/html[1]/body[1]/h2[@id="ks-title"][1]` | `/html/body/h2` |  往返 |
| `document:html4` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | 摘要开头  |
| `document:html4` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | שלום⟨RLM U+200F⟩  |
| `document:html4` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/html[1]/body[1]/p[@id="ks-intro"][1]/strong[1]` | `/html/body/p[1]/strong` | עולם |
| `document:html4` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` |   |
| `document:html4` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | مرحبا  |
| `document:html4` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/html[1]/body[1]/p[@id="ks-intro"][1]/em[1]` | `/html/body/p[1]/em` | عالم |
| `document:html4` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` |  摘要结尾。 |
| `document:html4` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-inline"][2]` | `/html/body/p[2]` | 连续内联： |
| `document:html4` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/html[1]/body[1]/p[@id="ks-inline"][2]/strong[1]` | `/html/body/p[2]/strong` | 粗 |
| `document:html4` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/html[1]/body[1]/p[@id="ks-inline"][2]/em[1]` | `/html/body/p[2]/em` | 斜 |
| `document:html4` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/html[1]/body[1]/p[@id="ks-inline"][2]/code[1]` | `/html/body/p[2]/code` | code |
| `document:html4` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/html[1]/body[1]/p[@id="ks-inline"][2]/span[1]` | `/html/body/p[2]/span` | span |
| `document:html4` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/html[1]/body[1]/p[@id="ks-inline"][2]` | `/html/body/p[2]` | 收尾 |
| `document:html4` | `ks-code` | `code.source` | code | 0 | 0 | `/html[1]/body[1]/pre[@id="ks-code"][1]/code[1]` | `/html/body/pre/code` | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `document:html4` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-closing"][3]` | `/html/body/p[3]` | 朗读出口与渲染出口读到同一段合法内容。 |
| `document:html5` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/html[1]/body[1]/h2[@id="ks-title"][1]` | `/html/body/h2` | 知识库摘要  |
| `document:html5` | `ks-title` | `title.strong` | zh | 6 | 6 | `/html[1]/body[1]/h2[@id="ks-title"][1]/strong[1]` | `/html/body/h2/strong` | 多语言 |
| `document:html5` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/html[1]/body[1]/h2[@id="ks-title"][1]` | `/html/body/h2` |  往返 |
| `document:html5` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | 摘要开头  |
| `document:html5` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | שלום⟨RLM U+200F⟩  |
| `document:html5` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/html[1]/body[1]/p[@id="ks-intro"][1]/strong[1]` | `/html/body/p[1]/strong` | עולם |
| `document:html5` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` |   |
| `document:html5` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` | مرحبا  |
| `document:html5` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/html[1]/body[1]/p[@id="ks-intro"][1]/em[1]` | `/html/body/p[1]/em` | عالم |
| `document:html5` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/html[1]/body[1]/p[@id="ks-intro"][1]` | `/html/body/p[1]` |  摘要结尾。 |
| `document:html5` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-inline"][2]` | `/html/body/p[2]` | 连续内联： |
| `document:html5` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/html[1]/body[1]/p[@id="ks-inline"][2]/strong[1]` | `/html/body/p[2]/strong` | 粗 |
| `document:html5` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/html[1]/body[1]/p[@id="ks-inline"][2]/em[1]` | `/html/body/p[2]/em` | 斜 |
| `document:html5` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/html[1]/body[1]/p[@id="ks-inline"][2]/code[1]` | `/html/body/p[2]/code` | code |
| `document:html5` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/html[1]/body[1]/p[@id="ks-inline"][2]/span[1]` | `/html/body/p[2]/span` | span |
| `document:html5` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/html[1]/body[1]/p[@id="ks-inline"][2]` | `/html/body/p[2]` | 收尾 |
| `document:html5` | `ks-code` | `code.source` | code | 0 | 0 | `/html[1]/body[1]/pre[@id="ks-code"][1]/code[1]` | `/html/body/pre/code` | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `document:html5` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/html[1]/body[1]/p[@id="ks-closing"][3]` | `/html/body/p[3]` | 朗读出口与渲染出口读到同一段合法内容。 |
| `fragment:html4` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） | 知识库摘要  |
| `fragment:html4` | `ks-title` | `title.strong` | zh | 6 | 6 | `/document-fragment/h2[@id="ks-title"][1]/strong[1]` | —（片段入口返回 ?） | 多语言 |
| `fragment:html4` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） |  往返 |
| `fragment:html4` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | 摘要开头  |
| `fragment:html4` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | שלום⟨RLM U+200F⟩  |
| `fragment:html4` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/document-fragment/p[@id="ks-intro"][1]/strong[1]` | —（片段入口返回 ?） | עולם |
| `fragment:html4` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |   |
| `fragment:html4` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | مرحبا  |
| `fragment:html4` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/document-fragment/p[@id="ks-intro"][1]/em[1]` | —（片段入口返回 ?） | عالم |
| `fragment:html4` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |  摘要结尾。 |
| `fragment:html4` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 连续内联： |
| `fragment:html4` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/document-fragment/p[@id="ks-inline"][2]/strong[1]` | —（片段入口返回 ?） | 粗 |
| `fragment:html4` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/document-fragment/p[@id="ks-inline"][2]/em[1]` | —（片段入口返回 ?） | 斜 |
| `fragment:html4` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/document-fragment/p[@id="ks-inline"][2]/code[1]` | —（片段入口返回 ?） | code |
| `fragment:html4` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/document-fragment/p[@id="ks-inline"][2]/span[1]` | —（片段入口返回 ?） | span |
| `fragment:html4` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 收尾 |
| `fragment:html4` | `ks-code` | `code.source` | code | 0 | 0 | `/document-fragment/pre[@id="ks-code"][1]/code[1]` | —（片段入口返回 ?） | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `fragment:html4` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/document-fragment/p[@id="ks-closing"][3]` | —（片段入口返回 ?） | 朗读出口与渲染出口读到同一段合法内容。 |
| `fragment:html5` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） | 知识库摘要  |
| `fragment:html5` | `ks-title` | `title.strong` | zh | 6 | 6 | `/document-fragment/h2[@id="ks-title"][1]/strong[1]` | —（片段入口返回 ?） | 多语言 |
| `fragment:html5` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） |  往返 |
| `fragment:html5` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | 摘要开头  |
| `fragment:html5` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | שלום⟨RLM U+200F⟩  |
| `fragment:html5` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/document-fragment/p[@id="ks-intro"][1]/strong[1]` | —（片段入口返回 ?） | עולם |
| `fragment:html5` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |   |
| `fragment:html5` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | مرحبا  |
| `fragment:html5` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/document-fragment/p[@id="ks-intro"][1]/em[1]` | —（片段入口返回 ?） | عالم |
| `fragment:html5` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |  摘要结尾。 |
| `fragment:html5` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 连续内联： |
| `fragment:html5` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/document-fragment/p[@id="ks-inline"][2]/strong[1]` | —（片段入口返回 ?） | 粗 |
| `fragment:html5` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/document-fragment/p[@id="ks-inline"][2]/em[1]` | —（片段入口返回 ?） | 斜 |
| `fragment:html5` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/document-fragment/p[@id="ks-inline"][2]/code[1]` | —（片段入口返回 ?） | code |
| `fragment:html5` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/document-fragment/p[@id="ks-inline"][2]/span[1]` | —（片段入口返回 ?） | span |
| `fragment:html5` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 收尾 |
| `fragment:html5` | `ks-code` | `code.source` | code | 0 | 0 | `/document-fragment/pre[@id="ks-code"][1]/code[1]` | —（片段入口返回 ?） | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `fragment:html5` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/document-fragment/p[@id="ks-closing"][3]` | —（片段入口返回 ?） | 朗读出口与渲染出口读到同一段合法内容。 |
| `custom-scrubber:reversed-double:html4` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） | 知识库摘要  |
| `custom-scrubber:reversed-double:html4` | `ks-title` | `title.strong` | zh | 6 | 6 | `/document-fragment/h2[@id="ks-title"][1]/strong[1]` | —（片段入口返回 ?） | 多语言 |
| `custom-scrubber:reversed-double:html4` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） |  往返 |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | 摘要开头  |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | שלום⟨RLM U+200F⟩  |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/document-fragment/p[@id="ks-intro"][1]/strong[1]` | —（片段入口返回 ?） | עולם |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |   |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | مرحبا  |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/document-fragment/p[@id="ks-intro"][1]/em[1]` | —（片段入口返回 ?） | عالم |
| `custom-scrubber:reversed-double:html4` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |  摘要结尾。 |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 连续内联： |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/document-fragment/p[@id="ks-inline"][2]/strong[1]` | —（片段入口返回 ?） | 粗 |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/document-fragment/p[@id="ks-inline"][2]/em[1]` | —（片段入口返回 ?） | 斜 |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/document-fragment/p[@id="ks-inline"][2]/code[1]` | —（片段入口返回 ?） | code |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/document-fragment/p[@id="ks-inline"][2]/span[1]` | —（片段入口返回 ?） | span |
| `custom-scrubber:reversed-double:html4` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 收尾 |
| `custom-scrubber:reversed-double:html4` | `ks-code` | `code.source` | code | 0 | 0 | `/document-fragment/pre[@id="ks-code"][1]/code[1]` | —（片段入口返回 ?） | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `custom-scrubber:reversed-double:html4` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/document-fragment/p[@id="ks-closing"][3]` | —（片段入口返回 ?） | 朗读出口与渲染出口读到同一段合法内容。 |
| `custom-scrubber:reversed-double:html5` | `ks-title` | `title.zh_lead` | zh | 0 | 0 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） | 知识库摘要  |
| `custom-scrubber:reversed-double:html5` | `ks-title` | `title.strong` | zh | 6 | 6 | `/document-fragment/h2[@id="ks-title"][1]/strong[1]` | —（片段入口返回 ?） | 多语言 |
| `custom-scrubber:reversed-double:html5` | `ks-title` | `title.zh_tail` | zh | 9 | 9 | `/document-fragment/h2[@id="ks-title"][1]` | —（片段入口返回 ?） |  往返 |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.prefix` | zh | 0 | 0 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | 摘要开头  |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.he_greet` | he | 5 | 5 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | שלום⟨RLM U+200F⟩  |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.he_world` | he | 11 | 11 | `/document-fragment/p[@id="ks-intro"][1]/strong[1]` | —（片段入口返回 ?） | עולם |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.he_gap` | he | 15 | 15 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |   |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.ar_greet` | ar | 16 | 16 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） | مرحبا  |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.ar_world` | ar | 22 | 22 | `/document-fragment/p[@id="ks-intro"][1]/em[1]` | —（片段入口返回 ?） | عالم |
| `custom-scrubber:reversed-double:html5` | `ks-intro` | `intro.suffix` | zh | 26 | 26 | `/document-fragment/p[@id="ks-intro"][1]` | —（片段入口返回 ?） |  摘要结尾。 |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.lead` | zh | 0 | 0 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 连续内联： |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.strong` | zh | 5 | 5 | `/document-fragment/p[@id="ks-inline"][2]/strong[1]` | —（片段入口返回 ?） | 粗 |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.em` | zh | 6 | 6 | `/document-fragment/p[@id="ks-inline"][2]/em[1]` | —（片段入口返回 ?） | 斜 |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.code` | zh | 7 | 7 | `/document-fragment/p[@id="ks-inline"][2]/code[1]` | —（片段入口返回 ?） | code |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.span` | zh | 11 | 11 | `/document-fragment/p[@id="ks-inline"][2]/span[1]` | —（片段入口返回 ?） | span |
| `custom-scrubber:reversed-double:html5` | `ks-inline` | `inline.tail` | zh | 15 | 15 | `/document-fragment/p[@id="ks-inline"][2]` | —（片段入口返回 ?） | 收尾 |
| `custom-scrubber:reversed-double:html5` | `ks-code` | `code.source` | code | 0 | 0 | `/document-fragment/pre[@id="ks-code"][1]/code[1]` | —（片段入口返回 ?） | def summarize(lang)⏎  puts "你好，%s" % lang⏎    return lang⏎end |
| `custom-scrubber:reversed-double:html5` | `ks-closing` | `closing.text` | zh | 0 | 0 | `/document-fragment/p[@id="ks-closing"][3]` | —（片段入口返回 ?） | 朗读出口与渲染出口读到同一段合法内容。 |

## 3. 空结构替换锚点的真实路径

| 路由 | lang | dir | 空结构 | 所属区块 | 真实 DOM 路径 | 库原生 path |
| --- | --- | --- | --- | --- | --- | --- |
| `document:html4` | ar | rtl | true | `ks-intro` | `/html[1]/body[1]/p[@id="ks-intro"][1]/span[1]` | `/html/body/p[1]/span[1]` |
| `document:html4` | he | rtl | true | `ks-intro` | `/html[1]/body[1]/p[@id="ks-intro"][1]/span[2]` | `/html/body/p[1]/span[2]` |
| `document:html5` | ar | rtl | true | `ks-intro` | `/html[1]/body[1]/p[@id="ks-intro"][1]/span[1]` | `/html/body/p[1]/span[1]` |
| `document:html5` | he | rtl | true | `ks-intro` | `/html[1]/body[1]/p[@id="ks-intro"][1]/span[2]` | `/html/body/p[1]/span[2]` |
| `fragment:html4` | ar | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[1]` | — |
| `fragment:html4` | he | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[2]` | — |
| `fragment:html5` | ar | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[1]` | — |
| `fragment:html5` | he | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[2]` | — |
| `custom-scrubber:reversed-double:html4` | ar | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[1]` | — |
| `custom-scrubber:reversed-double:html4` | he | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[2]` | — |
| `custom-scrubber:reversed-double:html5` | ar | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[1]` | — |
| `custom-scrubber:reversed-double:html5` | he | rtl | true | `ks-intro` | `/document-fragment/p[@id="ks-intro"][1]/span[2]` | — |

## 4. 独立树模型给出的预期区块纯文本（朗读出口契约）

### `ks-title` (<h2>, 12 字符)

```text
知识库摘要 多语言 往返
```

### `ks-intro` (<p>, 32 字符)

```text
摘要开头 שלום‏ עולם مرحبا عالم 摘要结尾。
```

### `ks-inline` (<p>, 17 字符)

```text
连续内联：粗斜codespan收尾
```

### `ks-code` (<pre>, 61 字符)

```text
def summarize(lang)
  puts "你好，%s" % lang
    return lang
end
```

### `ks-closing` (<p>, 19 字符)

```text
朗读出口与渲染出口读到同一段合法内容。
```
