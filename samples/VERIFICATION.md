# 样例复核报告（verify_samples.py 生成）

- 结论：**全部通过**（79/79 项检查通过）
- 复核对象：`samples/link-visibility-report.docx` 与四份导出样例
- 复核方式：重新读取 HTML/Markdown，解析锚点、图片与替代文字，并回比源 DOCX 媒体字节

| 检查 | 内容 | 结果 | 明细 |
| --- | --- | --- | --- |
| `S1` | 源 DOCX 是可打开的 ZIP/OOXML 包 | ✅ |  |
| `S2` | 源 DOCX 包含关系、样式、媒体与许可元数据部件 | ✅ |  |
| `S3` | 源 document.xml 同时含关系链接、字段链接、可点图片、TOC 书签与分页 | ✅ |  |
| `S4` | 关系部件按实际来源记录 External 目标与公开许可元数据 | ✅ |  |
| `S5` | 包内原始图片字节与构建器生成的 PNG 一致（原项资产） | ✅ |  |
| `H-internal1` | internal.html: 文件非空且为 HTML | ✅ |  |
| `H-internal-toc-_Toc_Chapter1` | internal.html: 目录链接 #_Toc_Chapter1 存在且有同名书签 id | ✅ |  |
| `H-internal-toc-_Toc_Chapter2` | internal.html: 目录链接 #_Toc_Chapter2 存在且有同名书签 id | ✅ |  |
| `H-internal-toc-_Toc_Chapter3` | internal.html: 目录链接 #_Toc_Chapter3 存在且有同名书签 id | ✅ |  |
| `H-internal-toc-_Toc_Appendix` | internal.html: 目录链接 #_Toc_Appendix 存在且有同名书签 id | ✅ |  |
| `H-internal-img-count` | internal.html: 恰好一张图片 | ✅ |  |
| `H-internal-img-alt` | internal.html: 图片替代文字与原项一致 | ✅ |  |
| `H-internal-img-bytes` | internal.html: data URI 图片字节来自原 DOCX 媒体项 | ✅ |  |
| `H-internal-text-nav` | internal.html: 获准公开文字仍在结果中（nav） | ✅ |  |
| `H-internal-text-public-link` | internal.html: 获准公开文字仍在结果中（public-link） | ✅ |  |
| `H-internal-text-caption` | internal.html: 获准公开文字仍在结果中（caption） | ✅ |  |
| `H-internal-text-alt` | internal.html: 获准公开文字仍在结果中（alt） | ✅ |  |
| `H-internal-portal-rel` | internal.html: 内部版保留门户关系/字段目的地（2 处） | ✅ |  |
| `H-internal-public-rel` | internal.html: 内部版保留公开条目目的地（图片点击+链接文字，2 处） | ✅ |  |
| `H-internal-image-wrapped` | internal.html: 内部版图片仍是指向公开目的地的活链接 | ✅ |  |
| `H-external1` | external.html: 文件非空且为 HTML | ✅ |  |
| `H-external-toc-_Toc_Chapter1` | external.html: 目录链接 #_Toc_Chapter1 存在且有同名书签 id | ✅ |  |
| `H-external-toc-_Toc_Chapter2` | external.html: 目录链接 #_Toc_Chapter2 存在且有同名书签 id | ✅ |  |
| `H-external-toc-_Toc_Chapter3` | external.html: 目录链接 #_Toc_Chapter3 存在且有同名书签 id | ✅ |  |
| `H-external-toc-_Toc_Appendix` | external.html: 目录链接 #_Toc_Appendix 存在且有同名书签 id | ✅ |  |
| `H-external-img-count` | external.html: 恰好一张图片 | ✅ |  |
| `H-external-img-alt` | external.html: 图片替代文字与原项一致 | ✅ |  |
| `H-external-img-bytes` | external.html: data URI 图片字节来自原 DOCX 媒体项 | ✅ |  |
| `H-external-text-nav` | external.html: 获准公开文字仍在结果中（nav） | ✅ |  |
| `H-external-text-public-link` | external.html: 获准公开文字仍在结果中（public-link） | ✅ |  |
| `H-external-text-caption` | external.html: 获准公开文字仍在结果中（caption） | ✅ |  |
| `H-external-text-alt` | external.html: 获准公开文字仍在结果中（alt） | ✅ |  |
| `H-external-no-offsite-href` | external.html: 外发版所有 href 均为文件内锚点，无站外目的地 | ✅ |  |
| `H-external-no-url-text` | external.html: 外发版原始 URL 字符串均已收起 | ✅ |  |
| `H-external-anchors-resolve` | external.html: 每个锚点 href 都能在同文件找到书签 id | ✅ |  |
| `H-external-nav-collapsed` | external.html: 两处导航文字不再带活链接 | ✅ |  |
| `H-external-public-text-collapsed` | external.html: 公开链接文字保留但目的地已收起 | ✅ |  |
| `M-internal1` | internal.md: 文件非空 Markdown | ✅ |  |
| `M-internal-bookmark-_Toc_Chapter1` | internal.md: 书签锚点 <a id="_Toc_Chapter1"></a> 存在 | ✅ |  |
| `M-internal-bookmark-_Toc_Chapter2` | internal.md: 书签锚点 <a id="_Toc_Chapter2"></a> 存在 | ✅ |  |
| `M-internal-bookmark-_Toc_Chapter3` | internal.md: 书签锚点 <a id="_Toc_Chapter3"></a> 存在 | ✅ |  |
| `M-internal-bookmark-_Toc_Appendix` | internal.md: 书签锚点 <a id="_Toc_Appendix"></a> 存在 | ✅ |  |
| `M-internal-toc-_Toc_Chapter1` | internal.md: Markdown 目录链接 #_Toc_Chapter1 指向已有书签 | ✅ |  |
| `M-internal-toc-_Toc_Chapter2` | internal.md: Markdown 目录链接 #_Toc_Chapter2 指向已有书签 | ✅ |  |
| `M-internal-toc-_Toc_Chapter3` | internal.md: Markdown 目录链接 #_Toc_Chapter3 指向已有书签 | ✅ |  |
| `M-internal-toc-_Toc_Appendix` | internal.md: Markdown 目录链接 #_Toc_Appendix 指向已有书签 | ✅ |  |
| `M-internal-img-count` | internal.md: 恰好一张 Markdown 图片 | ✅ |  |
| `M-internal-img-alt` | internal.md: Markdown 图片替代文字与原项一致 | ✅ |  |
| `M-internal-img-bytes` | internal.md: Markdown data URI 图片字节来自原 DOCX 媒体项 | ✅ |  |
| `M-internal-text-nav` | internal.md: 获准公开文字仍在 Markdown 中（nav） | ✅ |  |
| `M-internal-text-public-link` | internal.md: 获准公开文字仍在 Markdown 中（public-link） | ✅ |  |
| `M-internal-text-caption` | internal.md: 获准公开文字仍在 Markdown 中（caption） | ✅ |  |
| `M-internal-text-alt` | internal.md: 获准公开文字仍在 Markdown 中（alt） | ✅ |  |
| `M-internal-portal-links` | internal.md: 内部版保留门户目的地链接（2 处） | ✅ |  |
| `M-internal-public-links` | internal.md: 内部版保留公开目的地链接（图片外层+文字，2 处） | ✅ |  |
| `M-external1` | external.md: 文件非空 Markdown | ✅ |  |
| `M-external-bookmark-_Toc_Chapter1` | external.md: 书签锚点 <a id="_Toc_Chapter1"></a> 存在 | ✅ |  |
| `M-external-bookmark-_Toc_Chapter2` | external.md: 书签锚点 <a id="_Toc_Chapter2"></a> 存在 | ✅ |  |
| `M-external-bookmark-_Toc_Chapter3` | external.md: 书签锚点 <a id="_Toc_Chapter3"></a> 存在 | ✅ |  |
| `M-external-bookmark-_Toc_Appendix` | external.md: 书签锚点 <a id="_Toc_Appendix"></a> 存在 | ✅ |  |
| `M-external-toc-_Toc_Chapter1` | external.md: Markdown 目录链接 #_Toc_Chapter1 指向已有书签 | ✅ |  |
| `M-external-toc-_Toc_Chapter2` | external.md: Markdown 目录链接 #_Toc_Chapter2 指向已有书签 | ✅ |  |
| `M-external-toc-_Toc_Chapter3` | external.md: Markdown 目录链接 #_Toc_Chapter3 指向已有书签 | ✅ |  |
| `M-external-toc-_Toc_Appendix` | external.md: Markdown 目录链接 #_Toc_Appendix 指向已有书签 | ✅ |  |
| `M-external-img-count` | external.md: 恰好一张 Markdown 图片 | ✅ |  |
| `M-external-img-alt` | external.md: Markdown 图片替代文字与原项一致 | ✅ |  |
| `M-external-img-bytes` | external.md: Markdown data URI 图片字节来自原 DOCX 媒体项 | ✅ |  |
| `M-external-text-nav` | external.md: 获准公开文字仍在 Markdown 中（nav） | ✅ |  |
| `M-external-text-public-link` | external.md: 获准公开文字仍在 Markdown 中（public-link） | ✅ |  |
| `M-external-text-caption` | external.md: 获准公开文字仍在 Markdown 中（caption） | ✅ |  |
| `M-external-text-alt` | external.md: 获准公开文字仍在 Markdown 中（alt） | ✅ |  |
| `M-external-no-http-targets` | external.md: 外发版 Markdown 已无任何 http(s) 目的地 | ✅ |  |
| `M-external-no-url-text` | external.md: 外发版原始 URL 字符串均已收起 | ✅ |  |
| `M-external-anchors-resolve` | external.md: 每个 Markdown 锚点目标都有对应书签 | ✅ |  |
| `M-external-image-standalone` | external.md: 外发版图片不再被站外链接包裹（独立图片语法） | ✅ |  |
| `R-internal.html` | 重新转换源 DOCX 可复现已提交的 internal.html（源文件可重复使用） | ✅ |  |
| `R-external.html` | 重新转换源 DOCX 可复现已提交的 external.html（源文件可重复使用） | ✅ |  |
| `R-internal.md` | 重新转换源 DOCX 可复现已提交的 internal.md（源文件可重复使用） | ✅ |  |
| `R-external.md` | 重新转换源 DOCX 可复现已提交的 external.md（源文件可重复使用） | ✅ |  |
