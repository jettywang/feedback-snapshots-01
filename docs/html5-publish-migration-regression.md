# HTML5 解析入口迁移的发布回归

本文档对应 `test/integration/test_publish_html5_migration.rb` 与
`test/assets/publishing/` 下的本地夹具，用来在文档服务把“已清理页面/片段”
从 Loofah 当前的 HTML4 入口（`Loofah.document` / `Loofah.fragment`，
即 `Loofah::HTML4`，底层 libxml2）切到候选 HTML5 入口
（`Loofah.html5_document` / `Loofah.html5_fragment`，底层 libgumbo）之前，
给发布准入提供可重放的回归与审批判定依据。

## 复现

在仓库根目录使用任务准备的固定依赖束：

```sh
.feedback/bundle-env exec ruby -Ilib -Itest \
  test/integration/test_publish_html5_migration.rb
```

期望结果：`25 runs, 320 assertions, 0 failures, 0 errors, 0 skips`
（在 `.feedback` 锁定的 nokogiri 1.19.7 / Ruby 4.0、HTML5(gumbo) 可用环境下）。
直接运行该文件时，名为 “prints the replay matrix with the approval basis”
的用例会把完整矩阵打印到 stdout，可直接作为发布核对记录。

跑全量测试确认没有相互影响：

```sh
.feedback/bundle-env exec ruby -Ilib -Itest -e \
  'require "minitest/autorun"; Dir["test/**/test_*.rb"].sort.each { |f| require File.expand_path(f) }'
```

## 夹具与场景

| 文件 | 形态 | 布局 | 作用 |
| --- | --- | --- | --- |
| `test/assets/publishing/publication_page.html` | 本地完整页面（`<!DOCTYPE html>`…`<main>`） | 表格上下文中的说明段 | “表格上下文改变真实说明归属”的合法业务文档 |
| `test/assets/publishing/publication_fragment.html` | 可单独发布的片段（`<section class="publication-fragment">`，无 `html/head/body`） | 同上 | 片段工作流（另一份发布批准）的对应回归 |
| `test/assets/publishing/attribution_control_compact.html` | 片段，紧凑单行 | 说明是 `</table>` 之后的同级 `<p class="table-note">` | 空白对照 A：只改空白表现 |
| `test/assets/publishing/attribution_control_pretty.html` | 片段，缩进排版 | 与紧凑版逐字符去空白后完全相同 | 空白对照 B：归属必须与 A 一致 |

每份夹具都包含：一个表格（`table.metrics` + `thead/tbody` + `th/td`）、
表格邻近说明（`p.table-note`，含中文说明与一条 `<strong>` 内联强调）、
一段短内联文本（`p.lede` 中的 `<strong>` 与合法的 `https` `<a href title>`），
以及一条被约定为内部字段的普通文本属性
`data-internal-ref="INTERNAL-58483"`（位于说明段上）。

## 回放管线（每个场景 × 每个入口都走一遍）

1. **当前解析 / 候选解析**：分别用 HTML4 与 HTML5 入口解析同一份本地文件，
   记录说明段在原始树中的语义块路径（祖先链签名）。
2. **清理**：先执行现有公开清理策略 `scrub!(:strip)`（Loofah 的 HTML5lib
   safelist：允许元素 + 属性清洗），再执行发布服务自己的内部字段红删
   `PublishMigration::InternalFieldRedactor`，移除约定的内部属性。
   - 实测：Loofah 的公开策略在两个入口下都会**保留所有 `data-*` 属性**
     （`Loofah::HTML5::Scrub.scrub_attributes` 对 `data-[\w-]+` 直接放行），
     所以 `data-internal-ref` 在 `:strip` 之后仍在；内部字段必须由服务侧
     策略删除。两条入口在属性处理上行为一致。
3. **实际序列化**：页面取 `to_html`，片段取 `to_s`，得到真正要发布的字节；
   断言其中不再出现 `data-internal-ref` / `INTERNAL-58483`，而可分享文字、
   `<strong>`、`href`、`title`、`class`、`scope` 等合法格式与属性都保留。
4. **发布重读**：把序列化后的真实字节再解析一次：
   - 同入口重读（发布侧读回自己产物）；
   - 跨入口重读（HTML4 产物用 HTML5 读、HTML5 产物用 HTML4 读），
     用来暴露迁移期两种树构造对同一批发布字节的不同解释。

## 实测矩阵（固定环境）

说明段的语义块路径（序列化 + 同入口重读后）：

| 场景 | 当前 HTML4 入口 | 候选 HTML5 入口 | 旧 HTML4 字节被 HTML5 重读 | 判定 |
| --- | --- | --- | --- | --- |
| `page` | `html > body > main.publication-page > table.metrics > p.table-note` | `html > body > main.publication-page > p.table-note` | 移动为 `main > p.table-note`（移出表格） | `REREVIEW-REQUIRED` |
| `fragment` | `section.publication-fragment > table.metrics > p.table-note` | `section.publication-fragment > p.table-note` | 移动为 `section > p.table-note`（移出表格） | `REREVIEW-REQUIRED` |
| `control-compact` | `div.publication-control > p.table-note` | 同左 | 不变 | `REUSE-OLD-APPROVAL` |
| `control-pretty` | `div.publication-control > p.table-note` | 同左 | 不变 | `REUSE-OLD-APPROVAL` |

机制：当说明段以普通标记放在 `<table>` 内部、但不属于
`caption/colgroup/thead/tbody/tfoot/tr` 等合法表格内容模型时，
HTML4（libxml2）的恢复会把该 `<p>` 保留为 `table` 的子节点；
HTML5（gumbo）的 table  foster-parenting 会把它移到表格之前、
作为表格父容器（`main` / `section` / `div` / `body`）的同级块。
清理（safelist）不会改变这一结构差异，因为 `<p>`、`<table>`、`<strong>`、
`<a>` 都是允许元素，属性集合在两条入口下完全相同。

## 为什么“序列化后属性相同”不够

回归显式同时计算两种观测：

- `attribute_pairs`：发布重读树中按文档顺序的
  `[元素签名, 属性名, 属性值]` 多重集合——对应“序列化后属性相同”的核对；
- `outline` 与 `reread_note_path`：元素轮廓与说明段祖先块链——
  对应“内联文字实际落到哪个语义块”。

对 `page` 与 `fragment`，两条入口的 `attribute_pairs` 完全相等
（内部属性已被同一服务策略删除，公开属性一一保留），
`attribute_only_equivalent?` 为真；但 `outline` 不同、
`reread_note_path` 不同（说明段相对 `table.metrics` 的位置变了），
`structurally_equivalent?` 为假。专门的用例
“equal serialized attributes can still hide a structural move”
会在仅比较属性时给出“一致”的错误结论，并在结构比较下正确要求复核。

跨入口重读用例还证明：旧 HTML4 管线产出的已清理字节，一旦由候选 HTML5
发布/重读栈解释，说明段同样会被移出表格——也就是说，即使只切换读侧，
旧批准所覆盖的布局也可能被重新解释。

## 旧发布批准何时仍可沿用

判定函数 `PublishMigration.decision(current, candidate)` 以
**最终序列化重读树**为准，依次比较：说明段语义块路径、元素轮廓、
保留属性面、规范化后的正文与内联文字。

- **可沿用旧批准（`REUSE-OLD-APPROVAL`）**：候选入口在同一夹具上经
  解析→清理→序列化→重读后，说明段归属的语义块与当前入口一致，
  且保留的属性/合法格式与可分享文字一致。空白对照的紧凑/排版两版
  （仅缩进、换行等空白表现不同）在两个入口、两种形态（片段与整页文档）下
  归属都相同，因此覆盖该布局的旧批准无需重审；空白差异本身不构成新审批项。
- **必须重新复核（`REREVIEW-REQUIRED`）**：表格上下文导致邻近说明的
  语义块发生变化（HTML4 下挂在 `table` 内、HTML5 下被 foster 到表格外），
  或保留属性/格式面发生任何变化。此时即使序列化后的属性清单逐项相同、
  可见文字也相同，发布产物的可访问性树、表格样式作用域与内容块归属已经改变，
  旧批准不能沿用；完整页面批准与片段工作流批准是两份独立范围，
  `page` 与 `fragment` 两个场景分别判定、分别复核。

接入真实页面时，把新的本地文件放入 `test/assets/publishing/` 并在
`PublishMigration::SCENARIOS` 中登记容器选择器、关键内联文字与两条入口的
预期块路径（先用本回归的 `report` 矩阵取得实测路径，再按发布侧语义确认），
即可让同一套“属性 + 结构 + 重读”闸门覆盖新的审批对象。若运行环境不支持
HTML5/gumbo，HTML5 专用用例会 `skip`；任务目标环境（`.feedback` 锁定束）
支持且全部通过。
