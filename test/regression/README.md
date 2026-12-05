# 知识库摘要 Loofah 清理联动回归（UID 58488）

换清理规则前的结构与可见文本联动回归。证明网页渲染出口与朗读（TTS）出口在
嵌套多语言片段上读到同一段合法内容，并且文字即使完全相同、只要被串到错误
区块或偏移，断言就会失败。

## 运行

```sh
# 聚焦回归文件（与 .feedback/README.md 的本地基线同一套依赖）
.feedback/bundle-env exec ruby -Ilib -Itest \
  test/regression/test_knowledge_summary_roundtrip.rb

# 重新生成真实 DOM 路径 / 可访问纯文本 / 预期位置对照表
.feedback/bundle-env exec ruby -Ilib test/regression/print_comparison.rb

# 全量仓库测试
.feedback/bundle-env exec ruby -Ilib -Itest -e \
  'require "minitest/autorun"; Dir["test/**/test_*.rb"].sort.each { |f| require File.expand_path(f) }'
```

## 组成

- `../support/knowledge_summary/tree_model.rb`：独立树模型 IR，生成含双向文本标记
  （`dir="rtl"` + U+200F、希伯来语/阿拉伯语）、连续内联元素
  （`<strong><em><code><span>` 相邻）和空白敏感 `<pre><code>` 的小页面；
  同时给出区块顺序、区块纯文本和每个片段的字符偏移/归属链预期清单。
- `../support/knowledge_summary/auditor.rb`：在真实 Loofah/Nokogiri 输出上推导
  真实 DOM 路径（片段入口 `Node#path` 为 `?`，故用父链位置路径，并并列库原生
  XPath），逐文本节点核对偏移与归属链；`RegressionMismatch` 汇总全部不一致；
  `Report` 输出 Markdown/控制台对照；`WeakTextOracle` 是“只比文字”的弱判据。
- `../support/knowledge_summary/cleaners.rb`：
  - `ReferenceNormalizingScrubber`：被回归锁定的自定义规则（bottom-up），把合法
    `kb-lingua` 包装替换为**空锚点结构**（保留 `data-lang`/`dir` 溯源标记），
    子级节点按原顺序提升到父段落，内容不丢、不重、段落边界不分裂。
  - `ReversedOrderCleaningDouble`：运行顺序颠倒的清理替身，先 top-down 发现、
    再按逆序派发回调；`block_destination: :next_block` 模拟“回调交换后把同样
    可见文字串到相邻错误区块”的变异。
  - `VisitOrderLogger`：锁定 Loofah `Scrubber` top-down/bottom-up 访问顺序契约。
- `test_knowledge_summary_roundtrip.rb`：16 个用例，覆盖
  完整文档（HTML4/HTML5）、片段（HTML4 默认 `Loofah.fragment` 与 HTML5）、
  自定义 scrubber/颠倒替身共 6 条路由；路径-文本-位置对照落盘到
  `tmp/knowledge-summary/structure-text-positions.md`；含 Minitest::Mock
  驱动的朗读接口出口校验，以及两个必须被审计拦下的变异控制用例。

## 变异牙齿

- 回调交换变异把希伯来/阿拉伯片段物理移动到 `#ks-inline`：弱文字存在性检查
  通过（每个词仍在），强联动审计抛出 `RegressionMismatch`（区块文本、偏移、
  归属链、锚点所属区块全部报错），测试断言该异常。
- top-down 立即改写外层包装会因 Loofah 遍历语义漏掉内层 `kb-lingua`：
  审计同样失败，并断言残留包装数为 1。
