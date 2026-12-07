# tinyhtml5 调用入口对齐审计（FB-20261208-WORK-58642）

> 目标：统一几个调用 tinyhtml5 的 HTML 处理入口。结论先行——
> “完整文档 / 默认 HTML 根 / 片段”的差异**不是同一个设置的不同取值**，
> 而是三个相互独立的阶段决定的：**解析上下文**（整文档 vs 片段）→
> **根选择**（`get_document(False)` 的 `<html>` / `get_document(True)` 的
> `DOCUMENT_ROOT` / `get_fragment()` 的 `DOCUMENT_FRAGMENT`）→
> **序列化路径**（标准库 `ET.tostring` 或懂节点契约的渲染器）。
> `namespace_html_elements` 只影响元素标签的命名空间方言，不决定保留哪些节点。
>
> 可复现实验：`.venv/bin/python audit_entry_points.py`（34/34 断言通过），
> 原始记录见 `AUDIT_OUTPUT.txt`。环境：Python 3.12.11，仓库 editable 安装。

---

## 1. 三个真实入口与调用链

| 入口（消费者实际调用） | 真实调用链 | 解析上下文 | 返回的 ET 根 |
|---|---|---|---|
| `tinyhtml5.parse(doc)`（包公开入口，`__all__ = ["parse"]`） | `tinyhtml5/__init__.py:14` → `tinyhtml5/parser.py:22` `parse(...)` → `parser.py:56` `HTMLParser(namespace_html_elements).parse(document, **kwargs)` → `parser.py:197` `HTMLParser.parse(stream, full_tree=False)` → `parser.py:203` `_parse` → `parser.py:204` `tree.get_document(False)` | 整文档（`container=None`） | `{http://www.w3.org/1999/xhtml}html`（默认带命名空间） |
| 完整树：`HTMLParser(...).parse(doc, full_tree=True)`；模块面 `tinyhtml5.parse(doc, full_tree=True)` 经 `**kwargs` 透传也可达（已实测） | 同上，仅 `full_tree=True` → `tinyhtml5/treebuilder.py:437-440` `get_document(True)` 返回 `self.document._element` | 整文档 | 合成根 `DOCUMENT_ROOT`（`treebuilder.py:197-199`），内含 doctype、全部注释与 `<html>` |
| 片段：`HTMLParser().parse_fragment(markup, container="body")`（默认 `container="div"`） | `parser.py:206-213` → `_parse(stream, container=...)` → `parser.py:82-101` `reset()` 的 container 分支 → 结束后 `treebuilder.py:445-449` `get_fragment()` | 片段（指定上下文元素） | 合成根 `DOCUMENT_FRAGMENT`（`treebuilder.py:202-204`），内容是隐含 html 根的子节点被 reparent 后的结果 |

关键事实：

- **根选择发生在解析完成之后**。`parse(..., full_tree=True)` 与默认 `parse()` 走的是同一个
  `HTMLParser.parse → _parse → main_loop`，插入阶段产生的树完全相同；差别只有最后
  `get_document` 返回哪一个节点（`treebuilder.py:437-443`）。
- **片段上下文在 `reset()` 里引导**（`parser.py:88-101`）：按 `container` 设置 tokenizer
  状态（RCDATA/RAWTEXT/plaintext），把 phase 置为 `before html` 并调用
  `BeforeHtmlPhase._insert_html_element()`（`parser.py:501-503` →
  `TreeBuilder.insert_root`，`treebuilder.py:323-326`）插入一个**隐含 `<html>` 根**
  （同时进 `open_elements` 和 `document`），再由 `reset_insertion_mode()`
  （`parser.py:229-270`）把栈底节点按容器名映射到插入模式；`container="body"` 与
  默认 `"div"` 对本样例都落到 `in body`，实测两棵片段树注释落点一致。
- **`get_fragment()` 不返回隐含 html 本身**：新建 `DocumentFragment` 包装，调用
  `self.open_elements[0].reparent_children(fragment)`（`treebuilder.py:448`；
  搬运逻辑 `treebuilder.py:158-175`，连 `.text` 与子节点一起搬），返回
  `fragment._element`。

## 2. 文档类型与三条相同注释：在哪个插入阶段进入何处

实验原文 `D`（三条注释字面完全相同 `ARCHIVE-MAINT`，分别在根前、正文、根后）：

```html
<!-- ARCHIVE-MAINT -->
<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>归档文档</title></head>
<body>
<!-- ARCHIVE-MAINT -->
<h1>归档标题</h1>
<p>正文段落，含 <strong>加粗</strong> 与 <a href="/x">链接</a>。</p>
</body>
</html>
<!-- ARCHIVE-MAINT -->
```

从 `<body>…</body>` 切出的可独立解析片段输入：

```python
BODY_INNER = DOC.split("<body>", 1)[1].split("</body>", 1)[0]
# '\n<!-- ARCHIVE-MAINT -->\n<h1>归档标题</h1>\n<p>…</p>\n'
HTMLParser().parse_fragment(BODY_INNER, container="body")
```

通过包装 `TreeBuilder.insert_comment / insert_doctype` 实测到的插入事件
（`AUDIT_OUTPUT.txt:94-108`）：

| # | 节点 | 插入时 phase | 真实处理代码 | 写入目的地 | 在完整树返回根中的父级与顺序 |
|---|---|---|---|---|---|
| 1 | C1 根前注释（doctype 之前） | `InitialPhase` | `InitialPhase.process_comment` `parser.py:370-371` → `TreeBuilder.insert_comment` `treebuilder.py:336-337` | `tree.document`（`Document` 包装） | `DOCUMENT_ROOT > #comment`，顶层 child **1/4** |
| 2 | `<!DOCTYPE html>` | `InitialPhase` | `InitialPhase.process_doctype` `parser.py:373-469`；`insert_doctype` 调用在 `parser.py:386`；建节点 `treebuilder.py:328-334` / `187-194` | `tree.document` | `DOCUMENT_ROOT > <!DOCTYPE html public=None system=None>`，child **2/4**；随后 phase 切到 `before html`（`parser.py:469`） |
| 3 | C2 正文注释 | `InBodyPhase` | 基类 `Phase.process_comment` `parser.py:309-312`（InBody 未覆盖）→ `insert_comment(token, open_elements[-1])` | 当前打开节点 = 真实 `body` | `DOCUMENT_ROOT > html > body > #comment`，body 内 sibling 1/3 |
| 4 | C3 根后注释（`</html>` 之后） | `AfterAfterBodyPhase` | `AfterAfterBodyPhase.process_comment` `parser.py:2539-2540` → `insert_comment(token, tree.document)` | `tree.document` | `DOCUMENT_ROOT > #comment`，顶层 child **4/4**（在 `<html>` 之后） |

完整树 `DOCUMENT_ROOT` 的直接子节点顺序实测为：

```text
child#1: #comment('ARCHIVE-MAINT')
child#2: <!DOCTYPE name='html' public=None system=None>
child#3: {http://www.w3.org/1999/xhtml}html
child#4: #comment('ARCHIVE-MAINT')
```

根后注释为什么落在 Document 而不是 html：`</body>` 由 `InBodyPhase.end_tag_body`
（`parser.py:1191-1205`）把插入模式切到 `after body`（栈不弹）；`</html>` 由
`AfterBodyPhase.end_tag_html`（`parser.py:2424-2428`，非片段分支）切到
`after after body`；该阶段的注释处理器显式挂到 `tree.document`。

**注释槽位矩阵**（同文注释放在 5 个位置，完整树入口实测，`AUDIT_OUTPUT.txt:218-246`）：

| 槽位 | 插入阶段 | 父级链（从 `DOCUMENT_ROOT` 起） |
|---|---|---|
| P1 doctype 之前 | `InitialPhase` | `DOCUMENT_ROOT > comment`（1/3） |
| P2 doctype 与 `<html>` 之间 | `BeforeHtmlPhase`（`parser.py:509-510`，同样挂 document） | `DOCUMENT_ROOT > <!DOCTYPE> >`… 即 `DOCUMENT_ROOT > comment`（2/3，在 doctype 后） |
| P3 `<body>` 内 | `InBodyPhase` | `DOCUMENT_ROOT > html > body > comment` |
| P4 `</body>` 后、`</html>` 前 | `AfterBodyPhase`（`parser.py:2405-2408`，**显式挂 `open_elements[0]` 即 html**，源码注释明言 “appended to the `<html>` element here and not to whatever is currently open”） | `DOCUMENT_ROOT > html > comment`（html 内 3/3） |
| P5 `</html>` 之后 | `AfterAfterBodyPhase` | `DOCUMENT_ROOT > comment`（3/3） |

片段上下文的差异：`reset()` 不经过 `InitialPhase`，所以片段里出现 doctype 时走基类
`Phase.process_doctype`（`parser.py:314-315`），只记 `unexpected-doctype` 错误、
**不插入树**（实测错误记录 `[((1, 15), 'unexpected-doctype', {})]`）。正文片段里的
C2 等价注释在 `in body` 下挂到隐含 html，`get_fragment()` 后成为
`DOCUMENT_FRAGMENT` 的直接子节点（实测链 `DOCUMENT_FRAGMENT > #comment`）。

## 3. 选择根输出时发生什么

- **入口 A（默认 `parse`）**：`get_document(False)` 用
  `self.document._element.find("html" / "{xhtml}html")`（`treebuilder.py:441-443`）
  只把 `<html>` 元素作为返回值。`DOCUMENT_ROOT` 包装仍留在
  `parser.tree.document` 上；它的其他子节点——C1、doctype、C3——对调用方不可达。
  实测 A 的可达特殊节点只有 `html > body > #comment('ARCHIVE-MAINT')` 一条。
- **入口 B（`full_tree=True`）**：返回 `document._element` 本身，即库内部合成的
  `DOCUMENT_ROOT` ET 元素；doctype 与三条注释全部可达且顺序如上。它**不是**一个
  “Document 节点类型”的标准 DOM，而是一个 tag 字符串为 `DOCUMENT_ROOT` 的普通
  `xml.etree.ElementTree.Element`。
- **入口 C（片段）**：返回 tag 为 `DOCUMENT_FRAGMENT` 的合成 ET 根；它由
  `DocumentFragment` 包装的 `_element` 充当，内容是隐含 html 的子节点（含正文注释、
  h1、p 及其 text/tail），外层没有 html/body。
- **`namespace_html_elements` 与根选择无关**：它只在 `TreeBuilder.__init__`
  （`treebuilder.py:210-219`）设定 `default_namespace`，进而决定新建元素的 Clark tag
  （`treebuilder.py:339-345`、`360-368`）。它不会让 `find("html")` 找回文档级节点，
  也不会改变 `get_fragment` 的 reparent 行为。

## 4. 序列化实际保留了什么（真实路径：`xml.etree.ElementTree.tostring`）

tinyhtml5 包**只产出 ElementTree 树，不带 HTML 序列化器**；消费者“后续序列化”的
真实路径就是对返回的 ET 根调用 `ET.tostring`（docstring 也声明返回
`xml.etree.ElementTree.Element`）。实测三种根：

**入口 A 的 ET 序列化（成功；注释作为真正的 `ET.Comment` 原样保留在 body 原位）：**

```xml
<html:html xmlns:html="http://www.w3.org/1999/xhtml" lang="zh-CN"><html:head>
<html:meta charset="utf-8" />
<html:title>归档文档</html:title>
</html:head>
<html:body>
<!-- ARCHIVE-MAINT -->
<html:h1>归档标题</html:h1>
<html:p>正文段落，含 <html:strong>加粗</html:strong> 与 <html:a href="/x">链接</a>。</html:p>



</html:body></html:html>
```

- `html:` 前缀来自 CPython `ElementTree._namespace_map` 内置的
  `xhtml → html` 映射（不是 tinyhtml5 注册的）；元素以 XML 方言输出
  （void 标签自闭合、Clark 命名空间前缀）。
- 文本没有独立节点，存于 `.text/.tail`，顺序与交错关系被保留。注意 `</html>` 之后
  区域的空白 token 被 after-body/after-after-body 阶段重新路由进 body
  （`AfterAfterBodyPhase.process_space_characters` 委托 in-body，`parser.py:2579-2580`），
  最终累积成 `</p>` 的 tail——所以根序列化末尾出现 3 个空行；这是丢失的根外区域
  留在根里的“副作用痕迹”。

**入口 B 的 ET 序列化（裸 `<!DOCTYPE html>` 直接失败）：**

```text
ET.tostring(完整树（裸 <!DOCTYPE html>，无 public/system）) -> raised
  TypeError: cannot serialize None (type NoneType)
```

原因：`DocumentType` 把 token 的 `publicId/systemId` 无条件 `set` 到合成元素上
（`treebuilder.py:191-192`），而最常见的裸 doctype 这两个值是 `None`；ET 在序列化
属性值时才报错。带 PUBLIC/SYSTEM id 时不崩溃，但产物是**畸形的伪 doctype**：

```xml
<DOCUMENT_ROOT xmlns:html="..."><<!DOCTYPE> publicId="-//W3C//DTD HTML 4.01//EN"
systemId="http://www.w3.org/TR/html4/strict.dtd">html</<!DOCTYPE>><html:html>…</html:html></DOCUMENT_ROOT>
```

即合成的 `tag="<!DOCTYPE>"` 普通元素被写成 `<<!DOCTYPE> …>html</<!DOCTYPE>>`，
外面还套着 `DOCUMENT_ROOT`。也就是说：**完整树在树模型层面完整保留了 doctype
（名称、public/system、以及它驱动的 quirks 判定）和全部注释，但标准 ET 序列化路径
不能把它正确写成 HTML 文档**。仓库自己的树契约渲染器
`tests/test_tree_construction.py:18-31` 专门识别 `item.tag == ET.Comment` 与
`item.tag == "<!DOCTYPE>"` 并渲染成 `<!-- … -->` / `<!DOCTYPE html PUBLIC …>`，
证明这两类节点是树契约的一等公民——只是该渲染器是测试夹具，不是公开序列化 API。

**入口 C 的 ET 序列化（成功，但带合成包裹根与命名空间前缀）：**

```xml
<DOCUMENT_FRAGMENT xmlns:html="http://www.w3.org/1999/xhtml">
<!-- ARCHIVE-MAINT -->
<html:h1>归档标题</html:h1>
<html:p>正文段落，含 <html:strong>加粗</html:strong> 与 <html:a href="/x">链接</a>。</html:p>
</DOCUMENT_FRAGMENT>
```

**`namespace_html_elements=False` 的作用与回读保真度**：关闭命名空间后，A 的 ET
产物是朴素 HTML 方言 `<html lang="zh-CN"><head><meta …/><title>…</title></head>
<body><!-- ARCHIVE-MAINT -->…</body></html>`，可被 tinyhtml5 干净回读（旧文件恢复
实验即走此路径）。而默认命名空间的 `html:` 方言串若再喂给 HTML 解析器，词法标签名
变成字面 `html:html`，解析器会补出隐含 html/head/body，注释虽仍能找到，父级链却
变成 `html > body > html:html > html:body > #comment`（实测）。消费者把“切换
namespace 设置后序列化长相/回读变了、但 doctype 和外层注释依旧缺失”都归到同一个
设置上，实际是混淆了**标签命名空间方言**与**根选择/解析上下文**两件事。

审计脚本内置的契约感知导出器 `html_contract_serialize`（`audit_entry_points.py`）
按节点真实类型导出，B 的结果完整还原原文顺序：

```html
<!-- ARCHIVE-MAINT --><!DOCTYPE html><html lang="zh-CN"><head>…</head><body>
<!-- ARCHIVE-MAINT -->…</body></html><!-- ARCHIVE-MAINT -->
```

A 只导出 `<html>` 子树（1 条正文注释、无 doctype），C 只导出片段内容（无
`DOCUMENT_FRAGMENT` 外壳）。这说明信息一直都在树里，缺的是“选对入口 + 配对
序列化规则”。

## 5. 同一 parser 续读与前树复核（实测）

用**同一个** `HTMLParser` 先解析 `D` 的完整树，再解析第二份文档 `D2`
（`<!DOCTYPE html>…<!-- SECOND-DOC-MARKER --><p>第二份文档…</p>`，走默认根）：

- 第一次返回的完整树根契约指纹解析前后均为 `bb3cfdcb98beabf0`（sha256 前 16 位），
  指纹不变；
- 第二次解析后 `parser.tree.document._element is tree_doc1` 为 `False`——
  `reset()` → `TreeBuilder.reset()`（`treebuilder.py:222-231`）新建了 `Document`，
  `parser.errors` 清空（`parser.py:85`），tokenizer 重建（`parser.py:74`）；
- 续读之后再遍历 `tree_doc1`，仍是 C1 注释 / doctype / html>body>C2 / C3 四个节点，
  父级链与顺序不变；
- 第二次返回的新根只含 `html > body > #comment('SECOND-DOC-MARKER')`。

结论：`HTMLParser` 可安全连续解析；**每次 `parse*` 都会重置 parser 内部树状态，
但已返回的 ET 根是独立树，可随时复核**。调用方应持有并保存“返回的根元素”，
不要试图通过 `parser.tree.document` 回看前一次文档。

## 6. 交付：调用选择表

| 消费者需求 | 应选入口（按真实调用） | 返回根 / 视图声明 | 能拿到的 doctype 与注释 | 序列化注意 |
|---|---|---|---|---|
| **公开预览 / 既定正文树接口**：只要页面 `<html>` 子树，保持既有行为 | `tinyhtml5.parse(source)`（等价 `HTMLParser(True).parse(source)`，`full_tree=False`） | `{xhtml}html`（正文入口视图） | 仅 `<html>` 内节点：head/body、**正文注释 C2**、文本、属性；**无 doctype、无根前 C1 / 根后 C3** | `ET.tostring` 可直接用（默认 `html:` 前缀 XML 方言）；要朴素 HTML 串用 `namespace_html_elements=False` 或自写 HTML 序列化 |
| **审核 / 归档需要完整节点**：文档头 doctype、根前与根后维护注释、准确父级与顺序 | `HTMLParser(namespace_html_elements=…).parse(source, full_tree=True)`；模块面可用 `tinyhtml5.parse(source, full_tree=True)`（建议在统一门面里显式暴露，不要依赖 `**kwargs` 透传） | `DOCUMENT_ROOT`（完整树视图） | **全部**：doctype（名称/public/system）+ C1（Document 顶层首位）+ C2（body 内）+ C3（Document 顶层末位），顺序与插入阶段一致 | **不能直接对该根裸调 `ET.tostring`**：裸 doctype 触发 `TypeError: cannot serialize None`；带 id 时输出 `<<!DOCTYPE>…>html</<!DOCTYPE>>` 与 `DOCUMENT_ROOT` 外壳。须用认识 `ET.Comment`/`"<!DOCTYPE>"` 节点的契约序列化器（参照 `tests/test_tree_construction.py:18-31` 与本审计脚本 `html_contract_serialize`） |
| **局部正文 / innerHTML 类片段**：从 body（或 table/td/tr/select 等上下文）构造可独立解析片段 | `HTMLParser().parse_fragment(markup, container="body")`（表格等传对应容器名；默认 `"div"`） | `DOCUMENT_FRAGMENT`（片段视图），子节点为隐含栈底根的子节点 | 片段内注释按插入阶段落在片段根或具体元素；**片段中的 doctype 被丢弃**（`unexpected-doctype`） | `ET.tostring` 可用但带 `<DOCUMENT_FRAGMENT>` 外壳与命名空间前缀；导出 HTML 时应输出其子节点 |
| **同一 parser 批量/连续解析多份文档** | 同一 `HTMLParser` 实例反复调用上述任一入口 | 每次返回各自的根 | 每次只反映当次输入；前一次返回的根独立保留、可复核（实测指纹不变） | 序列化各自的返回根即可；`parser.errors`、`parser.encoding` 只保留最近一次 |
| **读取旧的“仅有根输出”文件**（当年只保存 `parse()` 的 `<html>` 序列化） | `tinyhtml5.parse(Path(file))` 或 `parse(file_text)` | `{xhtml}html` | 可恢复 `<html>` 子树全部内容（含正文注释 C2、head/body 结构、文本与属性；朴素方言回读保真） | 见第 7 节；不要期待从该文件还原文档级节点 |

审核规则可据此明确声明自己看到的是**完整树**（`full_tree=True` 的 `DOCUMENT_ROOT`）
还是**正文入口**（默认 `<html>` 根）；公开预览端继续走正文入口，仍保留原先允许的
正文注释与结构；审核端按已批准视图从同一原文取附加节点。

## 7. 从“仅有根输出”的旧文件还能恢复什么

实验：把入口 A 在 `namespace_html_elements=False` 下的 ET 序列化写入
`$TMPDIR/fb58642_old_root_only.html`（内容只有 `<html>…<!-- ARCHIVE-MAINT -->…</html>`），
再用 `tinyhtml5.parse(Path)` 读回（`AUDIT_OUTPUT.txt:267-290`）：

**可以恢复**

- 完整的 `<html>` 子树：`<head>`（meta/charset、title 等）、`<body>` 结构、
  h1/p/strong/a 等元素、全部属性与文本（`.text/.tail` 顺序）；
- 落在 `<html>` 内部的注释——本样例即正文 C2，实测回读链
  `html > body > #comment('ARCHIVE-MAINT')`，h1/p/strong/a 各命中 1；
- 若旧文件是 `namespace_html_elements=False` 的朴素 HTML 序列化，可干净回读为
  等价树；若是默认命名空间的 `html:` XML 方言，注释与内容仍可找回，但前缀标签会被
  HTML 词法当成字面标签名并补出隐含根，结构不完全等价。

**不可恢复（根输出在 `get_document(False)` 时已被裁掉，旧文件里不存在）**

- 文档类型 `<!DOCTYPE html>` 及其 public/system id，以及它在解析期驱动的
  `compatibility_mode`（no-quirks/quirks/limited-quirks，只存在于
  `parser.compatibility_mode`，`parser.py:86`，不写入返回树）；
- 根前 C1 与根后 C3 两条文档级注释，以及它们相对 doctype/`<html>` 的父级
  （Document）与顺序（顶层 1/4、4/4）；
- 由于三条注释字面完全相同，旧根里即使有一条同文注释，也**无法据正文节点推断**
  原文是否还有根外副本、各在什么位置、父级是谁（题设反例）；
- 解析错误列表 `parser.errors` 与编码探测信息 `parser.encoding`（`parser.py:111-119`）
  不随根输出持久化。
- 唯一的间接痕迹：根外区域附近的空白 token 可能被重新路由进 body 的 text/tail
  （本样例 `</p>` tail 累积了 4 个换行），但这不能还原注释或 doctype。

因此，归档合规若要求审核员看到文档头与根外维护注释，旧根文件只能支撑“正文视图”；
附加节点必须从**原始归档原文**用完整树入口（或在写入侧改为持久化 `full_tree=True`
产物 + 契约序列化）重新获取。

## 8. 统一入口的最小落地建议（不改解析行为）

1. 新增显式门面，把三个决策做成具名参数，例如
   `parse_html(source, *, context="document", container="body", view="root",
   namespace=True)`：`context="document"` 走 `HTMLParser.parse`，
   `context="fragment"` 走 `parse_fragment`；`view="root"|"document"|"fragment"`
   对应 `get_document(False/True)` 与 `get_fragment`。现有 `tinyhtml5.parse`
   保持默认 `root` 视图不变，兼容所有既有消费者。
2. 返回值带视图/来源声明（或结果对象暴露 `.root`、`.view`、`.parser`），
   让审核与预览两条导出规则能按表第 6 节选择并在日志/审核规则中声明视图。
3. 随门面提供契约序列化函数（doctype 合成节点 → 真实 `<!DOCTYPE …>`；
   `ET.Comment` 原样；`DOCUMENT_ROOT/DOCUMENT_FRAGMENT` 按选项决定是否输出外壳；
   命名空间策略与序列化方言保持一致），并在文档中写明“不要把 `full_tree=True`
   的 `DOCUMENT_ROOT` 直接交给裸 `ET.tostring`”。
4. 数据迁移：旧根文件按正文视图读取；需要完整节点的审核视图对原始原文重解析，
   不尝试从根文件反推文档级节点。

## 9. 复现与产物

- `audit_entry_points.py`：自包含实验脚本（仅依赖标准库、tinyhtml5 与仓库测试里的
  契约序列化器），含 34 项断言（入口形状/父子链/顺序/序列化成败/矩阵/复用指纹/
  旧文件恢复），退出码 0。
- `AUDIT_OUTPUT.txt`：本次运行的完整实测记录。
- `ENTRY_POINTS_AUDIT.md`：本报告。
- 未修改 `tinyhtml5/` 包内任何代码；基线
  `.venv/bin/python -m pytest -q -o addopts= tests/test_tokenizer.py`
  为 6791 passed / 15 xfailed。
