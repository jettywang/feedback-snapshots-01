# 旧规则/声明入口迁移到 tinycss2 块内容入口：执行对照

- 被测库：工作区内 `tinycss2` 1.5.1（源码路径 `tinycss2/`）
- 运行环境：Python 3.12.11，`.venv/bin/python`
- 复现命令：

```sh
.venv/bin/python migration_audit/migration_compare.py
```

该命令读取 `migration_audit/sample.css`，生成：

- `migration_audit/audit-result.json`：全部入口的节点、错误、序列化、祖先链和往返检查
- `migration_audit/review-index.csv`：9 个审阅节点的类别、坐标、祖先路径和迁移处置

聚焦回归：

```sh
.venv/bin/python -m pytest -q -o addopts= \
  tests/test_tinycss2.py \
  -k 'blocks_contents or declaration_list or serialize_declarations or one_rule or rule_list'
# 53 passed
```

完整仓库基线也已运行：`17120 passed in 4.26s`。

## 1. 选用的本地合法片段

文件：`migration_audit/sample.css`。PostCSS 8.5.13 也将其解析为同一棵规则树，未报语法错误。

```css
.demo {
  color: #20242a;
  font-size: 16px;

  @media (min-width: 480px) {
    color: #0b5fff;
    &:hover {
      color: #ffffff;
    }
  }

  &:focus {
    outline: 2px solid #0b5fff;
  }
}
```

片段同时覆盖：

- 外层普通声明：`color`、`font-size`
- 嵌套条件规则：`@media (min-width: 480px)`
- 条件块内声明：`color: #0b5fff`
- 嵌套样式：`&:hover`、`&:focus`
- 嵌套样式内声明：`color`、`outline`

## 2. 三种读取角色的实际结果

### 2.1 完整规则：读取整个片段

使用完整规则入口，而不是块内容入口：

```python
outer_rule = parse_one_rule(source, skip_comments=True)
```

实际结果：

| 项目 | 结果 |
|---|---|
| 节点 | `QualifiedRule` |
| 位置 | `1:1` |
| prelude | `.demo ` |
| 错误 | 无 `ParseError` |
| 重新序列化 | `outer_rule.serialize() == source.rstrip("\n")` 为 `true` |
| 审阅类别 | `outer-complete-rule` |

对照入口：

- `parse_rule_list(source)` 与 `parse_stylesheet(source)` 对该单规则片段返回同一个外层 `QualifiedRule`，并保留末尾空白节点；默认参数下 `serialize(nodes) == source` 为 `true`。
- 把整个片段直接传给 `parse_blocks_contents(source)` 也会通过内部“先按声明尝试、失败后恢复为规则”的逻辑得到同一个 `QualifiedRule`，外加末尾 `WhitespaceToken`。但这只是兼容行为；`parse_blocks_contents` 的契约是“块内容”，不能替代 `parse_one_rule` 对额外输入的拒绝语义。
- 若把外层块文本误传给 `parse_one_rule`，会得到 `ParseError`：`12:3 extra-input: Expected a single rule, got literal after the first rule.`

结论：**外层完整规则的现有定位规则应继续留在规则/样式表入口，不应整体改走块内容入口。**

### 2.2 外层块内容：读取 `.demo { ... }` 内部

推荐直接传入外层规则已持有的组件值，以保留原始行列：

```python
outer_nodes = parse_blocks_contents(outer_rule.content)
```

也可以传 `serialize(outer_rule.content)` 得到的块文本；审计确认该文本与源文件第一个 `{` 到最后一个 `}` 之间的内容完全相同。

默认保留空白且直接传 `outer_rule.content` token 列表时，顶层列表共 9 个节点，坐标保持原文件基准：

| 顺序 | 节点类型 | 坐标（原文件） | 内容 |
|---:|---|---:|---|
| 1 | `whitespace` | `1:8` | 外层 `{` 后的 `\n  ` |
| 2 | `declaration` | `2:3` | `color: #20242a` |
| 3 | `whitespace` | `2:18` | 分号后的 `\n  ` |
| 4 | `declaration` | `3:3` | `font-size: 16px` |
| 5 | `whitespace` | `3:19` | 分号后的 `\n\n  ` |
| 6 | `at-rule` | `5:3` | `@media (min-width: 480px)` |
| 7 | `whitespace` | `10:4` | `@media` 闭合后的 `\n\n  ` |
| 8 | `qualified-rule` | `12:3` | `&:focus { ... }` |
| 9 | `whitespace` | `14:4` | focus 闭合后的换行 |

若改为解析 `serialize(outer_rule.content)` 字符串，节点顺序和语义坐标在本片段中不变；但首个空白 token 会以切片起点记录为 `1:1`，因为外层 `.demo {` 前缀不在切片内。

使用 `skip_whitespace=True` 后只剩 4 个语义节点：

```text
declaration      2:3  color
declaration      3:3  font-size
at-rule          5:3  @media
qualified-rule  12:3  &:focus
```

新入口在该合法片段上的错误数组为空。默认参数下：

```python
serialize(outer_nodes) == serialize(outer_rule.content)
# true
```

注意序列化语义：

- `Declaration.serialize()` 只输出 `color: #20242a`，不带结尾分号。
- `tinycss2.serialize(declaration_list)` 会在每个 `Declaration` 后补 `;`。
- `QualifiedRule.serialize()` / `AtRule.serialize()` 使用其原始 `content` token 列表，保留源码中的分号和缩进。
- 使用 `skip_whitespace=True` 会丢失顶层空白，输出不再等于原始排版文本；不能把“跳过空白后的序列化相等”作为定位等价证据。

### 2.3 内层块内容：读取 `@media { ... }` 内部

先从外层块结果中找到 `AtRule`：

```python
media = next(
    node for node in outer_nodes
    if node.type == "at-rule" and node.lower_at_keyword == "media"
)
inner_nodes = parse_blocks_contents(media.content)
```

通过 token 列表读取时，坐标仍是原文件坐标：

| 节点类型 | 原文件坐标 | 内容 |
|---|---:|---|
| `whitespace` | `5:30` | `@media {` 后的 `\n    ` |
| `declaration` | `6:5` | `color: #0b5fff` |
| `whitespace` | `6:20` | 分号后的 `\n    ` |
| `qualified-rule` | `7:5` | `&:hover { ... }` |
| `whitespace` | `9:6` | hover 闭合后的 `\n  ` |

`skip_whitespace=True` 的语义结果为：

```text
declaration      6:5  color
qualified-rule   7:5  &:hover
```

错误数组为空，且 `serialize(inner_nodes) == serialize(media.content)` 为 `true`。

若改为把 `serialize(media.content)` 当独立字符串重新解析，行列会相对该切片重置：

| 审阅项 | token 列表路径（推荐） | 独立切片字符串路径 |
|---|---:|---:|
| `@media` 内声明 `color` | `6:5` | `2:5` |
| `&:hover` 嵌套规则 | `7:5` | `3:5` |

原因是切片第一个字符是外层 `@media {` 后的换行；重新分词后该换行成为切片第 1 行末尾，后续行号整体前移。需要原始定位时，应优先传 `node.content`，或自行做切片偏移映射。

`parse_blocks_contents` 只解析当前块的一层直接内容。`media.content` 和 `hover.content` 仍然是 component-value 列表；要得到 `8:7` 的 `color: #ffffff`，必须再调用一次：

```python
hover_children = parse_blocks_contents(hover.content)
# [Declaration(color: #ffffff) @ 8:7]
```

## 3. 审阅项、祖先位置和旧入口对照

完整机器可读索引见 `migration_audit/review-index.csv`。下表坐标均以 `sample.css` 原文件为准。

| 审阅项 | 审阅类别 | 新入口节点 | 祖先位置链 | 旧入口实际行为 | 迁移判定 |
|---|---|---|---|---|---|
| `.demo` | 外层完整规则 | `QualifiedRule` `1:1` | root | `parse_one_rule` / `parse_rule_list` 同为 `QualifiedRule` | 沿用根规则定位 |
| `color: #20242a` | 外层声明 | `Declaration` `2:3` | `.demo` | 旧 `parse_declaration_list` 同为 `Declaration` | 名称、值、坐标定位可沿用 |
| `font-size: 16px` | 外层声明 | `Declaration` `3:3` | `.demo` | 旧声明列表同为 `Declaration` | 可沿用 |
| `@media (...)` | 嵌套条件规则 | `AtRule` `5:3` | `.demo` | 旧声明列表顶层也返回同一 `AtRule` | 关键字、prelude、坐标可沿用；需增加递归 |
| `color: #0b5fff` | 条件块内层声明 | `Declaration` `6:5` | `.demo > @media@5:3` | 旧声明列表解析 `@media` 文本时返回该声明，但切片坐标为 `2:5` | 字段定位可沿用；必须固定坐标基准 |
| `&:hover { ... }` | 嵌套样式规则 | `QualifiedRule` `7:5` | `.demo > @media@5:3` | 旧声明列表返回 `ParseError invalid @3:5`；旧规则列表把它和前一条声明吞成一个大 `QualifiedRule` | **必须新增节点分支和祖先索引，不能沿用错误分类** |
| `color: #ffffff` | 嵌套样式内声明 | `Declaration` `8:7` | `.demo > @media@5:3 > qualified-rule@7:5` | 对 `hover.content` 再走旧声明解析可得到同一 `Declaration` | 递归后可沿用声明定位 |
| `&:focus { ... }` | 外层嵌套样式规则 | `QualifiedRule` `12:3` | `.demo` | 旧外层声明列表返回 `ParseError invalid @12:3`；旧外层规则列表第二项为同一 `QualifiedRule` | **必须新增 `QualifiedRule` 分支并重审错误策略** |
| `outline: ...` | 嵌套样式内声明 | `Declaration` `13:5` | `.demo > qualified-rule@12:3` | 对 `focus.content` 走旧声明解析可得到同一 `Declaration` | 递归后可沿用声明定位 |

旧声明入口在本片段中的实际错误只有两类：

```text
outer block: 12:3 invalid
Expected <ident> for declaration name, got literal.

inner media slice: 3:5 invalid
Expected <ident> for declaration name, got literal.
```

它们分别对应 `&:focus` 和 `&:hover`。新块内容入口在内部先尝试声明解析；发现块结构后恢复为 `QualifiedRule`，该试探性错误不会出现在最终返回列表中。

## 4. 同文不同类：生成文本相同，审核节点种类不同

### 4.1 最小可复核碰撞组

以下本地片段同时包含普通声明和嵌套条件规则：

```css
color: red;
@media (min-width: 400px) {
  color: blue;
}
```

审计脚本中的 `same_text_serialization_collision` 固定了这组用例。实际结果：

| 读取入口 | 顶层机器分类 | 重新序列化 | 与输入文本相同 |
|---|---|---|---|
| `parse_blocks_contents(text)` | `Declaration color @1:1`；`AtRule media @2:1` | `color: red;\n@media (min-width: 400px) {\n  color: blue;\n}\n` | `true` |
| `parse_rule_list(text)` | 一个 `QualifiedRule @1:1` | 与输入完全相同 | `true` |

两种树的 `serialize(...)` 字符串逐字符相等：

```text
new_blocks_serialization == old_rule_list_serialization: true
```

但机器审核所依据的节点种类完全不同：

- 新块内容树把 `color: red` 审成**块内声明**，把 `@media` 审成**条件 at-rule**，其块内 `color: blue` 可递归为内层声明。
- 旧规则列表树把首个 token `color` 当作 qualified rule 的起始，一直扫描到第一个 `{}` 块，也就是 `@media` 的块。于是：
  - `color: red; @media (min-width: 400px) ` 进入 `QualifiedRule.prelude`；
  - `@media` 的花括号块变成这个 `QualifiedRule` 自己的 `content`；
  - `@media` 内的 `color: blue` 变成该 QRule 块中的原始 token；
  - 结果中没有 `AtRule` 节点。

因此，**序列化文本往返一致只证明 token 保真，不证明审阅类别等价。** 平台若仍按旧规则列表的 `node.type == 'qualified-rule'` 定位块内容，就会把声明和条件规则按“外层选择器/规则”审核。

在完整 `sample.css` 中，同一现象出现两次：

- 旧 `parse_rule_list(outer_body)` 返回两个 QRule：`2:3` 的大 QRule 吞掉 `color`、`font-size` 和整个 `@media`；`12:3` 是 `&:focus`。列表序列化仍等于外层块文本。
- 旧 `parse_rule_list(media_body)` 返回一个 QRule `2:5`，其 prelude 包含 `color: #0b5fff;` 和 `&:hover` 选择器，其 block 是 `&:hover` 的块；列表序列化仍等于 `@media` 块文本。

### 4.2 另一组“同文本、错误 vs 嵌套规则”

同一嵌套样式文本：

```css
&:hover {
  color: #ffffff;
}
```

三种入口结果：

| 入口 | 结果 | 序列化 |
|---|---|---|
| `parse_blocks_contents(text)` | `QualifiedRule @1:1` | 与输入相同 |
| `parse_one_rule(text)` | `QualifiedRule @1:1` | 与输入相同 |
| `parse_declaration_list(text, skip_whitespace=True)` | `ParseError invalid @1:1` | `serialize(nodes)` 抛出 `TypeError: Can not serialize <ParseError invalid>` |

这组说明：从旧声明列表迁到块内容后，同一源码位置会从“解析错误/可能被拦截”变为“合法嵌套规则”。依赖旧错误码或“声明列表不应出现块”的审阅规则必须重新确认。

## 5. 可执行迁移适配器

推荐把“解析 + 祖先索引”集中在一个适配函数中，平台审阅规则只消费稳定的 `ReviewItem`：

```python
from dataclasses import dataclass, field
from tinycss2 import parse_blocks_contents, parse_one_rule, serialize
from tinycss2.ast import AtRule, Declaration, ParseError, QualifiedRule


@dataclass
class ReviewItem:
    item_id: str
    category: str
    node_type: str
    line: int
    column: int
    ancestor_path: tuple[str, ...]
    target: str
    node: object = field(repr=False)


def index_block_content(nodes, ancestors=()):
    items = []
    for node in nodes:
        if isinstance(node, ParseError):
            items.append(ReviewItem(
                item_id=f"error@{node.source_line}:{node.source_column}",
                category="parse-error",
                node_type="error",
                line=node.source_line,
                column=node.source_column,
                ancestor_path=ancestors,
                target=node.kind,
                node=node,
            ))
            continue

        if not isinstance(node, (Declaration, AtRule, QualifiedRule)):
            continue

        label = f"{node.type}@{node.source_line}:{node.source_column}"
        path = ancestors + (label,)

        if isinstance(node, Declaration):
            target = node.lower_name
            category = (
                "nested-style-declaration"
                if any(x.startswith("qualified-rule@") for x in ancestors)
                else "inner-conditional-declaration"
                if any(x.startswith("at-rule@") for x in ancestors)
                else "outer-declaration"
            )
        elif isinstance(node, AtRule):
            target = node.lower_at_keyword
            category = "nested-conditional-rule"
        else:
            target = serialize(node.prelude).strip()
            category = "nested-style-rule"

        items.append(ReviewItem(
            item_id=label,
            category=category,
            node_type=node.type,
            line=node.source_line,
            column=node.source_column,
            ancestor_path=ancestors,
            target=target,
            node=node,
        ))

        if isinstance(node, (AtRule, QualifiedRule)) and node.content is not None:
            items.extend(index_block_content(parse_blocks_contents(node.content), path))

    return items


outer_rule = parse_one_rule(source, skip_comments=True)
review_items = index_block_content(
    parse_blocks_contents(outer_rule.content),
    ancestors=("outer-complete-rule:.demo@1:1",),
)
```

迁移调用规则：

1. 文档根和“一条完整规则”仍用 `parse_stylesheet` / `parse_rule_list`（根列表）/ `parse_one_rule`。
2. 任意 `QualifiedRule.content` 或带块 `AtRule.content` 的**直接块内容**，改用 `parse_blocks_contents(node.content)`。
3. 不要再对块内容调用旧 `parse_declaration_list` 来假设只有声明；也不要对块内容调用旧 `parse_rule_list` 并把首个 token 后的第一个块当作当前规则块。
4. 每一层规则/at-rule 都递归建立祖先路径；tinycss2 AST 不提供 parent 指针。
5. 优先传递 token 列表而不是重新序列化后的字符串，以保留原始行列。
6. 错误节点要进入平台自己的错误策略；新入口可恢复的嵌套规则不会作为错误返回。

## 6. 现有定位规则的沿用边界

### 可以直接沿用（机械等价范围）

- 外层完整规则定位：`.demo` 的 `QualifiedRule` 类型、`1:1` 坐标、prelude 序列化和整树往返在新旧根规则入口一致。
- 普通声明字段定位：`Declaration.name`、`lower_name`、`value`、`important`、起止坐标在同一条 token 流上不变。
- 顶层条件 at-rule 定位：`AtRule.at_keyword` / `lower_at_keyword`、`prelude`、`content` 和 `5:3` 坐标不变。
- 已基于原始文件行号/列号的定位规则：只要迁移后从一次完整解析的 `rule.content` token 树递归，坐标基准不变。
- 基于 `tinycss2.serialize(nodes)` 的列表级文本快照：默认保留空白且所有直接声明带分号时，本片段三层序列化均往返通过。

### 需要适配后沿用

- 审阅规则中的 `node.type == "declaration"` 分支：保留声明检查，但消费来源从旧声明列表改为块内容递归索引。
- `node.type == "at-rule"` 分支：保留 `@media` 等条件规则检查，但增加对 `node.content` 的递归。
- 祖先位置规则：从“入口返回的扁平列表”改为显式 `ancestor_path`；至少区分外层规则、条件块、嵌套样式及其声明。
- 序列化快照：区分 `node.serialize()` 与 `serialize(list)`，并固定 `skip_whitespace` / `skip_comments` 参数。

### 必须重新确认（不能直接继承旧结论）

- 任何把旧 `parse_rule_list` 结果用于**块内容**的定位规则：同文碰撞证明其节点切分不同，旧“规则选择器位置”可能实际覆盖声明和内层 at-rule。
- 任何把旧 `parse_declaration_list` 的 `ParseError` 当作嵌套样式非法的规则：`&:hover`、`&:focus` 在新入口是合法 `QualifiedRule`。
- 任何使用独立切片字符串行列的定位器：必须增加原始偏移映射；本报告已给出 `7:5 → 3:5` 的行号漂移实例。
- 平台审阅策略中“每个块只能有声明”或“每个列表项必须是 Declaration/AtRule”的假设：需要加入 `QualifiedRule` 类别。
- 对未知 at-rule（如 `@keyframes`、`@supports`）和更深层嵌套的白名单：本次片段只覆盖 `@media` 和两层嵌套，上线前应用平台真实语料再跑同一审计。
- 业务审阅结论（属性是否允许、值是否合规、嵌套是否被目标浏览器支持）不在本次解析迁移批准范围内；本次只批准节点定位和分类映射的可复核范围。

## 7. 独立批准范围

以下批准仅针对 `migration_audit/sample.css`、tinycss2 1.5.1、Python 3.12.11 和上述“一次完整解析 + token content 递归 + 原始坐标”路径。

**批准沿用的定位项（8 个后代节点 + 1 个根规则）：**

1. `qualified-rule@1:1`：保留外层完整规则定位。
2. `declaration@2:3`：保留 `color` 声明定位与值检查输入。
3. `declaration@3:3`：保留 `font-size` 声明定位与值检查输入。
4. `at-rule@5:3`：保留 `@media` 条件规则定位。
5. `declaration@6:5`：保留条件块内 `color` 声明定位，祖先链必须包含 `at-rule@5:3`。
6. `qualified-rule@7:5`：批准按新 `nested-style-rule` 类别接入；旧错误/旧大 QRule 结论不得沿用。
7. `declaration@8:7`：保留 `&:hover` 内 `color` 声明定位。
8. `qualified-rule@12:3`：批准按新 `nested-style-rule` 类别接入；旧声明入口错误结论不得沿用。
9. `declaration@13:5`：保留 `&:focus` 内 `outline` 声明定位。

**批准的判定依据：**

- `audit-result.json.roundtrip_checks` 中 6 项全部为 `true`。
- 新路径三个读取角色均无未恢复 `ParseError`。
- `review-index.csv` 为每个节点提供稳定 ID、类别、坐标和祖先链。
- 聚焦 tinycss2 测试 53 项通过。
- 同文碰撞组已固定为回归用例：相同序列化文本在旧规则列表下是一个 `QualifiedRule`，在新块内容下是 `Declaration + AtRule`。

**批准边界：**

- 不批准把根规则入口整体替换为 `parse_blocks_contents`。
- 不批准把旧块内容 `parse_rule_list` 的节点类别映射直接搬到新审阅模型。
- 不批准忽略坐标基准变化；独立切片坐标必须映射回原文件。
- 不自动批准业务规则结果或真实平台全量语料；上线前需用平台真实 CSS 快照重跑 `migration_compare.py` 同款索引和差异报告。

## 8. 建议的迁移验收用例

至少把以下三类加入平台回归集：

1. **纯声明块**：`color: red; font-size: 16px;` —— 新旧声明节点应一致。
2. **声明 + 条件规则**：第 4.1 节碰撞片段 —— 断言新树为 `Declaration + AtRule`，并断言旧规则列表同文不同类的差异已被适配层隔离。
3. **声明 + 条件规则 + 嵌套样式**：当前 `sample.css` —— 断言 9 个审阅 ID、坐标、祖先链和零错误；特别断言 `&:hover@7:5`、`&:focus@12:3` 是 `qualified-rule`，不再产生旧声明入口的 invalid error。
