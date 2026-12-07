# CSS 编码继承对照（tinycss2，全程离线）

## 材料

- 主样式 A：`@charset "utf-8"`，字节按 utf-8 落盘，本地 `@import "shared.css"`。
- 主样式 B：`@charset "gb18030"`，字节按 gb18030 落盘，引用同一份片段。
- 共享片段：同一小段 GB18030 字节资料，含一条 ASCII 声明与一条多字节选择器。
- 每次引用都把主样式实际选中的 `Encoding` 作为 `environment_encoding` 传入下一次解析。

归档的原始字节文件：

- `main-a.css`
- `main-b.css`
- `f1-no-declaration.css`
- `f2-charset-gb18030.css`
- `f3-bom-utf8-on-gb-bytes.css`
- `f4-protocol-utf8.css`
- `f5-standalone.css`
- `f6-charset-utf16le-edge.css`

## 逐层结果

| 层级/变体 | 引用路 | 协议编码 | 传入环境编码 | 实际编码 | 决定来源 | ASCII | 多字节核对 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 主样式 A | （顶层） | - | - | utf-8 | 自身 @charset | 不适用 | 正确解释(主样式A) |
| 主样式 B | （顶层） | - | - | gb18030 | 自身 @charset | 不适用 | 正确解释(主样式B) |
| 片段 f1-no-declaration | 经主样式 A 引用 | - | utf-8 | utf-8 | 主样式A 环境编码 | 一致 | 替换符U+FFFD x8 |
| 片段 f2-charset-gb18030 | 经主样式 A 引用 | - | utf-8 | gb18030 | 片段自身 @charset | 一致 | 正确解释(颜色红) |
| 片段 f3-bom-utf8-on-gb-bytes | 经主样式 A 引用 | - | utf-8 | utf-8 | 片段自身 BOM | 一致 | 替换符U+FFFD x8 |
| 片段 f4-protocol-utf8 | 经主样式 A 引用 | utf-8 | utf-8 | utf-8 | 协议层(外部元数据) | 一致 | 替换符U+FFFD x8 |
| 片段 f6-charset-utf16le-edge | 经主样式 A 引用 | - | utf-8 | utf-8 | 片段自身 @charset | 一致 | 替换符U+FFFD x8 |
| 片段 f1-no-declaration | 经主样式 B 引用 | - | gb18030 | gb18030 | 主样式B 环境编码 | 一致 | 正确解释(颜色红) |
| 片段 f2-charset-gb18030 | 经主样式 B 引用 | - | gb18030 | gb18030 | 片段自身 @charset | 一致 | 正确解释(颜色红) |
| 片段 f3-bom-utf8-on-gb-bytes | 经主样式 B 引用 | - | gb18030 | utf-8 | 片段自身 BOM | 一致 | 替换符U+FFFD x8 |
| 片段 f4-protocol-utf8 | 经主样式 B 引用 | utf-8 | gb18030 | utf-8 | 协议层(外部元数据) | 一致 | 替换符U+FFFD x8 |
| 片段 f6-charset-utf16le-edge | 经主样式 B 引用 | - | gb18030 | utf-8 | 片段自身 @charset | 一致 | 替换符U+FFFD x8 |
| 片段 f5-standalone | 无引用，独立解析 | - | - | utf-8 | 算法默认 UTF-8 | 一致 | 替换符U+FFFD x8 |

## 决策表（可按引用关系复查）

tinycss2 判定优先级（见 `tinycss2/bytes.py`）：
协议编码 → 起始 `@charset`（utf-16 标签强制转 utf-8）→ 环境编码（即引用方传入）→ 兜底 UTF-8；
BOM 在 `webencodings.decode` 内覆盖该层 fallback。

| 片段变体 | 自带材料 | 经 A(utf-8) 实际编码 | 经 B(gb18030) 实际编码 | 本地决定来源 | 缺来源时最多确认到 |
| --- | --- | --- | --- | --- | --- |
| f1-no-declaration | 无 BOM、无 @charset、无协议头 | utf-8 | gb18030 | 环境编码（随引用方变化） | 片段无任何自带声明，只能确认它接受引用方传入的编码；来源缺失则退回 UTF-8 |
| f2-charset-gb18030 | `@charset "gb18030"` | gb18030 | gb18030 | 片段自身 @charset | 片段自带 @charset，无需外部来源即可确认到 gb18030 |
| f3-bom-utf8-on-gb-bytes | UTF-8 BOM（内容字节仍是 gb18030） | utf-8 | utf-8 | 片段自身 BOM | BOM 是字节内证据，可独立确认到 utf-8；@charset/环境均被覆盖 |
| f4-protocol-utf8 | 无自带声明，协议头 charset=utf-8 | utf-8 | utf-8 | 协议层(外部元数据) | 只有拿到协议头 charset 才能确认；留档若缺该元数据，最多退回 @charset/环境判定 |
| f5-standalone | 无任何材料，独立解析 | utf-8（独立） | - | 算法默认 UTF-8 | 无引用关系、无自带声明、无协议信息，最多只能确认到算法兜底 UTF-8 |
| f6-charset-utf16le-edge | `@charset "utf-16le"`（规范特例） | utf-8 | utf-8 | 片段自身 @charset | 字面写 utf-16le，但规范强制按 utf-8 解码，可确认到 utf-8 而非 utf-16le |

## 结论

- 默认从哪一路来：片段无自带材料时（f1），实际编码完全由引用它的主样式决定——
  经 A 得 utf-8，经 B 得 gb18030；同一份字节资料因此出现两种解释。
- 自带材料优先：f2 的 @charset、f3 的 BOM、f4 的协议头都使 A/B 两路结果收敛，
  不再随引用方变化。
- ASCII 声明在所有结果中逐字相同；多字节选择器仅在 gb18030 解释下还原为“颜色红”，
  按 utf-8 解释时出现 U+FFFD 替换符，可据此核对真实解码路径。
- 无任何来源时（f5），连引用关系都不存在，最多只能确认到 tinycss2 的算法兜底 UTF-8。
