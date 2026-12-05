# Mustache 业务段落 → 可调用视图辅助方法：迁移判定报告

所有数据均来自本仓库真实渲染（`ruby migration_lab/experiment.rb`，输出存档于
`migration_lab/experiment_output.txt`），并与官方基线一致（`partial_test.rb` 11 项、
`mustache_test.rb` 75 项全过）。

## 1. 当前两个渲染入口与各自的上下文

`Mustache#render`（`lib/mustache.rb:116`）把上下文存放在 `Mustache::Context` 的一个
**栈** `@stack` 里（`lib/mustache/context.rb:14`），取值从栈顶向下找、命中即返回
（`fetch`，`lib/mustache/context.rb:111`），所以“最近的帧覆盖同名的下层值”。

| 入口 | 调用形态 | 上下文栈（顶→底） | 调用对象（`mustache_in_stack`） |
|---|---|---|---|
| 视图入口 | `view.render(template, hash)` | `[hash 帧, view 实例]` | 该 `Mustache` 子类实例 |
| 哈希入口 | `Mustache.render(template, hash)`（内部 `new.render`，`lib/mustache.rb:96`） | `[hash 帧, 通用 Mustache 实例]` | 通用 `Mustache`，无子类方法/`partial` 覆写 |

要点（实测，见输出 §2）：

- 两个入口的 section 与内部 partial 都在**同一个上下文栈**里解析 `{{flavor}}`；
  当 hash 帧与视图方法同名时，hash 帧在栈顶，**hash 值胜出**（`HASH-FRAME-VALUE`
  覆盖 `A-VIEW-METHOD`）。没有冲突 hash 时才落到视图方法值（§3b）。
- partial 的**模板源码**始终经调用对象解析：`Context#partial` →
  `mustache_in_stack.partial(name)`（`lib/mustache/context.rb:26`、`lib/mustache.rb:189`）。
  视图入口拿到子类覆写的 `VIEW-PARTIAL`；哈希入口没有子类，走通用文件解析器，得到磁盘上的
  `DISK-PARTIAL`，且不设 `template_path` 时静默渲染成空串。

## 2. 合成视图：同名异值

两个同键 `flavor`、不同值的视图（`experiment.rb` 的 `LabView`）：

- 视图 A 的方法 `#flavor => "A-VIEW-METHOD"`；视图 B 的方法 `#flavor => "B-VIEW-METHOD"`。
- 另用一个压栈 hash 帧携带同键异值 `flavor: "HASH-FRAME-VALUE"`，制造真正的同名冲突。

## 3. 三条对照（视图入口，存在同名 hash 帧，实测 §1）

| 对照 | helper 写法 | helper 收到的原始片段 | 有效上下文 / 谁的值 | 产生的文本 | helper 执行次数 |
|---|---|---|---|---|---|
| 1a 主动求值 eager | `lambda { \|raw\| render(raw, flavor: 自选) }` | 未渲染原文 `"BIZ flavor={{flavor}} ; {{> shared_partial}}\n"` | helper 自己 `render` 时压入的帧在栈顶，值=**`HELPER-CHOSE-A`**（不读外层 hash） | 无残留标签的最终串 `BIZ flavor=HELPER-CHOSE-A ; VIEW-PARTIAL[flavor=HELPER-CHOSE-A]` | 1 |
| 1b 保留原文 preserve | `lambda { \|raw\| "PRESERVED{#{raw}}" }` | 同一份未渲染原文 | 引擎用 `ctx.dup` 再渲染，栈顶 hash 胜出，值=**`HASH-FRAME-VALUE`** | 先返回带标签的 `PRESERVED{...{{flavor}}...}`，再由引擎渲染成 `...HASH-FRAME-VALUE...` | 1 |
| 1c 假分支 false | section 键返回 `nil`（也可用 `^` 反向段） | 不调用，无原文 | 不适用 | 段体整体跳过：`BEFORE\nAFTER` | **0** |

partial 与调用对象各用哪个值：

- **partial 里的 `{{flavor}}`**：与 section 同栈解析。1a 随 helper 自选帧=
  `HELPER-CHOSE-A`；1b 随外层 hash=`HASH-FRAME-VALUE`。
- **partial 的源码来源（调用对象）**：两种模式都由视图 A 的 `#partial` 覆写提供，
  即 `VIEW-PARTIAL`；与值解析是两条独立路径。
- 反向段/假分支（`on_inverted_section`，`lib/mustache/generator.rb:145`）只做 nil/false/
  空集合判断，**根本不触发 Proc**，所以 1c 业务 helper 零执行。

## 4. 两个入口分别用哪份上下文（实测 §2）

| 维度 | 视图入口 `view.render` | 哈希入口 `Mustache.render` |
|---|---|---|
| 业务 helper 形态 | 视图方法返回的 lambda，可访问视图状态/其它方法 | hash 里的裸 `Proc`，无视图可访问 |
| `flavor` 来源 | 栈顶 hash 优先，否则视图方法 | 只能来自 hash |
| partial 源码 | 子类 `#partial` 覆写（`VIEW-PARTIAL`） | 通用文件解析器（`DISK-PARTIAL`），无路径则空串 |
| 再渲染上下文 | `ctx.dup`（§2c：新对象、共享同一 `@stack` 数组，浅拷贝） | 同样 `ctx.dup` |

`ctx.dup` 实测：dup 出的是**新 Context 对象**，但 `@stack` 数组 `equal?` 为真（共享），
所以再渲染读到的仍是同一批帧和同值；这正是 section lambda 的默认契约
（`on_section`，`lib/mustache/generator.rb:103`：`Template.new(v.call(raw)).render(ctx.dup)`）。

## 5. 同一模板实例跨两个项目（实测 §3）

`Mustache::Template.new(...)` 只建一个对象（object_id 在 A、B 间相同），分别交给两个视图渲染：

| 项目 | 实际传入 helper 的原始片段 | 有效上下文（栈） | partial 解析者 | 产生的文本（flavor） |
|---|---|---|---|---|
| A | `"BIZ flavor={{flavor}} ; {{> shared_partial}}\n"` | `[Hash(flavor=A-HASH-FRAME), LabView A]` | LabView A | `...A-HASH-FRAME... VIEW-PARTIAL[...A-HASH-FRAME]` |
| B | 完全相同的原始片段 | `[Hash(flavor=B-HASH-FRAME), LabView B]` | LabView B | `...B-HASH-FRAME... VIEW-PARTIAL[...B-HASH-FRAME]` |

去掉冲突 hash 后（§3b）：A 回落到 `A-VIEW-METHOD`、B 回落到 `B-VIEW-METHOD`。
结论：**共享的只是已编译模板对象**；上下文、调用视图、partial 解析器、helper 全是每项目独立，
不存在跨项目串值。`Template#render` 首次编译后重写自身方法（`lib/mustache/template.rb:34`），
但编译产物与项目数据无关，复用安全。

## 6. 重复调用时业务 helper 是否执行不止一次（实测 §4）

框架只缓存“编译后的模板”和 partial 模板（`lib/mustache/context.rb:37`），**不缓存 lambda 结果**：

| 场景 | 实测执行次数 | 说明 |
|---|---|---|
| 无记忆化，同一视图渲染 3 次 | 3 | 每次 `#banner_preserve` 都新建一个 lambda |
| 记忆化（`test/fixtures/lambda.rb` 模式：lambda 内缓存结果）渲染 3 次 | 1 | 注意用 `lambda` 不是 `proc`，否则二次 `return` 抛 `LocalJumpError` |
| 单次渲染内，返回文本被 `ctx.dup` 再渲染 | 1 | 再渲染不回头调用 section lambda，无递归 |
| 单模板内同段出现 2 次 | 2 | 按出现处各调用一次，框架不去重 |

## 7. 迁移判定表

| 调用特征（按真实调用链，不看最终字符串） | 能否直接迁移 | 处置 |
|---|---|---|
| 仅返回未渲染/可再渲染文本，依赖外层上下文由引擎 `ctx.dup` 解析，无内部 `render`、无视图状态读取（对照 1b） | 可直接迁移 | 抽成返回 lambda 的视图方法，保持“保留原文”契约 |
| 内部主动 `render(raw, 自选上下文)`、读视图方法/实例状态/外部资源（对照 1a） | 可迁移但需单独评审 | 显式记录其自选上下文与额外业务读取；不能当作普通 1b 链路 |
| 假分支/反向段，键为 nil/false（对照 1c） | 不迁移为 helper | 保留为反向段 `^`；helper 本就不会执行，迁移反而改变语义 |
| 哈希入口 `Mustache.render` 的裸 Proc，需要子类方法或自定义 partial | 不能直接迁到视图 helper | 先改为视图入口，或把所需值/partial 全部以 hash 数据提供 |
| 同一 `Template` 实例跨项目复用 | 可安全复用 | 仅共享编译模板；每项目保留独立视图承载 helper、partial 与同名值 |

**何时必须保留独立视图（不能合并成一个共享 helper/视图）：**

- 两项目同键异值（A/B 的 `flavor` 不同），或同名键在不同项目由视图方法 vs hash 提供；
- 任一项目覆写了 `#partial`（partial 源码经调用对象解析，合并会拿错 partial）；
- helper 是视图方法、依赖实例状态或其它方法——哈希入口没有这个调用对象；
- 任一项目运行在 `static_lambdas: true`（见 §8），契约不同。

**怎样识别“额外的业务读取”（不要被相同最终字符串骗过，实测 §5：eager 与 preserve
输出逐字节相同 `result=[SAME]` 却是两条链）：**

1. helper 体内出现 `render(...)`/嵌套渲染——主动求值，读的是它自选的上下文；
2. helper 调用了视图上的其它方法或读取实例变量/外部服务（DB、HTTP、配置、环境）；
3. helper 对同名键的取值与外层栈不一致（如 1a 取 `HELPER-CHOSE-A` 而非 `HASH-FRAME-VALUE`）；
4. 经过自定义 `#partial` 或自定义 `#escape`——经调用对象的额外分派；
5. 触发计数：同段多处按处计数、无记忆化跨渲染重复执行——有副作用或昂贵读取时必须记忆化；
6. 受本地安全级别影响：默认 `context_access_security_level = 2`
   （`lib/mustache/settings.rb:12`），级别 ≥3 拦继承方法、≥4 拦一切方法访问
   （`lib/mustache/context.rb:147`），方法型 helper 在高级别下会被拒，需改用 hash 数据。

## 8. 迁移前提：lambda 契约（实测 §6）

对同一模板 `{{#seg}}raw-{{flavor}}-tag{{/seg}}`，helper 返回 `GOT[<入参>]+{{flavor}}`：

| 选项 | helper 实参 | 最终输出 | 含义 |
|---|---|---|---|
| 默认 dynamic | `"raw-{{flavor}}-tag"`（未渲染原文） | `GOT[raw-DYN-tag]+DYN` | 收到原文，返回值里的新 `{{flavor}}` 被再渲染成 `DYN` |
| `static_lambdas: true` | `"raw-STA-tag"`（已渲染文本） | `GOT[raw-STA-tag]+{{flavor}}` | 收到已渲染文本，新 `{{flavor}}` 原样保留、**不再渲染** |

两条契约相反（`lib/mustache/generator.rb:110`），本报告的迁移结论只适用于默认 dynamic 选项；
若某项目启用了 `static_lambdas`，必须保留独立视图并单独评估，不能套用同一 helper。
