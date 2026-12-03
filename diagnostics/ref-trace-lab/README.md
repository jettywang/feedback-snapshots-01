# check-jsonschema 本地 `$ref` 诊断实验室

当配置校验失败时，`check-jsonschema` 的文本报告只给出规则位置（例如
`instance.json::$.quota: 3 is less than the minimum of 10`），看不到这条规则
实际来自哪一份引用文件、同一模式里哪些条件分支根本没有进入。本目录提供一套
**可复跑**的诊断，沿本地引用链和验证报告记录三件事：

1. 实际执行的引用来源（哪份物理文件被真正打开、读到了什么内容）；
2. 缓存复用（`ResourceCache` 与 `referencing.Registry` 两层缓存的命中/未命中）；
3. 因错误停下的验证阶段（异常类型链与中止位置）。

环境：`check-jsonschema 0.40.0`、`jsonschema 4.26.0`、`referencing 0.37.0`，
Python 3.12，仓库内可编辑安装（`.venv`）。

## 目录结构

```
ref-trace-lab/
├── README.md
├── run_diagnostics.sh        # 可复跑编排（7 个运行场景）
├── summarize.py              # JSONL -> report/evidence.md
├── tracer/
│   └── sitecustomize.py      # PYTHONPATH 注入的探针，只在 REFTRACE_FILE 存在时生效
├── fixtures/
│   ├── schemas/policy.schema.json   # 条件规则：按实例 profile 路由引用
│   ├── rules/{alpha,beta,gamma}/constraint.json  # 不同目录下的同名约束
│   └── instances/*.json
├── traces/                   # 每个运行一份 JSONL 事件流
├── runs/                     # 每个运行的命令行、stdout/stderr、退出码
└── report/evidence.md        # 按实例整理的证据汇总（生成物）
```

## 条件规则设计

`policy.schema.json` 的顶层 `allOf` 含三个 `if/then`，按实例的 `profile`
常量选择分支，每个 `then` 用相对路径 `$ref` 指向 **不同目录里的同名文件**
`constraint.json`：

| 实例 `profile` | 条件结果 | 进入的引用 |
| --- | --- | --- |
| `alpha` | 第 1 个 `if` 为真 | `rules/alpha/constraint.json`（在 `then.allOf` 里引用两次） |
| `beta`  | 第 2 个 `if` 为真 | `rules/beta/constraint.json` |
| `gamma` | 第 3 个 `if` 为真 | `rules/gamma/constraint.json` |

三个 `if` 都没有 `else`。条件为假时 `then` 子模式不会被校验，其中的 `$ref`
因此是惰性、不求值的——文件即使存在于目录中也不会被打开。

## 如何复跑

```bash
# 运行全部场景（结束时自动把 chmod 000 的文件恢复为 0644）
bash diagnostics/ref-trace-lab/run_diagnostics.sh

# 重新生成证据报告
.venv/bin/python diagnostics/ref-trace-lab/summarize.py

# 单独复跑某一个场景：runs/<run>.cmd 是自包含的 bash 命令
bash diagnostics/ref-trace-lab/runs/run-04-entered-ref-unreadable.cmd
```

探针通过 `PYTHONPATH=tracer` 加载 `sitecustomize.py`，不改 check-jsonschema、
jsonschema、referencing 的任何源码；不设置 `REFTRACE_FILE` 时探针完全静默。

## 探针记录的事件（JSONL）

| 事件 | 含义 |
| --- | --- |
| `audit.open.attempt` / `open.enter` / `open.ok` / `open.error` | CPython 审计钩子与 `builtins.open` 双层记录的物理打开，含 `PermissionError`(errno 13) |
| `ref.read.enter` / `ref.read.ok` / `ref.read.error` | `ParserSet.parse_file` 真正读取并解析的引用文件，含磁盘 sha256 与解析后内容 sha256 |
| `resourcecache.check/hit/store` | check-jsonschema `ResourceCache`（进程内、每校验器一份）的命中与写入 |
| `registry.lookup` / `registry.retrieve.ok/error` | `referencing.Registry.get_or_retrieve` 的注册表命中或惰性检索 |
| `ref.eval.enter/ok/error` | `Resolver.lookup` —— 只有真正进入的 `$ref` 才会出现 |
| `keyword.if.decision` / `branch.enter` / `keyword.ref.enter` | 条件分支判定（then/else/none）与 `$ref` 关键字进入点 |
| `phase.enter` / `phase.abort` | 阶段标记：`build.metaschema`（建校验器时的元模式校验噪音）、`validator.build`、`validate`、`run` |

“是否求值”采用严格观测口径：仅当存在 `validate` 阶段的 `ref.eval.enter`
事件才算该引用被求值；仅当存在指向该文件的 `open.ok`/`ref.read.ok` 才算被读取。
**文件出现在目录里不构成参加校验的证据。**

## 场景与结论（详见 `report/evidence.md`）

- `run-01-baseline`：单进程三个实例（两个 alpha、一个 beta）。alpha 约束只在
  首次 `MISS` 时物理打开一次，随后进程内 4 次全部 `HIT`（含同实例内第二次
  `$ref` 与第二个 alpha 实例）；beta 独立 `MISS` 后打开另一份同名文件；
  gamma 零打开、列为未求值。
- `run-02-rerun-cold`：同样命令再跑一个新进程，缓存从空开始（`cache_size=0`
  的 `MISS` 重现）。本地引用没有磁盘缓存，跨进程不共享。
- `run-03-normal-failure`：普通校验失败。报告只显示规则位置
  `$.quota: 3 is less than the minimum of 10`；追踪证明该 `minimum: 10`
  实际来自 `rules/beta/constraint.json`（sha256 可核对），且校验正常完成后
  才以 `_Exit(1)` 退出、实例结果仍被报告。
- `run-04-entered-ref-unreadable`：把实际会进入的
  `rules/beta/constraint.json` 设为 `chmod 000`。事件链为
  `open.error(PermissionError,13)` → `Unretrievable(cause PermissionError)`
  → `Unresolvable(cause Unretrievable)`，check-jsonschema 在
  `SchemaChecker._run` 捕获并输出 `Failure resolving $ref within schema`，
  **在实例校验阶段中止、任何实例结果报告之前** `_Exit(1)`。
- `run-05-unentered-ref-ignored`：同样把 gamma 文件设为 `chmod 000`，但只喂
  alpha/beta 实例。gamma 分支条件为假、无 `else`，追踪中没有任何 gamma 的
  `ref.eval`/`open` 事件，运行以 0 通过——证明不可读文件未被求值就无影响。
- `run-06a/06b`：对照实验。gamma 文件可读时进入分支并通过；不可读时同样在
  实例校验阶段以相同异常链中止。两者对照证明 run-05 的通过是“分支未进入”
  而非权限问题被吞掉。

## 关键源码依据

- 本地引用检索与进程内缓存：`src/check_jsonschema/schema_loader/resolver.py`
  中 `create_retrieve_callable` / `ResourceCache`（`if full_uri in cache: return ...`）。
- 物理打开：`src/check_jsonschema/parsers/__init__.py` 的 `ParserSet.parse_file`
  使用内建 `open(path, "rb")`。
- 惰性 `$ref` 与条件分支：`.venv/.../jsonschema/_keywords.py` 的 `ref`、`if_`
  （`if` 为假且无 `else` 时不会 `descend` 到 `then`）。
- 注册表缓存与异常包装：`.venv/.../referencing/_core.py` 的
  `Registry.get_or_retrieve`（检索异常包成 `Unretrievable`）、
  `Resolver.lookup`（再包成 `Unresolvable`）。
- 中止点：`src/check_jsonschema/checker.py` 的 `_run` 捕获
  `NoSuchResource/Unretrievable/Unresolvable` 后 `_fail(...)` 抛 `_Exit(1)`。
