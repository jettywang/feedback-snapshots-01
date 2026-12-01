# PaperTrail 审批状态改动 · 本地归因核对

本目录是一份**可离线重跑的归因核对**：用仓库自带的真实 PaperTrail 源码（`../lib`）
+ ActiveRecord 8.1 + SQLite，在一个虚构审批库上复现“两个版本显示同一个操作者名称”
的现场，并沿 **事件回调 → 请求作用域 → 版本持久化** 路径把三层证据对齐。

- 核对报告（每次运行重新生成）：[`out/reconciliation.md`](out/reconciliation.md)
- 机器可读结果：[`out/reconciliation.json`](out/reconciliation.json)
- 三层原始证据：[`out/source_ledger.json`](out/source_ledger.json)（各来源提供值）、
  [`out/persistence_trace.json`](out/persistence_trace.json)（`save!` 边界快照）、
  [`out/db_dump.json`](out/db_dump.json)（独立直读版本表）
- SQLite 库：[`data/approval_attribution.sqlite3`](data/approval_attribution.sqlite3)

## 一键复跑

```sh
bash audit/run.sh                 # 幂等：删库重建，25 项断言全过则退出码 0
bash audit/recheck_sqlite_cli.sh  # 不经 Ruby，用 /usr/bin/sqlite3 独立复核表内实际值
```

也可以直接用本机 Homebrew Ruby 运行（脚本会自举 `GEM_PATH` 并重执行自身）：

```sh
/opt/homebrew/opt/ruby/bin/ruby audit/run_attribution_audit.rb
```

环境完全离线：ActiveRecord/ActiveSupport/RequestStore 等来自任务预置的
`../.feedback/vendor/ruby/4.0.0`；SQLite 驱动 `sqlite3-2.10.2-arm64-darwin`
（预编译原生扩展，内置 SQLite 3.54.1）放在 [`gemhome/`](gemhome)，无需 `gem install`、
无需网络。需要 Ruby ≥ 3.2（实测 Ruby 4.0.7 / arm64-darwin）。`run.sh` 与脚本自举
逻辑会在缺少 `LANG` 的最小环境（如 `env -i`）下自动补一个 UTF-8 locale，避免中文
工作区路径触发 RubyGems 编码冲突；已验证 `env -i HOME=... PATH=... bash audit/run.sh`
与直接 `env -i ... ruby audit/run_attribution_audit.rb` 均可 25/25 通过。

## 场景设计（虚构人物与单据）

| 场景 | 单据 | 形态 | 请求作用域设置 | 模型 `meta` | 结果版本 |
| --- | --- | --- | --- | --- | --- |
| S1 | `APV-20261120-1001` | 普通更新（HTTP 请求） | `whodunnit="林岚"` + `controller_info`（含碰撞键 `actor_label="林岚"`、`request_id` 等） | `actor_label` Proc 读 `approver_name` → `林岚`；另有常量标记 `model_meta_tag` | versions id=1：`whodunnit=林岚`，控制器列齐全 |
| S2 | `APV-20261120-1002` | 嵌套请求作用域内更新 | 外层 `whodunnit="林岚"` + 外层 `controller_info`（`actor_label="林岚"`，与模型同值）；内层仅 `whodunnit="沈策"` | 同上，解析值 `林岚` | versions id=2：`whodunnit=沈策`（最内层），`actor_label=林岚` 与外层 `request_id` 保留 |
| S3 | `APV-20261120-1003` | 会回滚的更新 | 同 S1（`req-20261120-1003`） | 同上 | 事务内 `raise` 回滚：审批仍 `submitted`，versions 无该行 |
| S4 | `APV-20261120-1004` | 后台任务（独立线程，等价作业进程） | 不设置任何 `PaperTrail.request` 变量 | `actor_label` → 单据 `approver_name="林岚"` | versions id=3（item_id=4）：`whodunnit=NULL`，`actor_label=林岚`，控制器列全 NULL |

碰撞字段 `actor_label` 由**模型声明**与**外层请求 `controller_info`** 同时提供且显示值
相同（都是虚构审批专员“林岚”）。另有合并顺序探针 P1–P3 直接调用真实
`PaperTrail::Events::Update#data`（只组装、不落库）证明：模型 meta 先写入、
`controller_info` 后 `data.merge` 覆盖同名键；同值时持久化列无法自证来源，异值时
控制器值胜出。

## 归因结论（与报告一致）

- **S1（普通请求）能确认责任方**：`versions.whodunnit` 非空且与请求设置点、
  `save!` 边界快照三方一致。该列在库中唯一来源是
  [`lib/paper_trail/events/update.rb:30`](../lib/paper_trail/events/update.rb#L30)
  的 `PaperTrail.request.whodunnit`。控制器元数据列（`request_id/channel/ip`）也与
  来源台账逐字一致，执行上下文=HTTP 请求 `req-20261120-1001`。
- **S2（嵌套作用域）说明作用域语义与“同名”陷阱**：`Request.with` 进入时深拷贝保存
  整个 store、退出时 `set(before)` 恢复（[`lib/paper_trail/request.rb:80`](../lib/paper_trail/request.rb#L80)）；
  内层只覆盖 `:whodunnit` 时，外层 `controller_info` 的其余键（含碰撞字段）在回调时
  仍生效。于是该行 `whodunnit=沈策` 而 `actor_label=林岚`——名称类元数据不等于 PT
  官方操作者。
- **S3（回滚）没有版本可归因**：Version INSERT 在 `after_update` 回调内、与审批
  UPDATE 同一事务，随 `ROLLBACK` 一起撤销；PT 的 `after_rollback` 只做
  `versions.reset`（[`lib/paper_trail/model_config.rb:114`](../lib/paper_trail/model_config.rb#L114)、
  [`lib/paper_trail/record_trail.rb:18`](../lib/paper_trail/record_trail.rb#L18)）。
  边界 trace 记录到一次 `save!` 尝试（曾分配 id=3），但表中无行，且该 rowid 随后被
  S4 复用——跨层配对必须用 `item_id`。
- **S4（后台任务）只能确认执行上下文与字段的模型来源，不能确定自然人责任人**：
  新线程的 RequestStore 为空（RequestStore 按 `Thread.current` 存储），版本行
  `whodunnit=NULL`；`actor_label="林岚"` 是模型 meta 从业务表 `approver_name`
  回显的标签，语义是“单据登记的归属人”，不是执行时认证的身份。独立台账记录了作业类
  `ApprovalAutoTransitionJob`、批次 `JOB-BATCH-20261120-7781`、pid/线程，只能确认
  执行上下文是该后台任务；在真实事故中若缺少作业调度日志/运行身份，**责任人资料不足，
  不能确定**。S1 与 S4 的 `actor_label` 同为“林岚”，正是题述“两个版本显示同一个
  操作者名称”的误判来源。

## 证据分层（脚本严格区分）

1. **各来源提供的值** — 场景代码设置的 `whodunnit`、`controller_info`、模型
   `has_paper_trail(meta:)` 声明及其按库规则解析出的值：`out/source_ledger.json`。
2. **持久化边界的值** — 只读 prepend `PaperTrail::Version#save!` 观测到的
   Version 属性与回调瞬间 `PaperTrail.request` 实时状态：`out/persistence_trace.json`。
   观测器仅记录后原样 `super`，不改变任何写入。
3. **实际写入版本表的值** — 脚本另开 `SQLite3::Database` 直连查询；
   `recheck_sqlite_cli.sh` 再用系统 `sqlite3` CLI 做第三方案复核：`out/db_dump.json`
   与 `out/sqlite_cli_recheck.txt`。

三层中 3 条存活版本的归因列逐列一致（脚本断言 `mismatches=0`）。

## 行为保真声明

- 未修改 `../lib` 下任何 PaperTrail 源码，未改 PT 全局配置（序列化仍为库默认 YAML、
  版本错误行为仍为 `:legacy`）。
- 审计脚本只做：建表/造数、按库的公开 API（`PaperTrail.request`、`has_paper_trail`）
  驱动场景、只读观测、独立查询与报告生成。
- `audit/gemhome` 仅存放离线可用的 sqlite3 预编译 gem；`data/` 下的 SQLite 文件可随时
  删除，重跑 `bash audit/run.sh` 会完整重建。

## 文件清单

- `run_attribution_audit.rb` — 主核对脚本（自举 gem 路径、建库、四场景、探针、断言、出报告）
- `run.sh` — 复跑入口（自动选择 Homebrew Ruby）
- `recheck_sqlite_cli.sh` — 系统 sqlite3 CLI 独立复核
- `gemhome/` — 离线 sqlite3 gem（规格 + 预编译原生扩展）
- `data/approval_attribution.sqlite3` — 虚构审批 SQLite 库（运行后生成/重建）
- `out/` — 报告与三层 JSON 证据、控制台与 CLI 复核留存
