# PaperTrail 只读恢复计划（安全审阅前置验证）

目标：在**不更新当前业务数据**的前提下，回答安全审阅的三个问题——
PaperTrail 能恢复哪些历史字段、批准如何绑定到具体差异、哪些条目在当前状态下
真的可以进入下一阶段。所有结论先在本地 SQLite 测试表上用三个对照场景验证。

## 运行

```sh
# 从仓库根目录或任意目录执行均可；脚本自包含、无需网络
sh .feedback/recovery/run_local_check.sh
```

脚本会：

1. 在 `.feedback/recovery/out/recovery_test.sqlite3` 重建 `case_records` 与标准
   `versions` 表，构造三个场景（每次运行先删库重建，结果确定性可复现）。
2. 用 `Recovery::PlanBuilder` 生成只读计划（`Version#reify(dup: true)` 仅内存重建），
   产出 `out/recovery-plan.md`（人读计划）与 `out/recovery-plan.json`（机读计划）。
3. 模拟“计划后当前记录又更新”，用 `Recovery::Gate` 复核并产出三态结论。
4. 在主库的**副本** `out/recovery_apply_drill.sqlite3` 上演练受绑定保护的
   `Recovery::Applier`（伪造指纹被拒、A 凭匹配指纹恢复成功、B/C 被闸门拒绝、
   C 收窄字段后可恢复），37 项断言全部通过才以 0 退出。
5. 调用 CLI `verify`（对主库重做只读闸门）与 `reify`（单独查看 A/C 目标版本的
   历史投影），输出 `out/verify-gates.json`、`out/reify-preview-A.json`、
   `out/reify-preview-C.json`。

依赖：Ruby 4.x、`.feedback/vendor` 内的 ActiveRecord 8.1.4.1 / PaperTrail 17.0.0
（本仓库 `lib/`）、`sqlite3` gem。`sqlite3-2.10.2-arm64-darwin` 已从本机离线缓存
装入 `.feedback/vendor/ruby/4.0.0`；若该 gem 缺失，脚本会尝试从
`/Users/apple/.bundle/cache/...` 或同机 feedback 包缓存离线安装。

仅跑原始基线（与本工具无关）：

```sh
BUNDLE_FROZEN=true .feedback/bundle-env exec ruby -Ilib .feedback/offline-test.rb
```

## 三个对照场景与结论

| 条目 | 构造 | 计划时 | 复核时 | 能否进入下一阶段 |
| --- | --- | --- | --- | --- |
| `SEC-280-A` | 事故版本 v7（`batch-svc-280` 把 `status/severity/owner` 从 `confirmed/high/lin` 改成 `closed/low/unassigned`）；计划后当前行未变 | `READY` | `READY` | ✅ 可：字段全部可 reify，且 reify 值与 `object_changes` 的 before 两两一致 |
| `SEC-280-B` | 同样的事故（目标 v11）；计划生成后值班官 `duty-officer-chen` 又把记录更新为 `reopened/chen`（v12） | `READY` | `BLOCKED_DRIFT` | ⛔ 不可按旧批准执行：受影响批准字段 `status`、`owner` 已漂移，旧指纹失效，须重审并重新出计划 |
| `SEC-280-C` | 历史早于 `material_ref` 列（先建表、写 C 的全部版本，再 `ALTER TABLE ADD COLUMN material_ref`）；请求批准 `status/severity/material_ref`（目标 v3） | `BLOCKED_MISSING_MATERIAL` | 同左 | ⛔ 按原范围不可：`material_ref` 不在目标快照、也不在任何同族版本中；`status/severity` 可恢复。收窄批准范围到这两个字段后计划即 `READY` 并演练通过 |

最新一次运行的带真实哈希/时间戳的计划见 `out/recovery-plan.md`；
机读全量证据见 `out/recovery-report.json`。

## 计划如何让批准绑定实际变化

- 每个条目绑定一个 `plan_fingerprint = sha256(canonical({
  plan_schema, request_id, item_key, item_id, target_version_id, target_event,
  approved_fields(排序), baseline_fingerprint, proposed_values }))`。
  计划 JSON 的 `binding_payload` 允许任何人重算核对（运行器已对三条目重算断言）。
- `baseline_fingerprint` 覆盖计划时刻的**原始存储行**（经 `SELECT *` 取未类型
  转换值）加上该记录最新 `versions.id`；任何后续更新都会改变它。
- 目标版本另存 `object_sha256`，复核时检测版本载荷是否被改动。
- 批准必须回传该 `plan_fingerprint`。`Recovery::Applier` 写入前依次检查：
  1.  fresh `Gate` 为 `READY`（防漂移/缺项/版本篡改）；
  2.  批准指纹与计划指纹完全一致（防批准张冠李戴）；
  3.  每个批准字段在目标快照中可恢复；
  然后**只赋值批准字段**（值来自当时重新 `reify(dup: true)` 的投影，而非信任
  计划文本），用 `PaperTrail.request(whodunnit: "recovery-apply:<approver>")`
  保存，产生新的 PaperTrail 版本，并逐字段回读校验。

## 漂移重审规则（对应“当前记录另有更新时要重审受影响的变更”）

`Gate` 对计划基线行与当前行做逐列 diff：

- 任一批准字段当前值与 T0 不同 → `BLOCKED_DRIFT`，报告列出
  `字段: 基线值 → 当前值` 与 `approved_drift_fields`；
- 仅非批准字段变化也会使基线指纹失配，保守阻断并提示重核影响面；
- 处置流程：拉取计划后新增的版本（`versions.id > baseline.latest_version_id`），
  人工裁决新变更与拟恢复值的合并/取舍 → 重新生成计划（新指纹）→ 重新批准。
  旧指纹的批准不得用于执行。

## 单独使用 reify

不经过本工具的计划框架，也可以直接用 PaperTrail 原生 API 做只读预览：

```ruby
version = PaperTrail::Version.find(7)
projection = version.reify(dup: true)   # 内存中的历史记录，不保存
projection.status                        # => "confirmed"（事故前值）
version.changeset                        # => {"status" => ["confirmed", "closed"], ...}
```

或用 CLI：

```sh
GEM_HOME=.feedback/vendor/ruby/4.0.0 ruby .feedback/recovery/recovery_plan.rb reify \
  --db .feedback/recovery/out/recovery_test.sqlite3 --version-id 7
```

语义要点（来自本仓库 PaperTrail 17 源码）：update 版本的 `object` 存的是
**本次更新前**的全量属性镜像，所以“撤销某次坏更新”的标准目标就是那条坏更新
版本本身的 `reify`；create 版本不写 `object`（其新增值在 `object_changes`）。

## 迁移到真实应用

本目录的 `CaseRecord`/`case_records` 是对照夹具；规划逻辑只依赖 AR 与
PaperTrail 公开 API。接入真实系统时：

1. 用应用自己的 versioned 模型替换 `CaseRecord`（表名、字段白名单来自审批单）；
2. 目标版本 id 由事故版本定位（通常是写入错误值的那条 update 版本）；
3. 审批单 = `request` 哈希（`request_id`、`reviewer`、每条目 `case_no`/
   `target_version_id`/`approved_fields`）；
4. 先在真实库的**只读副本/快照**上跑 `PlanBuilder` + `Gate`，把
   `recovery-plan.md/json` 交安全审批；批准回传 `plan_fingerprint` 后，
   执行阶段才调用 `Applier`，且执行前闸门会再次读取生产当前状态。

## 文件

- `recovery_plan.rb` — 库 + CLI：`PlanBuilder`、`Gate`、`Applier`、`Markdown`、`reify/verify`。
- `run_scenarios.rb` — 三场景夹具、37 项断言、产物生成与执行器演练。
- `run_local_check.sh` — 一键复跑（含 CLI 复核与 reify 预览）。
- `out/` — 最近一次运行产物（计划、JSON 报告、两个 SQLite 库、CLI 输出）。
