# 校验模式发布流程 · 完整演练报告

- 工单：FB-20261204-WORK-58393
- Run：`run-20261204T015034-eaad87`
- 开始（本地）：2026-12-04T01:50:34+08:00
- 演练工具：`drills/mode-release/bin/drill.py` + 仓库真实 `check-jsonschema` CLI

## 1. 演练目标与结论

团队把校验模式先入库、流水线升级后再核验实物。本演练用真实 CLI 组合验证了发布流程的三个值班状态与三条证据链：

- **配置没过**：`fixtures/bad-config.json` 被现役模式拒绝（CLI 退出码 1），证明实例问题与模式生命周期是两件事。
- **模式待审核**：候选 `release-candidate` 两层元模式通过后进入 `pending_review`，台账记录 `reviewable_at`；批准前不处理正式实例。
- **模式已经启用**：批准记录归档后指针原子切换到候选，管线对平台正式配置完成真实核验并记录 `verified_at`。
- **故障韧性**：损坏靶切换被门禁拒绝、指针不变；坏指针落盘后旧流水线回退 `prod-baseline`，仍产出 `PROCEED` 业务结果。
- **本地模式辨认**：`order-standard` 与 `order-strict` 都通过元模式，却对同一正式配置分别给出通过/拒绝；真实 CLI 回执可定位处理者；`order-svc` 的显式声明与管线回执交叉一致。

## 2. 关键时刻台账（可被评审 / 批准启用 / 实际核验实例）

| 序号 | 本地时刻 | 事件 | 模式 | 关键字段 |
|---:|---|---|---|---|
| 2 | 2026-12-04T01:50:34+08:00 | `mode-active` | prod-baseline | 现役模式 prod-baseline 持有全局指针，旧流水线可正常出业务结果 |
| 8 | 2026-12-04T01:50:35+08:00 | `business-result` | platform / global-active / prod-baseline / pass / PROCEED | [2026-12-04T01:50:35+08:00] 业务流水线 project=platform scope=global-active mode=prod-baseline@ |
| 9 | 2026-12-04T01:50:35+08:00 | `business-result` | order-svc / project-explicit / order-standard / pass / PROCEED | [2026-12-04T01:50:35+08:00] 业务流水线 project=order-svc scope=project-explicit mode=order-stan |
| 10 | 2026-12-04T01:50:36+08:00 | `config-rejected` | prod-baseline | 反例配置被现役模式拒绝：值班人应走配置修复流程，而非模式发布流程 |
| 11 | 2026-12-04T01:50:36+08:00 | `release-candidate-reviewable` | release-candidate | 候选通过元模式：状态=模式待审核，等待值班负责人批准，尚不得处理正式实例 |
| 12 | 2026-12-04T01:50:36+08:00 | `switch-failed` | faulty-switch | 切换到 faulty-switch 失败：门禁拒绝；全局指针仍为 prod-baseline，旧流水线继续服务 |
| 15 | 2026-12-04T01:50:36+08:00 | `business-result` | platform / fallback-last-known-good / prod-baseline / pass / PROCEED | [2026-12-04T01:50:36+08:00] 业务流水线 project=platform scope=fallback-last-known-good mode=pro |
| 16 | 2026-12-04T01:50:37+08:00 | `switch-activated` | prod-baseline | 全局指针 faulty-switch -> prod-baseline 切换成功并原子落盘 |
| 17 | 2026-12-04T01:50:37+08:00 | `failover-drill-complete` |  | 故障切换演练完成：旧流水线未中断，业务结果持续产出 |
| 18 | 2026-12-04T01:50:37+08:00 | `release-candidate-approved` | release-candidate | 值班负责人 oncall-drill-lead 批准候选启用（批准记录已归档） |
| 19 | 2026-12-04T01:50:37+08:00 | `switch-activated` | release-candidate | 全局指针 prod-baseline -> release-candidate 切换成功并原子落盘 |
| 20 | 2026-12-04T01:50:37+08:00 | `business-result` | platform / global-active / release-candidate / pass / PROCEED | [2026-12-04T01:50:37+08:00] 业务流水线 project=platform scope=global-active mode=release-candid |
| 21 | 2026-12-04T01:50:37+08:00 | `candidate-instance-verified` | release-candidate | 已启用候选对正式实例完成实际核验并留存回执 |
| 22 | 2026-12-04T01:50:38+08:00 | `business-result` | order-svc / project-explicit / order-standard / pass / PROCEED | [2026-12-04T01:50:38+08:00] 业务流水线 project=order-svc scope=project-explicit mode=order-stan |
| 23 | 2026-12-04T01:50:38+08:00 | `local-modes-discriminated` |  | 两份本地模式对同一正常配置给出相反结论，CLI 回执可辨认实际处理者 |
| 24 | 2026-12-04T01:50:38+08:00 | `project-scope-evidence-recorded` | order-svc | order-svc 显式声明模式与管线实际调用一致，单独证据已归档 |

结构化时刻见 `state/registry.json` 各模式 `milestones` 与 `ledger.jsonl`。

## 3. 模式清单（演练中同时保留的四个角色 + 故障靶）

| 模式 ID | 版本 | 作用域/角色 | 文件 | sha256(前16) |
|---|---|---|---|---|
| `prod-baseline` | 1.0.0 | active-baseline / global | `drills/mode-release/modes/prod-baseline/baseline.mode.json` | `d4278487ab1d8c3e` |
| `release-candidate` | 2.0.0-rc1 | release-candidate / global | `drills/mode-release/modes/release-candidate/candidate.mode.json` | `cb4bc92ed28a971e` |
| `order-standard` | 1.4.0 | project-local / project | `drills/mode-release/modes/local/order-standard.mode.json` | `4ead741c74444545` |
| `order-strict` | 2.0.0-draft | comparison-local / project | `drills/mode-release/modes/local/order-strict.mode.json` | `53b93061432a0d57` |
| `faulty-switch` | 0.0.9-broken | fault-target / global | `drills/mode-release/modes/fault/faulty-switch.mode.json` | `32386b68afc2e368` |

## 4. 元模式预检（真实 `--check-metaschema` + 发布元模式）

| 模式 | JSON Schema 元模式 | 发布元模式 `mode-bundle.meta.json` |
|---|---|---|
| `prod-baseline` | ✅ 通过 (rc=0, receipt `001-meta-engine-prod-baseline.json`) | ✅ 通过 (rc=0, receipt `002-meta-bundle-prod-baseline.json`) |
| `release-candidate` | ✅ 通过 (rc=0, receipt `003-meta-engine-release-candidate.json`) | ✅ 通过 (rc=0, receipt `004-meta-bundle-release-candidate.json`) |
| `order-standard` | ✅ 通过 (rc=0, receipt `005-meta-engine-order-standard.json`) | ✅ 通过 (rc=0, receipt `006-meta-bundle-order-standard.json`) |
| `order-strict` | ✅ 通过 (rc=0, receipt `007-meta-engine-order-strict.json`) | ✅ 通过 (rc=0, receipt `008-meta-bundle-order-strict.json`) |
| `faulty-switch` | ❌ 未过 (rc=1, receipt `009-meta-engine-faulty-switch.json`) | ❌ 未过 (rc=1, receipt `010-meta-bundle-faulty-switch.json`) |

## 5. 状态一：配置没过（真实 CLI）

命令（从仓库根目录执行）：

```sh
.venv/bin/check-jsonschema --color never --schemafile drills/mode-release/modes/prod-baseline/baseline.mode.json drills/mode-release/fixtures/bad-config.json
```

退出码 `1`；输出：

```text
Schema validation errors were encountered.
  drills/mode-release/fixtures/bad-config.json::$: 'image' is a required property
  drills/mode-release/fixtures/bad-config.json::$.replicas: 0 is less than the minimum of 1
  drills/mode-release/fixtures/bad-config.json::$.log_level: 'verbose' is not one of ['debug', 'info', 'warn', 'error']
```

结构化错误见 `triage.json`；这是**实例配置失败**，与模式审批状态无关。

## 6. 候选发布链路：待审核 → 批准 → 启用 → 核验

- 可被评审 `reviewable_at`：`2026-12-04T01:50:36+08:00`
- 批准启用 `approved_at`：`2026-12-04T01:50:37+08:00`（审批单 `approvals/release-candidate.approval.json`，批准人见该文件）
- 切换启用 `activated_at`：`2026-12-04T01:50:37+08:00`
- 实际核验实例 `verified_at`：`2026-12-04T01:50:37+08:00`

批准记录内容（摘要）：

```json
{
  "approval_id": "APR-release-candidate-20261204015037-aa03",
  "mode_id": "release-candidate",
  "mode_version": "2.0.0-rc1",
  "mode_sha256": "cb4bc92ed28a971e151dabc825d683f663b57776a01de83bf2067baf90f78acc",
  "reviewer": "oncall-drill-lead",
  "approved_at_utc": "2026-12-03T17:50:37.230Z",
  "approved_at_local": "2026-12-04T01:50:37+08:00",
  "decision": "approved-for-activation",
  "scope": "global",
  "review_note": "演练评审：元模式与对照证据齐全，批准进入切换演练",
  "gate_evidence": {
    "engine_metaschema_receipt": "016-meta-engine-release-candidate.json",
    "bundle_meta_receipt": "017-meta-bundle-release-candidate.json"
  },
  "condition": "批准只代表允许切换启用；启用后仍需以真实实例核验回执作为生效证据"
}
```

## 7. 切换失败与旧流水线连续性

- 对 `faulty-switch` 的切换尝试被门禁拦截：`True`；拦截后指针 sha 不变：`True`。
- 注入坏指针后，流水线解析为 `fallback-last-known-good` → 模式 `prod-baseline`，核验 `pass`，业务决定 `PROCEED`。
- 业务结果文件：`business-results/BR-20261204015036-a3e0.json`。
- 回滚切换：`faulty-switch -> prod-baseline`。

完整证据：`failover-evidence.json` 与 `business-results/`。

## 8. 两份本地模式对同一正常配置的相反结论

共用正式文件：`drills/mode-release/projects/order-svc/formal/order-formal.config.json`，sha256 `372b39948331e7c6ad60bf0b7fdfa6392904560e2f4a389ce8725f58faa2874b`。

值班人可直接重跑以下两条命令（仓库根目录）：

```sh
.venv/bin/check-jsonschema --color never --schemafile drills/mode-release/modes/local/order-standard.mode.json drills/mode-release/projects/order-svc/formal/order-formal.config.json   # order-standard: exit=0
.venv/bin/check-jsonschema --color never --schemafile drills/mode-release/modes/local/order-strict.mode.json drills/mode-release/projects/order-svc/formal/order-formal.config.json   # order-strict: exit=1
```

实际输出与辨认结论见 `discrimination.md` / `discrimination.json`。

## 9. 项目显式选用模式的单独证据

- 声明：`drills/mode-release/projects/order-svc/mode-declaration.json`
- 证据包：`project-scope-evidence.json`
- 声明与管线实际 schema 一致性：`True`；mode_id 一致性：`True`。

## 10. 本次演练全部业务结果（旧流水线产出）

| 结果 ID | 项目 | 作用域 | 实际模式 | 核验 | 业务决定 |
|---|---|---|---|---|---|
| `BR-20261204015035-4423` | platform | global-active | `prod-baseline` | pass | **PROCEED** |
| `BR-20261204015035-3a93` | order-svc | project-explicit | `order-standard` | pass | **PROCEED** |
| `BR-20261204015036-a3e0` | platform | fallback-last-known-good | `prod-baseline` | pass | **PROCEED** |
| `BR-20261204015037-2992` | platform | global-active | `release-candidate` | pass | **PROCEED** |
| `BR-20261204015038-f36e` | order-svc | project-explicit | `order-standard` | pass | **PROCEED** |

## 11. 值班手动速查（不依赖编排器也能复核）

```sh
cd <仓库根目录>
.venv/bin/check-jsonschema --version
# 元模式检查（模式是否为合法 JSON Schema）
.venv/bin/check-jsonschema --color never --check-metaschema \
  drills/mode-release/modes/release-candidate/candidate.mode.json
# 发布元模式检查（模式包治理元数据）
.venv/bin/check-jsonschema --color never --schemafile \
  drills/mode-release/meta/mode-bundle.meta.json \
  drills/mode-release/modes/release-candidate/candidate.mode.json
# 配置没过的真实样子
.venv/bin/check-jsonschema --color never --schemafile \
  drills/mode-release/modes/prod-baseline/baseline.mode.json \
  drills/mode-release/fixtures/bad-config.json; echo exit=$?
# 双本地模式对照（同一正式文件，结论相反）
.venv/bin/check-jsonschema --color never --schemafile \
  drills/mode-release/modes/local/order-standard.mode.json \
  drills/mode-release/projects/order-svc/formal/order-formal.config.json; echo exit=$?
.venv/bin/check-jsonschema --color never --schemafile \
  drills/mode-release/modes/local/order-strict.mode.json \
  drills/mode-release/projects/order-svc/formal/order-formal.config.json; echo exit=$?
```

流程命令：`./drills/mode-release/run-drill.sh`（一键全流程）；分步：`python drills/mode-release/bin/drill.py <init|review|approve|switch|failover|discriminate|board>`。
