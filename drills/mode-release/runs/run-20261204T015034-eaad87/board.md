# 校验模式发布演练 · 值班状态板

- Run：`run-20261204T015034-eaad87`
- 生成时间：2026-12-04T01:50:34+08:00
- 当前全局指针：**`release-candidate`** （oncall-drill-lead，2026-12-04T01:50:37+08:00）

## 值班第一判断：三类状态不要混

| 值班看到的现象 | 属于哪一类 | 本次演练证据 | 处置方向 |
|---|---|---|---|
| CLI 退出码 1，报 `'image' is a required property` | **配置没过**（实例不合法，模式是好的） | `triage.json`、receipts `014-triage-bad-config-text.json, 015-triage-bad-config-json.json` | 退回配置作者修复实例 |
| 候选已过元模式、台账状态 `pending_review`，审批记录不存在 | **模式待审核**（不得处理正式实例） | `state/review-queue.json`、ledger 事件 `release-candidate-reviewable` | 评审人审阅后 `approve` |
| 指针指向模式且有 `activated_at`，管线回执对正式文件给出结论 | **模式已经启用**（候选当前台账状态 `enabled`） | `state/active-pointer.json`、business-results 回执 | 按启用模式值班，关注核验结果 |

## 模式台账与关键时刻

| 模式 | 角色/作用域 | 台账状态 | 可被评审 | 批准启用 | 切换启用 | 实际核验实例 |
|---|---|---|---|---|---|---|
| `prod-baseline` | active-baseline/global | `enabled` | — | — | 2026-12-04T01:50:37+08:00 | 2026-12-04T01:50:35+08:00 |
| `release-candidate` | release-candidate/global | `enabled` | 2026-12-04T01:50:36+08:00 | 2026-12-04T01:50:37+08:00 | 2026-12-04T01:50:37+08:00 | 2026-12-04T01:50:37+08:00 |
| `order-standard` | project-local/project | `project-local-present` | — | — | — | 2026-12-04T01:50:38+08:00 |
| `order-strict` | comparison-local/project | `project-local-present` | — | — | — | — |
| `faulty-switch` | fault-target/global | `fault-target` | — | — | — | — |

## 关键结论

- 故障切换：目标 `faulty-switch` 被门禁拦截=True，指针未变=True；坏指针下管线回退 `prod-baseline`，业务决定 `PROCEED`。
- 本地对照 `order-standard` 对同一正式文件结论：**pass**（CLI 退出码 0）。
- 本地对照 `order-strict` 对同一正式文件结论：**fail**（CLI 退出码 1）。
- 项目 `order-svc` 显式选用 `order-standard`；声明与管线实际 schema sha256 一致=True。

## 产物索引

- `ledger.jsonl`：只追加台账（全部事件与时刻）
- `transcript.log` + `receipts/`：每条真实 CLI 的命令、输出、退出码
- `state/registry.json` / `state/active-pointer.json`：模式台账与全局指针
- `approvals/`：批准记录
- `business-results/`：旧流水线业务结果（含回退记录）
- `discrimination.md` / `discrimination.json`：双本地模式辨认
- `project-scope-evidence.json`：项目显式选用的单独证据
- `failover-evidence.json`：切换失败与回退证据
- `DRILL-REPORT.md`：完整演练报告
