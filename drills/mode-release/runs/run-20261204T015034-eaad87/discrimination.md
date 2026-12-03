# 两份本地模式对照辨认记录

- 正式文件：`drills/mode-release/projects/order-svc/formal/order-formal.config.json`
- 正式文件 sha256：`372b39948331e7c6ad60bf0b7fdfa6392904560e2f4a389ce8725f58faa2874b`（两次运行完全相同）

## 真实命令行结果对照

| 模式 | 命令行中的 `--schemafile` | 退出码 | 实际输出（节选） | 对正式文件结论 |
|---|---|---:|---|---|
| `order-standard` 1.4.0 | `drills/mode-release/modes/local/order-standard.mode.json` | 0 | ok -- validation done | **pass** |
| `order-strict` 2.0.0-draft | `drills/mode-release/modes/local/order-strict.mode.json` | 1 | Schema validation errors were encountered. ⏎   drills/mode-release/projects/order-svc/formal/order-formal.config.json::$: Additional properties are not allowed ('owner' was unexpec… | **fail** |

## 辨认规则（值班人操作）

两条命令的输入是同一文件（sha256 相同）；结果差异只能来自 --schemafile 指向的模式。出现 `Additional properties are not allowed ('owner' was unexpected)` 与退出码 1 的那条，其 argv 指向 order-strict（闭集未登记 owner）；出现 `ok -- validation done` 与退出码 0 的那条指向 order-standard（登记了 owner）。值班人据此从真实命令行结果辨认处理正式文件的模式。

## 规则指纹交叉验证

| 模式 | 登记的属性 | 禁止额外属性 | 允许 `owner` |
|---|---|---|---|
| `order-standard` | env, image, log_level, owner, replicas, service, team | True | True |
| `order-strict` | env, image, log_level, replicas, service | True | False |

## 项目显式选用的单独证据

- 声明文件：`drills/mode-release/projects/order-svc/mode-declaration.json`（sha256 `e51a35306d7f348f…`）
- 声明模式：`order-standard` `1.4.0` → `drills/mode-release/modes/local/order-standard.mode.json`
- 管线实际回执：`business-results/BR-20261204015038-f36e.json` / `receipts/032-pipeline-order-svc.json`
- 管线 argv 的 schema 与声明文件 sha256 一致：**True**
- 管线核验结论：`pass` / 业务决定 `PROCEED`

完整结构化证据：`discrimination.json`、`project-scope-evidence.json`。
