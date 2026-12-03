# 业务流水线与模式指针的契约（演练版）

本目录说明“旧流水线”在模式发布演练中的行为契约。演练编排器
`bin/drill.py pipeline` 实现了同一套解析与取证逻辑；流水线升级后应保持契约不变。

## 模式解析优先级

1. **项目显式声明（project-explicit）**：项目目录中的 `mode-declaration.json`
   用相对路径指定本地模式。该作用域内声明权威，流水线直接用它调用
   `check-jsonschema --schemafile <声明模式> <正式实例>`，不做静默替换。
2. **全局活跃指针（global-active）**：`state/active-pointer.json`
   （生产中对应仓库内受评审保护的 `release/active-pointer.json`）指向当前全局模式。
   使用前先跑 `check-jsonschema --check-metaschema <指针模式>` 做可用性预检。
3. **Last-known-good 回退（fallback-last-known-good）**：指针缺失或预检失败时，
   回退到 `modes/prod-baseline/baseline.mode.json`，并在台账记 `mode-fallback`。
   业务结果记录照常写出——切换失败不允许中断业务产出。

## 每次运行必须落的证据

- CLI 回执：完整 `argv`（含 `--schemafile` 实际路径）、stdout、stderr、退出码、耗时；
- 业务结果：`business-results/<result_id>.json`，含项目、作用域、`mode_id`、
  模式与实例的 sha256、结构化错误、`business_decision`（`PROCEED` /
  `BLOCK_CONFIG` / `BLOCK_MODE_ERROR`）；
- 追加日志：`business-results/business-output.ndjson` 与 `latest.json`。

## 与发布切换的边界

- `bin/drill.py switch` 是发布侧动作：先过两道元模式闸门、检查批准状态，再原子写指针。
  门禁失败时不写指针并记 `switch-failed`。
- 流水线是消费侧动作：只读指针/声明，不负责批准；它对坏指针的防御是回退 + 留证，
  而不是让业务任务失败消失。
