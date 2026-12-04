# diagnosis/ — FB-20261205-WORK-58445 嵌套同名白名单诊断包

针对“启动错误只显示 Ruby 构造异常、两个配置小节使用同名 `whitelist`”的可复跑诊断交付。

- `RUNBOOK.md` — 值班员诊断做法（真实定位点、标准动作、处置方向、工单脱敏纪律）
- `DUTY-ROSTER.md` — 值班表（人读）：读值 / 构造顺序 / 真实路径 / 在服对象对照
- `duty_roster.json` — 值班表（机读）
- `records/01-normal-startup.json` — 短记录 R1：正常启动（双小节默认构造成功）
- `records/02-default-construction-failure.json` — 短记录 R2：ingress 默认构造失败，egress 仍在服
- `records/03-explicit-update-failure.json` — 短记录 R3：egress 显式更新失败，旧对象身份保持
- `records/RECORDS.md` — 三条工单可用短记录（已脱敏）
- `lib/edge_service.rb` — 双嵌套小节场景、构造轨迹、阶段/定位判定、脱敏器
- `lib/runner.rb` — 三场景运行器、记录与值班表生成
- `bin/diagnose` — 入口：`normal | default-failure | update-failure | roster | all`
- `spec/`（仓库级验收 spec 位于 `spec/integration/dry/configurable/nested_whitelist_diagnosis_spec.rb`）

复跑：

```sh
.feedback/bundle-env exec ruby diagnosis/bin/diagnose all
```

或分三次独立进程运行三个场景后执行 `roster`。所有面向工单的文本都经过 `TicketRedactor`，
故障值（合成标记）只存在于 `lib/edge_service.rb` 的复现常量中，不会进入 `records/` 或值班表。
