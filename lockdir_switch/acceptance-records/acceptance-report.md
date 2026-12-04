# 文件锁目录权限收窄 · 三次临时部署验收报告

生成时间：2026-12-05T03:38:08+08:00  
验收根目录（临时目录）：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537`  
演练服务账号（本机当前用户）：`apple:staff`（uid=501）；生产环境应替换为专用服务账号并以 root 执行 chown。

## 验收结论汇总

| 部署记录 | 场景 | 观察到的持有状态 | 读回权限（终态） | 工具结论 | 验收 | 维护者下一步 |
| --- | --- | --- | --- | --- | --- | --- |
| `deploy-01` | 旧锁尚在：预检只列影响，切换保持等待 | jobs.lock held（PID 已归因） | 目录 0777 apple:wheel / 标记 0600（阻断前后一致，未改动） | `WAIT_HOLDERS` | ✅ 通过 | 旧锁仍在：不要切换；通知历史持有者释放 jobs.lock，随后重跑同一 migrate 或使用 migrate --wait；兼容窗口截止见记录中的 grace.deadline。 |
| `deploy-02` | 旧锁归还：复检放行并完成权限收窄 | 释放后 free | 目录 0750 apple:staff；标记 0640 | `SWITCH_COMPLETED` | ✅ 通过 | 读回权限已为目标值且无持有：切换完成，归档 record.json 与 state/run.json；生产环境应以 root/服务账号身份执行同一流程。 |
| `deploy-03` | 设置权限报错：真实 EPERM 记录与读回，同检查续跑完成 | 无活跃锁 | 报错后 0777（未半改）→ 续跑后 0750 apple:staff | `SWITCH_COMPLETED` | ✅ 通过 | 权限设置报错已按真实 EPERM 记录（目标账号 _www 对当前身份不可 chown）；读回显示旧权限未被半改。生产处置：以 root 运行或改用有权限的服务账号，用同一 --state-path 重跑即可从读回继续；本部署已演示修正后续跑完成。 |

## 各部署证据索引

### deploy-01 — 旧锁尚在：预检只列影响，切换保持等待

- 部署目录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-01-old-lock-held`
- 部署记录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-01-old-lock-held/record.json`
- 命令 transcript：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-01-old-lock-held/transcript`
- 事件日志：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-01-old-lock-held/events.log`
- 检查项：
  - ✅ 预检退出码为 2（等待旧锁）
  - ✅ 结论为 WAIT_HOLDERS
  - ✅ filelock 探测标记 held
  - ✅ held_markers 包含 jobs.lock
  - ✅ lsof 归因到持有者 PID
  - ✅ 报告给出兼容窗口截止与下一步
  - ✅ 迁移在旧锁存在时退出码 2
  - ✅ 迁移结果标记 waiting
  - ✅ 迁移结论仍为 WAIT_HOLDERS
  - ✅ 被阻断后目录权限仍为 0777（未发生变更）
  - ✅ 被阻断后标记权限与阻断前读回一致（未发生变更）
  - ✅ status 读取检查点并给出等待结论
  - ✅ 持有者收到 SIGTERM 后优雅归还锁

维护者决策建议：旧锁仍在：不要切换；通知历史持有者释放 jobs.lock，随后重跑同一 migrate 或使用 migrate --wait；兼容窗口截止见记录中的 grace.deadline。

### deploy-02 — 旧锁归还：复检放行并完成权限收窄

- 部署目录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-02-lock-released`
- 部署记录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-02-lock-released/record.json`
- 命令 transcript：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-02-lock-released/transcript`
- 事件日志：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-02-lock-released/events.log`
- 检查项：
  - ✅ 释放前预检观察到旧锁 held
  - ✅ 旧锁归还：holder 打印 HOLDER_RELEASED 且退出码 0
  - ✅ filelock 复检为 free
  - ✅ 释放后预检结论 READY_TO_SWITCH（退出码 0）
  - ✅ migrate 退出码 0
  - ✅ migrate 报告 completed=true
  - ✅ 最终结论 SWITCH_COMPLETED
  - ✅ 目录读回为 0750 且属主/组为服务账号
  - ✅ 标记读回为 0640 且属主/组为服务账号
  - ✅ status 显示检查点 completed 且结论 SWITCH_COMPLETED
  - ✅ probe 子命令确认无持有（退出码 0）

维护者决策建议：读回权限已为目标值且无持有：切换完成，归档 record.json 与 state/run.json；生产环境应以 root/服务账号身份执行同一流程。

### deploy-03 — 设置权限报错：真实 EPERM 记录与读回，同检查续跑完成

- 部署目录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-03-perm-error`
- 部署记录：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-03-perm-error/record.json`
- 命令 transcript：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-03-perm-error/transcript`
- 事件日志：`/tmp/claude-501/lockdir-switch-acceptance/run-20261205-033803-67537/deploy-03-perm-error/events.log`
- 检查项：
  - ✅ 预检识别无权 chown 到故障账号（BLOCKED_PRIVILEGE, rc=3）
  - ✅ migrate 因设置权限失败退出码 3
  - ✅ 捕获真实 PermissionError（EPERM errno=1）
  - ✅ 结论为 PERMISSION_FAILED
  - ✅ 报错后目录读回仍是旧权限 0777/原属主（未半改）
  - ✅ 维护者 status 视图：stage=failed_permission 且给出续跑指引
  - ✅ 同状态文件续跑成功（rc=0, completed）
  - ✅ 续跑最终结论 SWITCH_COMPLETED
  - ✅ 续跑后目录读回 0750 apple:staff
  - ✅ 续跑后标记读回 0640 apple:staff
  - ✅ 检查点保留失败与成功两次尝试（证明中断可续）
  - ✅ 最终 status 为 SWITCH_COMPLETED

维护者决策建议：权限设置报错已按真实 EPERM 记录（目标账号 _www 对当前身份不可 chown）；读回显示旧权限未被半改。生产处置：以 root 运行或改用有权限的服务账号，用同一 --state-path 重跑即可从读回继续；本部署已演示修正后续跑完成。

## 值班操作指引

1. 预检（只读）：`python -m lockdir_switch preflight --lock-dir <锁目录> --service-account <服务账号> --grace-seconds <兼容窗口秒>`。
2. 报告中的 `decision.verdict` 与 `grace.deadline` 给出能否切换与最晚等待点；`WAIT_HOLDERS` 时可运行 `migrate --wait` 自动等待并切换。
3. 执行：`python -m lockdir_switch migrate ... --state-path <状态文件>`；中断或报错后用同一命令、同一 `--state-path` 重跑，会按读回继续。
4. 维护者用 `status` 查看读回权限与持有状态，按 `final_decision` / `maintainer_next_step` 决定下一步。
