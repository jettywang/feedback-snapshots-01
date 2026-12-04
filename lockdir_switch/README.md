# lockdir_switch — 文件锁目录权限收窄：本地预检与迁移演练

运维要把文件锁目录从“共享权限”（如 `0777`、`root:wheel` 之类宽松属主）收窄到
专用服务账号（如 `svc-lock:svc-lock`，目录 `0750`、标记文件 `0640`）。
本工具用 [filelock](https://py-filelock.readthedocs.io/) 做锁持有探测，提供：

- **只读预检 `preflight`**：核对实际目录与标记文件的属主/属组/模式（含 `ls` 证据、
  尽力而为的 ACL 与 lsof PID 归因），用 filelock 零等待探测每个 `*.lock` 标记是否
  仍被持有；只列影响、给结论与“什么时候能完成切换”的判断，不写任何东西。
- **可续跑执行 `migrate`**：按读回差异幂等 `chown/chmod`，每步后重新 stat 验证；
  JSON 检查点原子落盘。中断或“设置权限报错”后，用同一条命令、同一 `--state-path`
  重跑，会执行**同一套检查**并按读回结果继续，已达标路径自动跳过。
- **维护者视图 `status`**：读取检查点 + 最新读回权限与持有状态，给出
  `verdict` 与 `maintainer_next_step` 式的下一步建议。
- **三次临时部署验收 `acceptance`**：在 `$TMPDIR` 下生成三个独立部署记录，
  分别覆盖「旧锁尚在」「旧锁归还」「设置权限报错 + 同检查续跑」。

## 快速开始

仓库自带 `.venv`（已可导入本地 `src/filelock`），直接用它即可：

```bash
# 1) 只读预检（示例：目标服务账号 svc-lock，兼容窗口 2 小时）
.venv/bin/python -m lockdir_switch preflight \
  --lock-dir /var/lib/app/locks \
  --service-account svc-lock --service-group svc-lock \
  --dir-mode 0750 --file-mode 0640 \
  --grace-seconds 7200 --json

# 2) 演练计划（不改权限、不写状态）
.venv/bin/python -m lockdir_switch migrate ... --dry-run

# 3) 执行收窄（生产请以 root 或具备 chown 权限的身份运行）
.venv/bin/python -m lockdir_switch migrate ... \
  --state-path /var/lib/app/locks.switch-state.json --json

# 4) 中断/报错后续跑（同一 state-path；工具重新检查并按读回继续）
.venv/bin/python -m lockdir_switch migrate ... --state-path /var/lib/app/locks.switch-state.json --json

# 5) 维护者决策视图
.venv/bin/python -m lockdir_switch status ... --state-path /var/lib/app/locks.switch-state.json

# 值班人自动等待旧锁释放并切换（轮询直到就绪或兼容窗口截止）
.venv/bin/python -m lockdir_switch migrate ... --wait --poll-interval 2
```

没有 `.venv` 时：`pip install filelock` 后在本目录运行
`python -m lockdir_switch ...`；或设置 `PYTHONPATH=src` 直接用仓库内的 filelock 源码。

## 配置

参数也可放进 JSON 配置文件（`--config config.json`），CLI 参数覆盖文件值：

```json
{
  "lock_dir": "/var/lib/app/locks",
  "service_account": "svc-lock",
  "service_group": "svc-lock",
  "dir_mode": "0750",
  "file_mode": "0640",
  "grace_seconds": 7200,
  "poll_interval": 1.0,
  "state_path": "/var/lib/app/locks.switch-state.json",
  "marker_globs": ["*.lock", "*.lck"],
  "extra_markers": ["/var/lib/app/locks/primary.marker"],
  "allow_active_holders": false
}
```

- `grace_seconds`：**兼容历史持有者的时间窗口**，可按值班安排配置（默认 3600）。
  首次 `migrate` 创建检查点时记录 `started_at`，截止时间为 `started_at + grace`；
  续跑时调整该参数即按新窗口从首次开始时间计算截止。
- 模式按八进制解析（`0750` / `750` / `0o750` 均可）。
- 状态文件默认在锁目录同级：`/<parent>/.<lock-dir-name>.switch-state.json`，
  也可用 `--state-path` 指定（验收中放在每个部署的 `state/run.json`）。

## 结论与退出码

`decision.verdict` 是值班/维护者的统一决策信号：

| verdict | 含义 | 退出码 | 下一步 |
| --- | --- | --- | --- |
| `READY_TO_SWITCH` | 无活跃旧锁、身份有权限、读回未达标 | 0 | 执行 `migrate` |
| `SWITCH_COMPLETED` / `ALREADY_TARGET` | 读回已全部符合目标 | 0 | 归档记录，无需动作 |
| `WAIT_HOLDERS` | 仍有旧锁持有，兼容窗口内 | 2 | 等释放后重跑，或 `migrate --wait` |
| `GRACE_EXPIRED` | 窗口截止仍有旧锁 | 2 | 延长 `--grace-seconds` 或核实后 `--allow-active-holders` |
| `BLOCKED_PRIVILEGE` | 当前身份无权 chown 到目标账号（预检拦截项） | 3 | 以 root 运行，或演练改用当前账号 |
| `PERMISSION_FAILED` | 上次设置权限报错，检查点已保存 | 3 | 修因后同 `--state-path` 重跑 |
| `BLOCKED_CONFIG` | 目录缺失/账号或组无法解析 | 3 | 修正配置 |
| 工具错误 | 状态文件损坏等 | 4 | 看 stderr |

报告中的 `decision.grace.deadline` 与 `completion_hint` 回答“什么时候能完成切换”：
无锁时执行本身秒级完成；有旧锁时无法预测持有者释放时刻，窗口截止时间是最晚等待点，
`migrate --wait` 会在释放瞬间继续。

## 锁语义说明（重要）

- 持有判定以 filelock 的非阻塞 `flock` 探测为准：探测会短暂获取并立即释放，
  不会干扰真实持有者；`lsof` PID 归因仅作参考（沙箱/权限下可能缺失）。
- `chown/chmod` **不会释放**已存在的 `flock`（锁绑定在打开的文件描述符上），
  所以兼容窗口内历史持有者可继续完成手头工作；但收窄后，旧身份进程将无法
  再打开/创建锁文件（目录与标记的写权限不再授予 others）。
- 因此安全切法是：预检确认影响 → 窗口内等所有旧锁归还 → 再执行权限收窄；
  工具默认在有活跃锁时拒绝执行（除非显式 `--allow-active-holders`）。

## 三次部署验收

```bash
scripts/run_acceptance.sh
# 或自定义输出位置：
ACCEPTANCE_OUT="$TMPDIR/lockdir-acceptance" .venv/bin/python -m lockdir_switch.acceptance
```

每次运行在 `$TMPDIR/lockdir-switch-acceptance/run-<时间戳>-<pid>/` 下生成：

```
deploy-01-old-lock-held/
  locks/jobs.lock                 # 0777 共享目录 + 被 holder 持有的标记
  state/run.json                  # 迁移检查点（waiting_holders）
  transcript/01-preflight-while-held.json ...
  events.log                      # holder 启动/释放/探测时间线
  record.json                     # 部署记录（检查项、观察、结论、维护者建议）
deploy-02-lock-released/
  ...                             # holder 优雅归还 → 复检 READY → 收窄 0750/0640 读回达标
deploy-03-perm-error/
  ...                             # 目标 _www(uid 70) 对当前 uid 501 chown → EPERM errno=1
                                  # record 保留报错与报错后读回（仍 0777，未半改）
                                  # 改用当前账号 + 同一 state 续跑 → completed
summary.json                      # 三次验收总览（all_passed）
验收报告.md                        # 给维护者的汇总报告
```

脚本结束时会把整份运行目录复制到 `lockdir_switch/acceptance-records/latest/`，
并把报告复制为 `lockdir_switch/acceptance-records/acceptance-report.md`、
`summary.json` 复制到同目录，便于在工作区直接查阅。

本地单元测试（7 项，覆盖探测、等待判定、happy path、故障续跑、dry-run）：

```bash
.venv/bin/python -m pytest lockdir_switch/tests -q
```

## 真实上线清单

1. 在生产节点确认服务账号/组已存在（`id svc-lock`），确认值班身份具备 root 或
   目标属主权限；先跑 `preflight --json` 并存档。
2. 与历史持有者团队确认兼容窗口长度，设置 `--grace-seconds`；需要无人值守时用
   `migrate --wait`（可放在值班会话/调度中，退出码 0 即切换完成）。
3. 执行后用 `status` 与 `ls -ld` 复核读回权限、`probe` 复核无遗留锁。
4. 若出现权限报错：不要删状态文件；按 `record`/`status` 的错误修因后同路径重跑。
5. 如目录有 macOS ACL / Linux POSIX ACL，预检会附带 `ls -le` 证据，收窄后人工确认 ACL。
