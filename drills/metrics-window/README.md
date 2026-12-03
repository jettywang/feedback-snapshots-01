# Sidekiq 分钟指标窗口故障演练（metrics-window drill）

凌晨排障场景的可重复演练：一个作业在 `03:04` 窗口内开始、`03:05` 窗口才结束，
与此同时旧窗口 `03:04` 的刷新（`ExecutionTracker#flush`）遇到一次回执故障。
本演练用**可控时钟**和**记录型 Redis 替身**驱动仓库里**真实的**指标中间件、刷新与查询，
分别复现两种回执故障，并把“实际写入”和“查询读回”分别落盘，帮助值班辨认：

- 成功耗时（`ms` 合计 + 26 桶直方图）属于哪个分钟窗口；
- 失败数量（`f`，以及处理数 `p`）属于哪个窗口；
- 那次“没收到回执”的旧窗口刷新到底是**存储未接受**还是**已接受但回执丢失**，恢复后哪些结果能确认。

## 运行

```bash
# 零外部依赖：不需要 Redis，也不需要 redis-client / bundle，仅需 Ruby 3.2+（开发机实测 Ruby 4.0）
ruby drills/metrics-window/bin/run_drill.rb

# Minitest 断言版（仓库 test/ 目录下，可单独运行；也会被 bundle exec rake test 收集）
ruby test/metrics_window_drill_test.rb

# 可选：指定产物目录（默认 drills/metrics-window/artifacts/）
ruby drills/metrics-window/bin/run_drill.rb /tmp/metrics-drill-out
```

CLI 内置 29 条不变量断言，全部通过时退出码 `0`，否则 `1` 并在 `artifacts/run-manifest.json` 记录失败项。
两次运行的证据数据完全一致（已验证 commands/window/query 文件逐字节相同），只有报告里的生成时间戳变化。

## 演练时间线（固定 UTC 2026-12-04，时钟完全可控）

| 时刻 UTC | 窗口 | 动作 |
| --- | --- | --- |
| `03:04:05` | W0 `03:04` | 相邻窗口正常成功作业 `Drill::OldWindowOk`，耗时 12ms → 直方图 `20ms` 桶 |
| `03:04:50` | W0 `03:04` | 跨分钟作业 `Drill::CrossBoundary` 经真实 `Metrics::Middleware` 开始（假单调钟计时） |
| `03:04:59` | W0 `03:04` | 旧窗口刷新 `tracker.flush(03:04:59)` 与长作业并发交错，命中脚本故障 |
| `03:05:12` | W1 `03:05` | `CrossBoundary` 结束，实测 280ms → `335ms` 桶（计数在此时才进入 tracker） |
| `03:05:20` | W1 `03:05` | 相邻窗口正常失败作业 `Drill::NewWindowFail` 抛错（只记 `p/f`，不记耗时） |
| `03:05:30` | W1 `03:05` | 健康 W1 刷新，写入分钟键与直方图键 |
| `03:05:45` | - | 第一次真实 `Sidekiq::Metrics::Query` 读回（故障后即时） |
| `03:06:05` | W0 `03:04` | 恢复：仅场景 A 经真实中间件重驱 W0 样本并以 W0 时间戳补写 |
| `03:06:30` | - | 第二次 Query 读回（恢复后） |

两个场景共用同一时间线和作业，只改变旧窗口刷新的故障脚本：

- `scenario-not_accepted`：替身对 W0 刷新的第一个 pipeline（直方图 `BITFIELD`）**在应用前**抛
  `StorageNotAccepted`，命令日志里这些命令 `applied=false`；后续 `j|...|3:04` 统计 pipeline 根本没下发。
  等价于 Redis 不可达/写入被拒绝。注意真实 `flush` 是**先 `reset` 内存再写 Redis**，失败后内存载荷已清空。
- `scenario-ack_lost`：W0 的直方图、10 分钟粗桶、1 分钟桶三组 pipeline **全部应用成功**，
  在最后一个 W0 分钟 pipeline 回执阶段抛 `AckLost`；存储快照和查询都能读到 W0 数据，只有客户端看到失败。

## 窗口键约定（直接来自真实代码）

- 分钟统计哈希：`j|%y%m%d|%-H:%M`
  - W0 = `j|261204|3:04`，字段 `Drill::OldWindowOk|ms=12`、`|p=1`
  - W1 = `j|261204|3:05`，字段 `Drill::CrossBoundary|ms=280`、`|p=1`、
    `Drill::NewWindowFail|f=1`、`|p=1`
- 直方图：`h|<Klass>-<日>-<时>:<分>`（格式 `%-d-%-H:%-M`，均去前导零）
  - W0 = `h|Drill::OldWindowOk-4-3:4`（u16 字 #0 = 1，即 12ms 落入 `<20ms` 桶）
  - W1 = `h|Drill::CrossBoundary-4-3:5`（u16 字 #7 = 1，即 280ms 落入 `<335ms` 桶）
- 10 分钟粗桶 `j|261204|3:0` 被 W0、W1 两次刷新**累加**，不能用来区分相邻分钟；
  定窗口一律用上面的分钟键 / 直方图键。
- `Query#for_job` 读直方图时对 26 个桶结果做了 `.reverse`（API 既有行为）；
  演练的窗口对照表已按 `Histogram::LABELS` 顺序还原，原始读回 JSON 保留反转后的数组。

## 怎么读产物（`artifacts/`，每次运行覆盖）

```
artifacts/
  DRILL_REPORT.md                         # 给值班的完整对照报告与结论（含 29 条自检表）
  run-manifest.json                       # 自检断言结果 + all_passed
  scenario-not_accepted/
    commands.jsonl                        # 真实代码下发的全部命令（含读命令），每行一条，带 phase/applied/reply/error
    redis-store-after-w0-fault.json       # 旧窗口故障刚结束时替身存储快照（判定“没接受”）
    redis-store.json                      # 恢复后最终存储快照
    query-incident.json / query-recovery.json  # 真实 Query 两次读回（写入与读回分别保留）
    job-ledger.json                       # 真实中间件执行台账：作业、状态、耗时、桶、归属窗口
    refresh-events.json                   # 每次刷新的回执结果与 intended_payload
    window-table.json                     # 从 Query 读回聚合的 W0/W1 p/f/ms/直方图对照
    fault-events.json / scenario-summary.json
  scenario-ack_lost/                      # 同构一套
```

`commands.jsonl` 用 `phase` 区分 `write-w0-*`、`write-w1`、`query-incident`、`query-recovery`、
`recovery-redrive-w0`，可直接按窗口和阶段筛证据。

## 值班判定流程（演练结论）

1. **先按刷新时刻定窗口，不按作业开始时刻。** 跨分钟作业的耗时由完成后下一次 `flush(time)` 的
   时钟决定；本演练中 `CrossBoundary` 的 280ms 明确落在 W1，查询读回 W1 `p=2 f=1 ms=280`、
   `335ms` 桶 ×1 与作业台账一致。
2. **失败数量看 `f`，且失败不产生耗时条目。** W1 的 `NewWindowFail` 使 W1 为 `p=2 f=1`、
   成功 1、平均成功耗时 280ms；这是 `ExecutionTracker#track` 的真实语义，不是统计丢失。
3. **旧窗口刷新没回执时，用存储快照 + 查询读回二分类：**
   - 存储无 W0 键、命令日志 `applied=false` → **未接受**（场景 A）：该窗口指标当时不可确认；
     因 `flush` 已 reset 内存，需要凭作业台账/命令日志**补采或重驱**（演练用真实中间件重跑
     `OldWindowOk` 并以 W0 时间戳健康刷新），恢复后 W0 回到 `p=1 ms=12 20ms×1`。
   - 存储有 W0 键、Query 读回一致 → **回执丢失**（场景 B）：W0 的成功耗时/样本数可直接确认，
     刷新单标 `ack_lost / 待核对`；**只做读回核对，禁止重放**——`HINCRBY` 与
     `BITFIELD INCRBY` 都是加法且无幂等键，重放会把 `p/ms/直方图` 翻倍。
4. **不要用 10 分钟粗桶核对分钟差异**；`j|261204|3:0` 天然混合 W0/W1。

## 代码结构

- `shim/sidekiq.rb`：离线引导垫片，仅提供加载真实指标文件所需的最小 `Sidekiq` 命名空间与
  `configure_server` 生命周期接缝；**不含任何指标逻辑**。在仓库完整 Bundle 环境/测试进程中
  真实 Sidekiq 已加载时，`boot.rb` 的 `defined?` 守卫会跳过垫片。
- `lib/metrics_drill/clock.rb`：`ControlledClock`（可控墙钟与假单调钟）。
- `lib/metrics_drill/recording_redis.rb`：`RecordingRedis` / `RecordingPool` / `FaultPolicy` /
  `DrillConfig`，实现真实代码用到的 pipeline、hash、BITFIELD_RO 子集与两类故障脚本。
- `lib/metrics_drill/scenario.rb`：时间线编排、真实中间件/刷新/查询驱动、读回序列化、窗口对照、
  29 条自检与产物落盘。
- `lib/metrics_drill/markdown_report.rb`：生成 `DRILL_REPORT.md`。
- `bin/run_drill.rb`：CLI 入口。
- `test/metrics_window_drill_test.rb`（仓库 `test/` 目录）：同一套场景的 Minitest 断言（7 个用例、63 条断言）。

本目录是演练/排障工具，不改动 `lib/sidekiq` 任何生产代码。
