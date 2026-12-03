# Sidekiq 分钟指标窗口故障演练报告

- 生成时间（UTC）：2026-12-03T16:50:42Z
- 演练代码：仓库真实指标实现 `lib/sidekiq/metrics/tracking.rb`、`lib/sidekiq/metrics/shared.rb`、`lib/sidekiq/metrics/query.rb`
- 时钟：`MetricsDrill::ControlledClock`（墙钟 + 单调时钟均可控，无 sleep、无网络）
- Redis：`MetricsDrill::RecordingRedis` 记录型替身（内存 hash + u16 BITFIELD，全命令日志，可脚本化两类故障）
- 复现：`ruby drills/metrics-window/bin/run_drill.rb`（断言全部通过时退出码 0）

## 1. 故障时间线（固定 UTC 2026-12-04）

| 时刻 | 窗口 | 事件 |
| --- | --- | --- |
| `03:04:05` | W0 03:04 | normal success Drill::OldWindowOk 12ms |
| `03:04:50` | W0 03:04 | cross-boundary job Drill::CrossBoundary starts |
| `03:04:59` | W0 03:04 | old-window refresh flush(03:04:59) hits scripted fault |
| `03:05:12` | W1 03:05 | cross-boundary job ends after 280ms |
| `03:05:20` | W1 03:05 | normal failure Drill::NewWindowFail raises |
| `03:05:30` | W1 03:05 | healthy W1 refresh writes minute + histogram buckets |
| `03:05:45` | - | incident Query read-back |
| `03:06:05` | W0 03:04 | recovery: re-drive lost W0 sample through real middleware/flush (mode A only) |
| `03:06:30` | - | recovery Query read-back |

跨分钟作业 `Drill::CrossBoundary` 在 `03:04:50`（W0）开始、`03:05:12`（W1）结束，实测耗时 280ms；旧窗口 W0 的刷新在 `03:04:59` 与该作业并发触发（演练中在作业块内交错执行，等价于 Sidekiq beat 线程的 `flush`），恰好命中一次回执故障。

## 2. 窗口归属与键格式（真实代码行为）

- 指标在作业结束时累计进 `ExecutionTracker` 内存（`ms` 耗时合计、`p` 处理数、`f` 失败数、26 桶直方图），**窗口键在 `flush(time)` 时按刷新时刻生成**，与作业开始时刻无关。因此跨分钟作业的耗时归入刷新所在的分钟窗口 W1。
- 分钟统计键：`j|%y%m%d|%-H:%M`，W0=`j|261204|3:04`，W1=`j|261204|3:05`；字段为 `<Klass>|ms`、`<Klass>|p`、`<Klass>|f`。
- 直方图键：`h|<Klass>-<日>-<时>:<分>`（日/时/分均去前导零），W0=`h|Drill::OldWindowOk-4-3:4`，W1=`h|Drill::CrossBoundary-4-3:5`。
- 10 分钟粗桶 `j|261204|3:0` 由 W0、W1 两次刷新**累加**写入（`HINCRBY`），无法区分这两个相邻分钟；辨认分钟必须看上面的分钟键和直方图键。
- 失败作业只增加 `f`（以及 `ensure` 里的 `p`），**不记录耗时和直方图**（`track` 仅在成功路径调用 `track_time`）；成功数 = `p - f`，平均成功耗时 = `ms / (p - f)`。
- `flush` 先 `reset` 清空内存计数器，再写 Redis。刷新失败后 tracker 不会自动重发；是否丢数据取决于故障发生在写入前还是回执阶段。

## 3. 场景 A：存储尚未接受（写入前失败）

- 故障脚本：Storage rejects the old-window refresh before applying commands; the client gets no acceptance. flush already reset in-memory counters.
- W0 刷新结果：`storage_not_accepted`
- 错误：`MetricsDrill::RecordingRedis::StorageNotAccepted` — Redis double rejected the old-window refresh before applying any command (fault=storage_not_accepted, pipeline=2 command(s))
- W1 刷新结果：`ack_ok`（写入 8 个键值对）
- 恢复动作：redrive_w0_sample — storage_not_accepted lost the write and reset drained memory

### 窗口对照（数字全部来自真实 `Sidekiq::Metrics::Query` 读回）

**故障后即时读回**

| 窗口 | 样本数 p | 失败 f | 成功 p-f | 耗时合计 ms | 平均成功耗时 | 耗时直方图条目（非零桶） |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| W0 03:04 | 0 | 0 | 0 | 0 | 0.0ms | — |
| W1 03:05 | 2 | 1 | 1 | 280 | 280.0ms | 335ms×1 |

**恢复后读回**

| 窗口 | 样本数 p | 失败 f | 成功 p-f | 耗时合计 ms | 平均成功耗时 | 耗时直方图条目（非零桶） |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| W0 03:04 | 1 | 0 | 1 | 12 | 12.0ms | 20ms×1 |
| W1 03:05 | 2 | 1 | 1 | 280 | 280.0ms | 335ms×1 |

证据文件：`scenario-not_accepted/commands.jsonl`（实际下发命令与每条 applied/reply/error）、`scenario-not_accepted/redis-store-after-w0-fault.json`（旧窗口故障刚结束时的存储快照）、`scenario-not_accepted/redis-store.json`（恢复后最终存储快照）、`scenario-not_accepted/query-incident.json` 与 `query-recovery.json`（查询读回）、`scenario-not_accepted/job-ledger.json`（中间件作业结果台账）、`scenario-not_accepted/refresh-events.json`。

## 4. 场景 B：已经接受但回执丢失（写入后丢回执）

- 故障脚本：Storage applies every old-window command, but the final reply/ack is lost; the client sees failure while data is durable.
- W0 刷新结果：`ack_lost`
- 错误：`MetricsDrill::RecordingRedis::AckLost` — Redis double applied the old-window refresh but the reply/ack was lost (fault=ack_lost, 3 command(s) applied)
- W1 刷新结果：`ack_ok`（写入 8 个键值对）
- 恢复动作：readback_confirm_only — ack was lost after apply; Query read-back is the recovery verdict

### 窗口对照（数字全部来自真实 `Sidekiq::Metrics::Query` 读回）

**故障后即时读回**

| 窗口 | 样本数 p | 失败 f | 成功 p-f | 耗时合计 ms | 平均成功耗时 | 耗时直方图条目（非零桶） |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| W0 03:04 | 1 | 0 | 1 | 12 | 12.0ms | 20ms×1 |
| W1 03:05 | 2 | 1 | 1 | 280 | 280.0ms | 335ms×1 |

**恢复后读回**

| 窗口 | 样本数 p | 失败 f | 成功 p-f | 耗时合计 ms | 平均成功耗时 | 耗时直方图条目（非零桶） |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| W0 03:04 | 1 | 0 | 1 | 12 | 12.0ms | 20ms×1 |
| W1 03:05 | 2 | 1 | 1 | 280 | 280.0ms | 335ms×1 |

证据文件：`scenario-ack_lost/commands.jsonl`（实际下发命令与每条 applied/reply/error）、`scenario-ack_lost/redis-store-after-w0-fault.json`（旧窗口故障刚结束时的存储快照）、`scenario-ack_lost/redis-store.json`（恢复后最终存储快照）、`scenario-ack_lost/query-incident.json` 与 `query-recovery.json`（查询读回）、`scenario-ack_lost/job-ledger.json`（中间件作业结果台账）、`scenario-ack_lost/refresh-events.json`。

## 5. 相邻窗口对照总表（恢复后读回）

| 场景 | 窗口 | 样本数 p | 失败 f | 成功 | 耗时合计 ms | 耗时条目 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| A 未接受 | W0 03:04 | 1 | 0 | 1 | 12 | 20ms×1 |
| A 未接受 | W1 03:05 | 2 | 1 | 1 | 280 | 335ms×1 |
| B 回执丢失 | W0 03:04 | 1 | 0 | 1 | 12 | 20ms×1 |
| B 回执丢失 | W1 03:05 | 2 | 1 | 1 | 280 | 335ms×1 |

作业台账（真实中间件执行记录）与查询读回的对应关系：

| 作业 | 执行窗口归属 | 结果 | 耗时/桶 | 写入窗口键 |
| --- | --- | --- | --- | --- |
| `Drill::OldWindowOk` | W0 03:04 | success | 12ms → 20ms | old-window refresh (faulted) |
| `Drill::CrossBoundary` | W1 03:05 (attributed at flush) | success | 280ms → 335ms | healthy W1 refresh |
| `Drill::NewWindowFail` | W1 03:05 | failed | 未记录耗时（失败） | healthy W1 refresh |

## 6. 恢复后哪些结果能够确认

- **跨分钟成功耗时归属 W1，可确认。** `Drill::CrossBoundary` 的 280ms 由 `03:05:30` 的健康刷新写入 `j|261204|3:05`（`Drill::CrossBoundary|ms=280`、`|p=1`）和 `h|Drill::CrossBoundary-4-3:5`（`335ms` 桶 +1）；两个场景的即时与恢复读回均为 W1 `p=2 f=1 ms=280`（另一个 p/f 来自 W1 失败作业），值班应在 W1 看到这条成功耗时，而非 W0。
- **W1 失败数量可确认。** `Drill::NewWindowFail` 不产生耗时条目，但 `f=1`、`p` 同样 +1；W1 因此是 2 个样本、1 个失败、1 个成功，平均成功耗时 280ms。失败不计入耗时均值是真实代码语义，不是丢数据。
- **场景 A（存储尚未接受）的 W0：故障当时不可确认。** 刷新在应用前被替身拒绝，`commands.jsonl` 保留了未应用的 W0 BITFIELD/EXPIRE 尝试，但 `redis-store.json` 没有 `j|261204|3:04` 与 `h|Drill::OldWindowOk-4-3:4`；即时查询 W0 为 `p=0 f=0 ms=0 hist=0`（对比台账里 `OldWindowOk` 确实成功过）。由于 `flush` 已先 reset 内存，原刷新载荷不会自动重试；恢复方式是依据作业结果/命令日志重驱该样本——演练中通过真实中间件重跑 `OldWindowOk` 并以 W0 时间戳健康刷新，恢复读回 W0 变为 `p=1 f=0 ms=12 hist[20ms]=1`，此后 W0 结果才可确认。
- **场景 B（回执丢失）的 W0：数据本身可确认，刷新状态标“待核对”。** 替身先应用全部 W0 命令再丢弃回执，存储快照含 `j|261204|3:04` 的 `OldWindowOk|p=1`、`|ms=12` 与 `h|...-4-3:4` 的 `20ms` 桶计数；即时查询 W0 已是 `p=1 ms=12 hist[20ms]=1`。值班用查询读回即可确认成功耗时与样本数属于 W0；**恢复动作是读回核对，不要重放刷新**——`HINCRBY`/`BITFIELD INCRBY` 均为加法且无幂等键，盲目重放会把 W0 的 p/ms/直方图翻倍。
- **待核对的刷新要按“窗口键 + 回执状态”记账。** 两次演练中故障刷新都明确标记为 `old-window-W0`（`03:04:59`），其 `intended_payload` 保存在 `refresh-events.json`：A 类以“存储无键 + 命令 applied=false”判定丢失需补采；B 类以“存储有键 + 查询读回一致”判定仅回执丢失、无需补写。
- **粗桶不能定窗口。** `j|261204|3:0` 在两个场景恢复后都混合 W0/W1 计数；定位“哪一分钟的成功耗时/失败数”必须使用分钟键 `j|261204|H:MM` 与直方图键 `h|K-日-时:分`。

## 7. 产物清单与复现

```bash
# 可重复执行（无需 Redis、无需安装 redis-client；仅需 Ruby 3.2+ 标准库）
ruby drills/metrics-window/bin/run_drill.rb

# 同一套断言的 Minitest 版本（位于仓库 test/ 目录，可直接运行）
ruby test/metrics_window_drill_test.rb
```

每次运行覆盖写入 `drills/metrics-window/artifacts/`，写入与读回分别落盘：

- `artifacts/DRILL_REPORT.md`：本报告（每次运行重新生成）。
- `artifacts/run-manifest.json`：全部自检断言与总体通过状态。
- `artifacts/scenario-not_accepted/commands.jsonl`：场景 A 实际下发的每条 Redis 命令、`applied` 与故障错误（实际写入证据）。
- `artifacts/scenario-not_accepted/redis-store-after-w0-fault.json` / `redis-store.json`：故障刚结束与恢复后的替身存储快照。
- `artifacts/scenario-not_accepted/query-incident.json` / `query-recovery.json`：真实 Query 在故障后与恢复后的读回（查询读回证据）。
- `artifacts/scenario-not_accepted/job-ledger.json`、`refresh-events.json`、`window-table.json`、`fault-events.json`、`scenario-summary.json`：作业台账、刷新回执事件、窗口对照与全量结果。
- `artifacts/scenario-ack_lost/`：场景 B 同构的一套证据。
- `drills/metrics-window/README.md`：值班演练手册与排障判定流程。


## 8. 自检结果

| 断言 | 结果 | 明细 |
| --- | --- | --- |
| `not_accepted/w1-crossing-sample-count` | PASS | W1 p=2 expected 2 (CrossBoundary success + NewWindowFail failure) |
| `not_accepted/w1-failure-count` | PASS | W1 f=1 expected 1 (NewWindowFail) |
| `not_accepted/w1-success-count` | PASS | W1 success=1 expected 1 |
| `not_accepted/w1-duration-ms` | PASS | W1 ms_sum=280 expected 280 (cross-boundary job only; failures untimed) |
| `not_accepted/w1-histogram-335ms-bucket` | PASS | W1 hist[335ms]=1 expected 1 (280ms -> bucket index 7) |
| `not_accepted/w1-healthy-refresh-ack` | PASS | W1 refresh outcome=ack_ok |
| `not_accepted/crossing-ledger-bucket` | PASS | CrossBoundary ledger bucket should be 335ms |
| `not_accepted/failure-ledger-no-duration` | PASS | NewWindowFail ledger status should be failed |
| `not_accepted/w0-fault-class` | PASS | W0 refresh outcome=storage_not_accepted expected storage_not_accepted |
| `not_accepted/w0-incident-empty` | PASS | W0 incident read-back p=0 ms=0 hist=0 expected all zero |
| `not_accepted/w0-recovery-confirmed` | PASS | W0 recovery p=1 ms=12 hist[20ms]=1 |
| `not_accepted/w0-store-absent-after-fault` | PASS | W0 minute/hist keys must not exist right after a rejected write |
| `not_accepted/w0-mid-key-has-no-old-ok` | PASS | the shared 10m key must not contain the rejected W0 sample |
| `not_accepted/w0-commands-marked-rejected` | PASS | command log must preserve the rejected W0 BITFIELD attempt |
| `not_accepted/recovery-redrive-step` | PASS | mode A must redrive the lost W0 sample |
| `ack_lost/w1-crossing-sample-count` | PASS | W1 p=2 expected 2 (CrossBoundary success + NewWindowFail failure) |
| `ack_lost/w1-failure-count` | PASS | W1 f=1 expected 1 (NewWindowFail) |
| `ack_lost/w1-success-count` | PASS | W1 success=1 expected 1 |
| `ack_lost/w1-duration-ms` | PASS | W1 ms_sum=280 expected 280 (cross-boundary job only; failures untimed) |
| `ack_lost/w1-histogram-335ms-bucket` | PASS | W1 hist[335ms]=1 expected 1 (280ms -> bucket index 7) |
| `ack_lost/w1-healthy-refresh-ack` | PASS | W1 refresh outcome=ack_ok |
| `ack_lost/crossing-ledger-bucket` | PASS | CrossBoundary ledger bucket should be 335ms |
| `ack_lost/failure-ledger-no-duration` | PASS | NewWindowFail ledger status should be failed |
| `ack_lost/w0-fault-class` | PASS | W0 refresh outcome=ack_lost expected ack_lost |
| `ack_lost/w0-incident-confirmed-despite-lost-ack` | PASS | W0 incident p=1 ms=12 hist[20ms]=1 |
| `ack_lost/w0-recovery-stable` | PASS | W0 recovery p=1 ms=12 must stay single-counted |
| `ack_lost/w0-store-accepted` | PASS | store must contain the applied W0 writes right after the lost ack |
| `ack_lost/w0-short-pipeline-applied-then-ack-lost` | PASS | fault event must record applied-then-ack-lost |
| `ack_lost/recovery-readback-only` | PASS | mode B must confirm via read-back and must not replay |

全部通过：**是**（29/29）。
