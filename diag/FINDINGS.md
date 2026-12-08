# Puma 控制端口巡检导致业务停顿 — 定位与就地恢复

环境：Linux aarch64, Ruby 3.3.14, Puma 8.2.0.pre1（本 worktree 源码，自行编译 puma_http11）,
单 vCPU / 760MB cgroup。单进程单模式（workers 0），控制服务器是**同一进程内的第二个
Puma::Server**（`lib/puma/runner.rb:80` `max_threads:1, queue_requests:false`），与业务线程
共享同一个 GVL 和同一个堆。全部实验在**同一个 PID、不重启、不摘流**下完成。

## 结论（先给答案）
根因是 **H1：控制端 `/gc` 动作每次调用都执行一次全量 `GC.start`**
（`lib/puma/app/status.rb:65`）。在生产规模的堆上（50 万长期存活对象，~3.58M live slots，
RSS ~504MB），一次强制 major GC 停顿 **110–167ms**，期间控制线程持有 GVL，所有业务线程
futex 阻塞在 GVL 上，表现为“全体业务请求偶发停顿 + 在途流式响应抖动”。
H2（控制请求互相积压）和 H3（业务线程 I/O 等待）被对照实验排除。

## 三种解释如何被区分（终端证据）
判别手段：同进程内 GC 观察线程（`gc_observer.rb`，读 `GC.latest_gc_info`）+ 业务侧
延迟/吞吐/在途流统计（`loadgen.rb`/`streamer.rb`）+ 控制侧逐请求耗时（`inspector.rb`）
+ 全线程 `strace -f -tt -T` + `perf record -e cpu-clock`。

| 假设 | 判别证据 | 结论 |
|---|---|---|
| H1 Ruby GC 停顿 | GC 日志里巡检期出现 `gc_by:"method", major_by:"force"`，间隔恰为 0.25s（=4 rps）；自然 GC 是 `gc_by:"newobj"` 且为 minor。控制调用本身耗时 p50≈151–157ms | 成立 |
| H2 控制请求互相积压 | 同速率打只读 `/gc-stats`、`/stats`，控制耗时 p50≈1.5ms，业务 p99 与无巡检一致（4.56 vs 4.53ms），无 force 事件 | 排除：积压只发生在昂贵动作上，不是控制面本身 |
| H3 业务线程 I/O 等待 | strace 显示业务线程阻塞在 libruby 的 GVL/锁 futex（`0xaaa…`），而非 socket/epoll；零 I/O 错误、零失败请求 | 排除：是 GVL 等待，不是 I/O |

关键计数（`diag/art/gc_events.log`，一次完整运行）：强制 method/force 事件 73 次，
自然 newobj 事件 2741 次；最后一次 force 停在 t=42.2s（即施加防护之后再无 force major）。

## 停顿如何对应到业务线程（strace 实证，`diag/art3`）
- BEFORE（持续 `/gc`）：10 个业务线程各自出现 36 次 >50ms 的 futex 等待，每线程累计
  被停放 ~4.6s；单次窗口里多个 worker tid 同时阻塞在 GVL 地址上（如窗口
  16:30:40.65–.77，tid 24/25/26/68/69/70/71 全部在 `0xaaab05a0a708` 上 FUTEX_WAIT，
  而控制 tid 35 正在跑 GC，112ms 后才 FUTEX_WAKE 释放 GVL）。
- AFTER（防护后）：业务线程的 GVL 长等待归零，剩下的 >50ms 等待只属于 nio4r selector
  的空闲睡眠（地址 `0xffff…`，`AFTER.strace` 中 `0xaaa…` 出现 0 次）。

## 业务影响（同一进程，巡检 4 rps）
- 吞吐：无巡检 ~7000–7200 rps → `/gc` 巡检跌到 1268–3920 rps；防护后回到 6879–7177 rps。
- 尾部：单请求最大延迟 225–242ms（= GC 停顿）；控制调用 p50 151ms→防护后 409 立即返回 0.2ms。
- 在途流式响应：BEFORE 每个 tick（正常 0.20s）抖动到 0.22–0.346s（50 个 >0.1s 抖动），
  连接不断；AFTER 所有 tick 稳定在 0.200–0.204s，零抖动、零断流。
- 失败：所有阶段业务请求 failures=0（停顿但不失败）。

## 就地恢复（不重启、不摘流）
通过一次普通业务请求 `GET /tune` 在**同一进程内**加载 `diag/live_tune.rb`：
1. 运行时给 `Puma::App::Status#call` 打补丁：`/gc` 不再调用 `GC.start`，改为立即返回
   409 明确诊断；只读的 `/gc-stats`、`/stats`、`/thread-backtraces` 完全保留。
2. 未改任何 Puma 源码（`git status lib/ bin/` 干净）；可选 1Hz 增量 minor GC 起搏器默认关闭。

## 验收对照（`diag/art2`、`diag/art4`，同一 PID 全程存活）
- 五个巡检请求同时到达：只读端点 5/5 返回 200 且 body 有效（最大 12.6ms）；`/gc` 5/5
  返回 409 可信诊断（最大 12.7ms），无超时。
- 业务零失败：每阶段 `failures:0`。
- P99 恢复：无巡检基线 4.67ms，120% 阈值=5.60ms；防护后同速率“巡检” p99=4.65ms
  （art2）/4.76ms（art4），均 < 5.60ms。
- 在途流式响应保持连续：AFTER tick 恒定 0.20s，无 gap、无 error。
- PID 不变：start==now，ALIVE。

## 复现入口
- `diag/run_validate.sh`：单进程 A/B（坏→防护）+ 突发 + 流连续性，含全部判定指标。
- `diag/run_strace_ab.sh`：strace 前后对比（GVL 停放消失）。
- `diag/run_stream_ab.sh`：在途流抖动前后对比。
- `diag/analyze_strace.py`：从 strace 汇总每线程 futex 停放。
- 通过 `.feedback/lab.py` 在隔离 Linux fixture 内运行（host 无 strace/perf）。

## 生产建议（本任务用运行时补丁验证；长期修复方向）
- 巡检/探针不要调用控制面 `/gc`（同步全量 GC 在大堆上必然 STW 抢占 GVL）；改用只读
  `/gc-stats`、`/stats`。
- 若需保留主动 GC 能力，上游可考虑把 `/gc` 改为异步/限流，或默认禁用并在文档标注其 STW 成本。
