# FB-20261209-SS-W26 — 写队列确认顺序与持久视图一致性证据

生成时间(UTC): 2026-12-10T17:41:33Z  
Python 3.12.11 / SQLite 3.50.4 / macOS-26.5.2-arm64-arm-64bit / CPU=12

本报告由 `scripts/w26_evidence.py all` 对真实并发运行与反复中断恢复现场自动生成；所有数字均来自本次实际运行的回执、可见记录与延迟采样。

## 窗口预算结论

| 预算项 | 阈值 | 实测 | 结论 |
| --- | --- | --- | --- |
| 两路各 1000 笔健康短写 P99 | < 45 ms | 代表轮 **0.2363 ms**，5 轮最差 P99 **0.87 ms**（代表轮 p50 0.0936 / p95 0.1557 / max 19.86） | PASS |
| 吞吐保留（持续负载 4000 笔/路、交替顺序 3 轮中位数；2×1000 短窗中位数 1.226） | ≥ 90% | **0.9315** | PASS |
| 16 MiB 库恢复耗时 | < 2 s | max **0.015357200000000001 s** / p50 0.0068158 s (库 18.95 MiB, 10 次) | PASS |
| 连续十次恢复/重开遗留连接 | 0 | writer 线程遗留 0，reader 连接未关闭轮次 []，recovery active=0 | PASS |

总体门禁: **ALL PASS**

2×1000 短窗配对轮次明细: t0(durable-first) 比值 1.226 (dP99 0.2363ms)；t1(baseline-first) 比值 1.0844 (dP99 0.2573ms)；t2(durable-first) 比值 2.4107 (dP99 0.8728ms)；t3(baseline-first) 比值 1.3533 (dP99 0.2835ms)；t4(durable-first) 比值 0.902 (dP99 0.264ms)。

持续吞吐轮次明细: s0(durable-first) durable 12298.0 / baseline 12839.73 ops/s，比值 0.9578；s1(baseline-first) durable 10893.23 / baseline 15989.02 ops/s，比值 0.6813；s2(durable-first) durable 13124.59 / baseline 14089.65 ops/s，比值 0.9315。

## 正确性不变量（逐笔）

- 性能运行: 日志回执 `receipts_durable.jsonl` 2000 行，可见记录 `visible_records.jsonl` 2000 行；序号连续 1..2000 = True；校验和全部匹配 = True。
- 旧 WAL 读事务在整段压测中固定快照: True（观测 3 次，起始 count=0，期间最大 count=0）。
- 超时演示: 客户端在 53.56 ms 收到 `ResultTimeout`，但写入在 355.22 ms 后确认（seq=1）；超时后可经 `lookup_receipt`/`refresh` 查到真实终态；同 request_id 重复提交复用同一回执；重开后同 key 重提经幂等 upsert 收敛到同一 seq 且无重复行；业务表与日志各只有 1 行。门禁全部通过 = True。
- 上游基线对照: 未修改的 `SqliteQueueDatabase` 在 50 ms 超时后，原 INSERT 仍于 297.03 ms 落库 —— 复现了“超时不等于终态”的原始缺陷。

## 反复中断恢复现场（8 轮，子进程 SIGKILL + 父进程重开）

| 场景 | 进程退出码 | 重开后首次分类 (confirmed/pending/never) | 回放pending | 重试后最终 | 旧读者快照 | 轮次门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| 01-atomic-kill-before-commit | -9 (0.067s) | 3/0/31 | 0 | 34/0/0 | True | PASS |
| 02-atomic-kill-after-commit | -9 (0.062s) | 11/0/68 | 0 | 79/0/0 | True | PASS |
| 03-intent-kill-after-intent | -9 (0.064s) | 4/1/39 | 1 | 44/0/0 | True | PASS |
| 04-intent-kill-t2-before-commit | -9 (0.076s) | 9/1/65 | 1 | 75/0/0 | True | PASS |
| 05-checkpoint-interleave | -9 (1.239s) | 407/0/193 | 0 | 600/0/0 | True | PASS |
| 06-random-kill-under-load | -9 (0.157s) | 526/0/274 | 0 | 800/0/0 | True | PASS |
| 07-intent-kill-t1-before-commit | -9 (0.061s) | 4/0/37 | 0 | 41/0/0 | True | PASS |
| 08-checkpoint-random | -9 (0.298s) | 1295/0/705 | 0 | 2000/0/0 | True | PASS |

中断前三类桶累计观测: confirmed=2259, pending=2, never_executed=1412, mismatch=0（`crash_recovery_report.json`）。

每轮均验证: 已确认回执 seq 与重开后可见行逐笔对应且校验和一致；pending 意图按同一 seq 幂等回放；never_executed 经同 request_id 重试后收敛；重复提交已确认 id 不新增日志/业务行；旧读事务不跳代。套件门禁通过 = True。

## 产物清单

- `evidence/FB-20261209-SS-W26/perf_summary.json` — 性能与预算门禁汇总（含基线对比）
- `evidence/FB-20261209-SS-W26/latency_samples_durable.csv` — 两路 2000 笔 durable 写入逐笔延迟/序号
- `evidence/FB-20261209-SS-W26/latency_samples_baseline.csv` — 两路 2000 笔上游基线逐笔延迟
- `evidence/FB-20261209-SS-W26/receipts_durable.jsonl` — 2000 条持久回执（seq/request_id/状态/时间）
- `evidence/FB-20261209-SS-W26/visible_records.jsonl` — 重开/压测后可见的 2000 条业务记录与校验和
- `evidence/FB-20261209-SS-W26/old_reader_snapshot.json` — 压测期间旧 WAL 读视图快照钉住证据
- `evidence/FB-20261209-SS-W26/timeout_demo.json` — 超时-晚到-终态查询-幂等重试证据
- `evidence/FB-20261209-SS-W26/timeout_events.jsonl` — 超时演示逐事件时间线
- `evidence/FB-20261209-SS-W26/baseline_timeout_demo.json` — 上游 sqliteq 原始超时晚落对照
- `evidence/FB-20261209-SS-W26/crash_recovery_report.json` — 全部中断恢复轮次的逐笔分类与门禁
- `evidence/FB-20261209-SS-W26/crash/<scene>/` — 每轮 manifest、worker 日志、三次分类、recovery、旧读者记录
- `evidence/FB-20261209-SS-W26/size_recovery.json` — 16 MiB 库十次恢复耗时与连接/线程泄漏检查
- `evidence/FB-20261209-SS-W26/summary.json` — 本次 all 运行的完整聚合结果
- `evidence/FB-20261209-SS-W26/run.log` — 运行日志

## 复现命令

```sh
bash .feedback/install.sh   # 若 .venv 已就绪可跳过
.venv/bin/python scripts/w26_evidence.py all
# 或分阶段: perf / timeout / baseline-timeout / crash / size
.venv/bin/python -m pytest tests/sqliteq_durable.py -q
```

说明: 崩溃场景以独立子进程 `worker` 模式运行并对自身发送 SIGKILL，父进程随后重开数据库做 WAL 恢复与三态对账；运行期数据库位于 `/tmp/claude-501/w26-FB-20261209-SS-W26/run-99764-1796924627851`（快速临时盘），关键库文件会复制到 `evidence/FB-20261209-SS-W26/data/` 供离线核对。
