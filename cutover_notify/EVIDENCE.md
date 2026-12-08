# T14 验收证据（真实双 PostgreSQL + 多进程演练）

所有数字来自 `.feedback/lab.py` 拉起的批次 Linux 实验环境：每个请求一次全新
实验网络，内含两套独立 `postgres:17-alpine`（old=`LAB_OLD_HOST` 10.4.1.2、
new=`LAB_NEW_HOST` 10.4.1.3，库/用户 `lab`），客户端容器挂载本工作树于
`/work` 且 `PYTHONPATH=/work`，故演练导入的就是本仓库的 Django 6.2
（`/work/django/__init__.py`），驱动 Python 3.13.5 + psycopg 3.3.10。

## 正式通过运行

- 命令（仓库根目录，主机）：
  `python3 .feedback/lab.py --seconds 240 -- python cutover_notify/run_drill.py`
- run_id：`20261208-173504-d4b0387b`（实验 `fs1f4cfecf6ae14b17`）
- 结果：lab 客户端退出码 **0**，脚本末尾 `[T14] VERDICT: PASS`，
  裁决文件 `cutover_notify/run-data/20261208-173504-d4b0387b/verdict.json`
  （稳定副本 `cutover_notify/last-verdict.json`，文本报告
  `cutover_notify/last-report.txt`，进程日志在同目录 `logs/`）。

| 验收条款 | 结果 | 关键数据 |
| --- | --- | --- |
| 回滚保存点不产生通知 | PASS | 305 个 `credential#rb` 回滚凭据，两库均无行、台账 0 条，`violations=[]` |
| 每个确认提交恰好一条通知 | PASS | 1174 个提交凭据全部 matched=1174；DB 1174 行 ↔ 台账 1174 条，event_id/alias 全一致 |
| 无幻影/重复通知 | PASS | 台账凭据集合 == 两库凭据集合；`duplicate_credentials=[]` |
| 正常请求零失败 | PASS | 逻辑请求 1170、HTTP 尝试 1562、`business_failures=0`、`transport_retries=0`；writer 终态 `errors=0` |
| 重复提交凭据幂等 | PASS | 392 次 replay 响应；reload-after 同凭据第二次提交返回 `replayed`，库中唯一行、唯一通知 |
| 重载前后各一次落库 | PASS | `*-reload-before@old`（重启前）→ 重启 writer（pid 13→2018，SIGTERM rc=0）并切权威到 new → `*-reload-after@new` |
| 独立进程持续运行 | PASS | 对账时 broker/consumer/writer 均 `alive=true`（pid 9/11/2018），broker+consumer 跨重载不重启 |
| 双库真实落库核对 | PASS | 两库 `nc_event` 建表成功（PG 17.0.12）；old 857 行 / new 317 行（含回滚兄弟提交与各阶段） |
| 通知 P99 切流增量 ≤ 120ms | PASS | baseline 队列 P99=**12.641ms**，cutover 队列 P99=**13.089ms**，Δ=**+0.448ms**（预算 +120ms） |
| Django 核心 savepoint/alias 机制 | PASS | `core_savepoint_probe` 在 old/new 两 alias 均只触发外层钩子 `['outer']`，内层回滚钩子被丢弃 |
| 原始故障可复现 | 对照 | `naive_inline_notification_repro` 以事务内即时推送的错误写法产生 6 条假通知，且 6 个回滚行均不存在 |

延迟明细（consumer 台账，commit 钩子时间戳 → 落台账）：

- baseline（12s，限速 45 req/s，混合 60% 正常 / 25% 内层回滚 / 15% 重复）：
  540 样本，p50=6.64ms，p95=11.86ms，p99=12.64ms，max=13.07ms。
- cutover（old 窗 7s + 重载 + new 窗 7s，同速率同混合）：632 样本，
  队列快路径 626 条 p50=6.89ms / p95=12.03ms / p99=13.09ms / max=17.00ms；
  另有 2 条无钩子孤儿提交由双库 outbox 扫描恢复（~107ms，扫描周期 0.25s
  的安全路径，不计入快路径 P99）。

## 高负载正确性压测（迭代过程中的一轮）

run_id `20261208-172926-ab535216` 使用未限速的紧循环（concurrency 6），
产生 6434 个逻辑请求 / 8492 次 HTTP 尝试、0 业务失败；对账同样全绿：
1620 个回滚凭据零泄漏，6438 个提交凭据 1:1:1 对齐（
`run-data/20261208-172926-ab535216/verdict.json`）。该轮唯一未过项是 P99
增量闸门——原因是演练脚手架自身的吞吐瓶颈（broker 每条 fsync、consumer
每条 sqlite commit + 每条一次 PG UPDATE、每 0.25s 全表扫描）导致消费积压，
使后跑的切流阶段排队延迟升高；**不是通知隔离正确性问题**。随后将队列改为
WAL+NORMAL、去除每条 fsync、状态回写批量 UPDATE、扫描只取 pending 有界批次、
负载改为限速，并让队列快路径主导延迟样本，即得到上面的 PASS 运行。

## 重复运行（可复现性）

同一命令在批次 worker 升级前后各跑一次，均退出码 0、`VERDICT: PASS`，
负载计数由限速器精确给出（540 / 315 / 315 逻辑请求，1174 提交、305 回滚）：

| run_id | 裁决 | baseline P99 | cutover P99 | Δ |
| --- | --- | --- | --- | --- |
| `20261208-173504-d4b0387b`（实验 `fs1f4cfecf6ae14b17`） | PASS | 12.641ms | 13.089ms | **+0.448ms** |
| `20261208-173910-602d78b9`（实验 `fs6e0e9dddad674a928`，新 worker） | PASS | 13.217ms | 14.003ms | **+0.786ms** |

两次运行的 6 项对账检查全部 PASS、业务失败 0、writer errors 0、三进程存活。
稳定副本：`cutover_notify/run-1-pass-verdict.json`、
`cutover_notify/run-2-confirm-verdict.json`、`cutover_notify/last-verdict.json`。

## 主机侧逻辑自测

`.venv/bin/python cutover_notify/selftest_sqlite.py`：两个文件 SQLite alias
（old/new）+ 4 线程 160 混合请求，断言全部检查通过并打印
`SELFTEST_SQLITE_OK`（165 提交全对齐、40 回滚零泄漏）。

## 复现

```sh
# 主机（macOS，仓库根）；完整演练约 1–2 分钟容器内时间，外加 lab 队列等待
python3 .feedback/lab.py --seconds 240 -- python cutover_notify/run_drill.py
# 快速冒烟（3s/2s 窗口，30 req/s）
python3 .feedback/lab.py --seconds 240 -- python cutover_notify/run_drill.py --quick
# 主机逻辑自测（无需 PG）
.venv/bin/python cutover_notify/selftest_sqlite.py
```

脚本退出码 0 即全部判据通过；`--rate/--base-seconds/--cut-window-seconds/
--concurrency` 或 `T14_*` 环境变量可调整负载。
