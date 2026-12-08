# Pipeline 双库切换：逐业务号回执与失联状态验收（SS-261208-T28）

本目录是对题目所述事故的**根因修复 + 动态验收**。被测对象是基于
Psycopg 3.3（本工作区源码，`PYTHONPATH=/work/psycopg:/work/psycopg_pool`，
实验室镜像内 `psycopg-binary` 提供 `binary` 实现与 libpq）的批量写进程。

## 事故机制（已在真实 PG17 + pipeline 上复现）

Psycopg pipeline 把多条扩展协议语句排队，只在 `sync()` 同步点回收结果。
两个 Sync 之间的整段语句在服务端属于**同一个隐式事务**，在同步点才提交：

- 段中某条语句触发约束失败（如 CHECK / NOT NULL / 唯一冲突，SQLSTATE `23514/23502/23505`），
  整个同步段被中止：失败点之前的语句其游标可能已经显示 `COMMAND_OK`、`rowcount=1`，
  但在同步边界随段一起**回滚**（探针实测 8 行批次、第 4 行放 `POISON`，
  前 3 个游标 `rowcount=1`，边界后表中 **0 行**）；
- 失败点之后、下一个 Sync 之前的语句被服务端跳过，libpq 合成
  `PGRES_PIPELINE_ABORTED`，Psycopg 对这些游标抛 `PipelineAborted`；
- 因此“`execute()` 正常返回”“游标 rowcount”“按批次下标重送”都不是目标库
  真实完成状态的证据。事故里的回执把入队/乐观信号当成已提交，切换到新库后
  又按下标重送，混淆了 `failed / not_executed / committed`，导致新库缺记录、
  可能重复，且错误恰好撞上连接重载。

结论：**回执必须以目标库中按业务号（主键 `biz_no`）的实际存在性为唯一裁决**，
pipeline 只用于吞吐；边界后必须对账 + 按键幂等补送，而不是按批次下标重放。

## 交付物

- `bizwriter.py` — 修复后的批量写进程 `RobustWriter`：
  - `pipeline_fast()`：单段 pipeline 快路径（每行业务号一个游标，整段一个 sync）；
  - `commit_batch()`：快路径后立即用 `SELECT ... WHERE biz_no = ANY(%s)` 对账，
    缺失键逐行走**独立 autocommit + `INSERT ... ON CONFLICT (biz_no) DO NOTHING`**
    精确恢复；约束拒绝记 `failed`（带 sqlstate/报文），连接错误则换连接重试；
    最后再做一次全量对账，回执状态与库内事实强制一致；
  - 回执三态严格对应验收语言：`committed` / `failed` / `not_executed`，
    每条含 `biz_no、target(old/new)、batch_id、recovered、verified_in_target、
    cursor_signal、failure`，追加写 JSONL；
  - `run_benchmark()`：时间盒 pipeline 压测，TPS 以库内 window 计数为准；
  - `copy_all_rows_to()`：切换边界的幂等全量追赶（`ON CONFLICT DO NOTHING`）；
  - `kill_backend_later()`：用 `pg_terminate_backend` 精确制造边界后连接中断。
- `run_acceptance.py` — 单一入口，按 `LAB_PEER` 分角色：
  - peer 0：切流编排 + 被测写进程 + 故障注入 + 独立核验 + 裁决；
  - peer ≥1：**持续发送的正常生产线负载容器**（固定节拍、独立连接、
    自带对账恢复，切流时跟随 `phase.json` 从 OLD 切到 NEW）。
- `probe_semantics.py` — 机制探针（可选）：验证段回滚、`PipelineAborted`
  恢复、后端 kill + 对账补送；产物 `runs/probe-semantics.json`。
- `run_lab.sh` — 一键在 Linux 实验室复跑完整验收。
- `runs/<LAB_EXPERIMENT>/` — 每次运行的全部证据：
  `report.json`（机器裁决与全部指标/门限）、`latest-report.json`（稳定副本，
  位于 `acceptance/latest-report.json`）、`f1-boundary-snapshot.json`、
  `legacy-repro.json`、`cutover.json`、`load-report.json`、
  `receipts-orch.jsonl`、`receipts-load-p*.jsonl`、`events.jsonl`、
  `load-stats-p*.jsonl`。

## 验收场景与判据（与题目逐条对应）

一次 `lab.py --peers 2` 调用由实验室 worker 新建**两套独立 PostgreSQL 17**
（`LAB_OLD_HOST=10.4.x.2`、`LAB_NEW_HOST=10.4.x.3`，同一私有内网）和两个共享
 `/work` 的客户端容器。编排时间线：

1. `legacy-repro`：用**旧的乐观回执写法**跑同一中间约束失败批次，复现
   “回执声称 8 条已提交、库内 0 条”的假成功（门限 `legacy_bug_reproduced`）。
2. `hold-old`：负载线挂起，编排器在**专用空表 `bench_records`**（两库各自新建、
   不参与切换迁移，避免表体量/索引增长不对称）上对 OLD 做 1s 预热 + 5×3s
   pipeline solo 基准，取中位 TPS 作为旧端单独运行基线 `old_solo_tps_median`。
3. `solo-old`：正常负载线以 ~230 行/s 持续写 `biz_records` OLD 10s（旧端并发负载基线）。
4. **F1（同步边界前失败）**：先一个 3 行干净段真实提交（`f1-commit`，
   已提交桶）；再一个 8 行段，第 4 行（`p3`）违反 `status CHECK`（23514）。
   在切换同步边界处落 `f1-boundary-snapshot.json`：`failed=1`（p3）、
   `not_executed=7`（段回滚/跳过）、该段 `committed=0`，并记录 sync 异常 sqlstate。
5. **drain 屏障**：编排器置 `drain-old`，负载线写完当前批、落
   `load-drained.json` 后停写 OLD。
6. **切换边界**：OLD→NEW 幂等全量迁移 `biz_records`（含负载线全部 OLD 记录与
   干净段；吞吐探针在独立表，不迁移）；F1 的 7 个 `not_executed` 键按业务号在
   NEW 逐键幂等补送并核验为 `committed(recovered=true)`；毒行 p3 在 NEW 再试一次，
   仍 23514，终态 `failed`，两库均无该行。
7. `hold-new`：负载线挂起，在 NEW 的专用空 `bench_records` 上做同样的
   1s 预热 + 5×3s solo 基准（`new_solo_tps_median`、`solo_throughput_ratio`）。
8. `solo-new`：负载线切到 NEW 持续写 10s（切换后正常生产线速率对照）。
9. **F2（边界后连接中断）**：在 NEW 上发两个 pipeline 批（48 行延迟 0.02s、
   120 行延迟 0.12s），由独立控制连接 `pg_terminate_backend` 杀掉写进程后端；
   写进程捕获连接丢失、弃用坏连接、重连、按 key 对账并只补缺失键；
   门限要求 kill 确实返回、观察到连接类异常、两批 168 键最终全部
   `committed` 且 NEW 中恰好各一行。期间负载线是**另一条连接/另一个容器**，
   继续写 `bg-new`，零失败。
10. **配对吞吐复核**：置 `hold-final` 挂起负载线，在两个 `bench_records` 上
    交替（顺序逐对交换）跑 4 对 ×2.5s 的独立轮次，使 OLD/NEW 采样落在同一
    竞争窗口，输出 `paired_interleaved.ratio`；吞吐门限以该受控比值为主
    （≥0.85），solo 比值与全部轮次无 `fast_error` 一并入报。共享实验室 VM
    上其他并发实验会造成时变竞争，跨分钟的单次 solo 对比可能被瞬时抖动
    （实测一轮 22k vs 邻轮 37k）拉低，故用预热、5 轮中位与交错配对保证
    判据既严格又抗噪。
11. `done`：负载线落 `load-report.json`；编排器用全新连接独立核验两库并裁决。

门限（全部 PASS 才 `ACCEPTANCE_VERDICT=PASS`，进程退出码 0）：

- `two_independent_postgres`：OLD/NEW 主机不同且可连；
- `legacy_bug_reproduced`：旧回执模型与库事实不一致；
- `f1_boundary_three_buckets`：边界快照同时给出 failed(1)/not_executed(7)/
  committed(干净段 3) 且约束 sqlstate=23514；
- `f1_clean_segment_committed` / `f1_poison_failed_everywhere` /
  `f1_not_executed_recovered_in_new`：F1 每个业务号终态与目标库一致；
- `f2_connection_interrupt_recovered`：边界后断线批次无丢失、无未决；
- `normal_line_zero_failures`：负载线回执 0 failed / 0 not_executed，
  且全部回执与库内事实一致；
- `no_duplicate_records`：两库 `GROUP BY biz_no HAVING count(*)>1` 均为 0；
- `cutover_migration_complete`：OLD 全部业务号在 NEW 存在（迁移无遗漏）；
- `throughput_at_least_85pct`：专用空表 + 预热 + 5 轮中位的 solo 基线
  （`solo_throughput_ratio`）与 4 对交错配对比值（`paired_interleaved.ratio`，
  门限主判据）均无 `fast_error`，受控吞吐保持率 ≥ 0.85；
- `concurrent_load_kept_writing`：切换前后正常项目写入量均显著且 F2 期间
  `bg-new` 有持续写入。

## 复跑方式

在宿主机仓库根目录（沙箱内无需本地 PostgreSQL，数据库由实验室 fixture 提供）：

```sh
bash acceptance/run_lab.sh
# 等价于：
python3 .feedback/lab.py --peers 2 --seconds 220 -- \
  python acceptance/run_acceptance.py
```

单次调用内部完成全部场景（约 1–3 分钟，含排队）；结果在
`acceptance/runs/<experiment>/report.json`，并复制到
`acceptance/latest-report.json`。也可先跑机制探针：

```sh
python3 .feedback/lab.py --peers 1 --seconds 180 -- \
  python acceptance/probe_semantics.py
```

> 说明：本任务不需要修改 Psycopg 库源码——pipeline 的异常/跳过信号本身正确，
> 缺陷在批量写进程的回执与重送策略。验收使用工作区源码 + 镜像内匹配的
> `psycopg-binary 3.3.10`（libpq 18）后端，与题目给定基线一致。
