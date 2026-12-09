# SS-261208-W20 — APSW 虚表影子汇总的单逻辑时间点恢复演练

本目录是题目 **SS-261208-W20（Python 虚表事务与持久 SQLite 影子状态故障恢复）**
的完整可核验交付物：一个基于 APSW 虚表的轻量汇总方案、一套按题目指定调度
（外层事务保存点 + 一笔并行写 + 影子状态刚更新附近的异常退出 + 独立进程重开）
执行的故障演练，以及性能/空间预算的实测。

- 运行环境：仓库自带 `.venv`（APSW 3.54.1.0 / SQLite 3.54.1，可编辑安装）。
- 一键验收（约 1–2 分钟，构建真实 64 MiB 演练库并跑全部场景）：

  ```sh
  cd <仓库根目录>
  .venv/bin/python -m w20_drill run-all
  ```

  退出码 `0` 表示 8 项验收全部通过；机器可读报告写入
  `w20_drill/reports/drill-report.json`（同时在工作目录留 `run-report.json` 与各子场景日志）。

- 快速功能测试（小库、含真实子进程崩溃调度，约 10 秒）：

  ```sh
  .venv/bin/python -m pytest w20_drill -q
  ```

- 只跑某个环节：

  ```sh
  .venv/bin/python -m w20_drill setup  --db /tmp/w20/master.db --base-ref /tmp/w20/base.db --report /tmp/w20/setup.json
  .venv/bin/python -m w20_drill space  --db /tmp/w20/master.db --base-ref /tmp/w20/base.db --report /tmp/w20/space.json
  .venv/bin/python -m w20_drill bench --db /tmp/w20/master.db --report /tmp/w20/bench.json
  .venv/bin/python -m w20_drill run-all --workdir /tmp/w20-drill --target-mib 4 \
      --initial-rows 2000 --pad-len 24 --chunk-rows 20000 \
      --bench-rounds 1 --bench-iterations 300
  ```

## 1. 缺陷复现（负控 S3，对应题目叙述的事故）

`w20_drill/protocol.py` 中的 `LegacySummaryModule` + `legacy_publish_batch()`
实现了**有缺陷的朴素协议**，`drill.py` 的 `s3-legacy-incident` 场景按事故机制 staging：

1. 遗留虚表 `leg_summary` 直接读影子表 `leg_shadow`，旁边有“外部确认计数” `leg_counter`。
2. 写批次时，影子增量与确认计数由**独立连接的独立事务**在虚表回调时机立即提交
   （`legacy_publish_batch`），其提交点不受外层主事务约束——即题目所说的
   “虚表事务回调与影子持久状态时间不同；过早发布外部计数”。
3. 读者采样进程以 250 ms 间隔同时读虚表和实表对应分组：在主数据尚未提交/随后被
   异常退出回滚的窗口里，多次采到 `虚表 = (4000, 12000)` 而 `实表 = (0, 0)`
   （报告字段 `reader_summary.live_inconsistency_samples`），完整复现
   “读者在主数据回滚后看见了已经增加的汇总”。
4. 写入子进程在影子发布后、外层 `BEGIN + SAVEPOINT w20_sp` 的主写事务仍打开时
   调用 `os._exit(99)` 异常退出（模拟杀死/掉电）。
5. **独立进程** `recover-verify --mode legacy` 重开数据库：SQLite/WAL 恢复回滚了
   未提交的主表批次，而 `leg_shadow`/`leg_counter` 的提前提交仍然存在。
   比对结果 `observed_delta = [4000, 12000]` 与批次清单 `expected_batch_delta`
   精确相等，`bug_reproduced=true`、`exact_batch_delta=true`——即“重开后差值继续存在”。

负控的意义：演练框架能抓住题目描述的那类不一致；安全协议必须在同一调度下消除它。

## 2. 修复：把虚表数据与汇总恢复做成“一个可核验的逻辑时间点”

安全协议（`RecoveryStore` + `RecoverySummaryModule`，模块名 `w20_recovery`）
把一次逻辑点 `seq` 定义为“实表聚合事实”与“已确认影子”的配对，并以三份持久状态
承载不同阶段：

| 表 | 角色 | 何时写入 |
| --- | --- | --- |
| `rec` | 实表（权威原始记录），约 64 MiB | 外层事务 + `SAVEPOINT w20_sp` 内的批次写入 |
| `sum_prop(seq,grp,cnt,sum_amt)` | 候选影子版本（提案） | 与实表批次**同一事务**内写入完整候选快照及规范摘要 `digest`（sha256，按分组规范化） |
| `point_log` | 逻辑点确认台账（确认计数 `seq`/`state`/双方计数与 digest） | 提案事务写 `state='proposed'`；确认事务原子置 `confirmed` |
| `rcv_meta` | 已发布指针 `published_seq`、`confirmed_points` 与最近 digest | 仅在确认/恢复发布事务中推进 |
| `sum_pub` | **健康虚表唯一读取的已发布影子** | 仅在确认/恢复的同一原子事务中整体替换 |

关键不变量（结构性保证“任何半时点都不发布成健康数据”）：

- 健康虚表的每次查询在**同一条 SQL 语句、同一个语句快照**内
  `sum_pub CROSS JOIN rcv_meta`，并把 `published_seq` 作为 `point_seq` 列返回；
  `sum_pub` 只可能在“指针 + 台账确认”的原子提交中被替换，因此读者要么看到旧的
  已确认点，要么看到新的已确认点，永远看不到 `proposed` 半时点。
- 确认分两步：T1（apply）提交 `rec + sum_prop + point_log(proposed)`；
  T2（confirm）重算实表 digest 与提案比对：一致则提升为 `sum_pub` 并推进指针；
  不一致（崩溃窗口内又有并行已提交写、或候选本身是半写点）则把提案标记
  `superseded/rejected`，从权威 `rec` 重建影子并发布为新的已确认点。
- 独立进程入口 `RecoveryStore.recover()`（`recover-verify` 子命令）幂等：
  处理残留 `proposed` 候选；无候选但已发布 digest 落后于实表（事务内崩溃被
  SQLite 回滚 + 并行写已提交）时重建发布；全部一致则 `clean_verified`。
  随后 `verify` 子命令以**第二个全新进程**只读再比一次，证明恢复结果落盘且稳定。

## 3. 题目指定的故障调度（run-all 场景矩阵）

| 场景 | 调度 | 注入点 | 独立重开比对结果 |
| --- | --- | --- | --- |
| `s0-savepoint-rollback` | 外层 `BEGIN` + `SAVEPOINT w20_sp`，批次与提案同事务写入后 `ROLLBACK TO SAVEPOINT` + `RELEASE` + `COMMIT` | 无崩溃，验证保存点原子回滚 | `recover=clean_verified`；实表/虚表/确认计数三方一致；演练分组不存在 |
| `s1-crash-inside-txn` | 保存点事务内刚写完影子提案即异常退出（退出码 97）；一笔并行写以 race 模式并发，崩溃后获锁提交 128 行到分组 9002 | `os._exit(97)`，相位 `shadow_proposal_written_inside_open_savepoint` | 重开恢复动作 `rebuilt_base_ahead`（1→2，纳入并行写）；三方 `all_three_agree=true`；二次独立 `verify` 一致 |
| `s2-crash-after-shadow-commit` | T1 apply 已提交（影子提案 seq=2 持久但未确认），屏障通知并行写在发布间隙提交分组 9002，写入子进程在 T2 确认前 `os._exit(98)` | 提交后/确认前窗口 | 恢复识别候选过期 → `rebuilt_after_stale_proposal_2`（1→3）；三方一致；读者全程 7 个采样点 `point_seq` 恒为 1，证明未发布提案从未被读到 |
| `s3-legacy-incident` | 见第 1 节负控 | `os._exit(99)` | 精确复现 4000/12000 持久差值与 10 次实时矛盾采样 |

每个安全场景都启动独立的 `reader-sample` 进程并发读虚表并落 JSONL；编排器断言
`half_point_samples == 0` 且安全场景 `distinct_point_seqs == [1]`（恢复在读者停止后才执行）。
并行写是独立 `parallel-write` 进程，用第二个 APSW 连接、`busy_timeout=30s` 与
BUSY 重试，完成“一笔并行写”的真实跨进程锁交错。

## 4. 验收指标实测（本次运行，见 `reports/drill-report.json`）

- **逻辑时间点可核验**：s0/s1/s2 的 `recover-verify` 与 `verify` 两个独立进程均给出
  `all_three_agree=true`，`checks` 覆盖：虚表分组聚合 == 实表重算、digest 相等、
  总计相等、虚表 `point_seq` 集合 == `rcv_meta.published_seq`、台账行状态
  `confirmed` 且 digest/计数一致、`confirmed_points` == 已确认台账行数。
- **P99 读开销 ≤ 15 ms**：`bench` 以相同的 APSW 虚表回调形态对比
  `w20_recovery`（读 `sum_pub CROSS JOIN rcv_meta` 并返回 `point_seq`）与
  `w20_plain`（无恢复功能的纯影子虚表），预热后 3 轮、每轮 2000 次随机分组点查
  （同一份随机序列、轮次交替顺序），取各轮 P99 差的最大值。实测开销约
  **0.003–0.05 ms** 量级（远小于 15 ms 预算；报告含 P50/P95/P99/max 与全表扫描 P99）。
- **增量状态 < 16 MiB（64 MiB 库）**：`setup` 在批量装载后、建立恢复对象前复制
  `base-only.db` 基线；`space` 用 `PRAGMA page_count*page_size`（含 WAL）求主库与
  基线的文件差分，并辅以系统 `sqlite3` 的 `dbstat` 按对象列页。600,000 行、
  pad 96 字节的演练库约 **65.0 MiB**；恢复/确认对象（7 张表，各 64 行或 1 行）
  的磁盘增量约 **28 KiB（0.027 MiB）**，逻辑载荷约 3.6 KB；dbstat 显示每个恢复对象
  仅占 1 个 4 KiB 页。预算 16 MiB，余量约 580 倍。

## 5. 代码地图

- `w20_drill/__init__.py`：题目编号、预算常量（15 ms / 16 MiB / 64 MiB）、仓库根路径引导。
- `w20_drill/protocol.py`：DDL、规范摘要、`RecoveryStore`（基线/提案/确认/恢复/三方比对）、
  `RecoverySummaryModule`/`PlainSummaryModule`/`LegacySummaryModule` 三个 APSW 虚表及游标。
- `w20_drill/drill.py`：建库与自适应到 64 MiB、空间计量、P99 基准、
  `setup/space/bench/crash-writer/parallel-write/reader-sample/recover-verify/verify/run-all`
  子命令与场景编排。
- `w20_drill/__main__.py`：`python -m w20_drill` 入口。
- `w20_drill/test_w20.py`：7 个 pytest 用例（协议 happy path、保存点回滚、
   stale 提案+并行写恢复、空间/基准函数、真实子进程四场景、`run-all` 端到端契约）。
- `run_w20_drill.sh`：仓库根的便捷包装脚本。

设计说明：本方案只使用 APSW/SQLite 已支持的虚表能力（`BestIndex`/`Open`/
`Filter`/`Column` 与事务回调），不修改 APSW 或 SQLite 源码；所有故障注入都在
独立子进程中以 `os._exit` 完成，演练库位于 `$TMPDIR/w20-drill-*`，不污染仓库数据
（唯一入库的产物是本目录下的报告 JSON）。
