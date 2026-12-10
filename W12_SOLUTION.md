# W12 解决方案：WAL 回调失败下的提交状态可核验服务

题目：`FB-20261209-SS-W12`（UID 76492，APSW / SQLite / Python，困难 / Bugfix）
对应提示词：*APSW 服务一次写入在 WAL 通知时报错……写入没提交、已提交且通知失败、已提交且通知成功都应有独立的最终状态。真正确认的更新在 WAL 恢复后可查，通知失败不能导致重复入账，旧读事务的结果仍一致。健康写入 P99 < 35 ms，32 MiB 小库两秒内恢复。*

## 结论

在 APSW 之上新增了一个**持久请求台账 + 三态状态机 + 独立连接对账 + 崩溃恢复**的写入服务 `w12_wal_service`，并附带可一键复现的 31 项端到端演练 `verify_w12.py` 与 11 个 pytest 用例。全部检查通过；最终报告实测健康写入 P99 = 2.11 ms（多次运行 1.9–5.3 ms，上限 35 ms），36.9 MiB 库打开+恢复约 2 ms 量级（上限 2 s）。

修复的根因不是 APSW/SQLite 的 WAL 钩子，而是**业务层把“WAL 回调抛错”等同于“事务未提交”**。SQLite 的 WAL 回调在事务提交**之后**执行：回调返回错误码只会让 `COMMIT` 语句向调用方返回错误，数据已经 durable 且对其他连接可见。服务必须用持久台账和独立读连接核验真实提交边界，而不是用异常判定持久性。

## 1. 故障机制（已用真实 APSW 复现）

调用链（仓库内源码可直接核对）：

- `sqlite3/sqlite3.c` 的 `doWalCallbacks()` 注释明确写着 *“This function is called after a transaction has been committed.”*；它在 `sqlite3Step()` 中、`COMMIT` 语句完成且 `db->autoCommit` 恢复后被调用；回调返回非 `SQLITE_OK` 时 `rc = SQLITE_ERROR`，于是 `COMMIT` 对 Python 层抛错（`sqlite3/sqlite3.c:94061`、`sqlite3/sqlite3.c:94191`）。
- APSW 的 `walhookcb`（`src/connection.c:2185`）调用 Python 钩子；Python 回调抛异常时 C 回调返回 `SQLITE_ERROR`，并通过 `CHAIN_EXC` 把**原始 Python 异常**透传出来。
- 实测（`verify_w12.py` 第 1 节 / `tests/test_w12_wal_service.py::test_failing_wal_hook_propagates_but_commit_is_durable`）：钩子 `raise RuntimeError` 后，`conn.execute("COMMIT")` 抛出同一个 `RuntimeError`，但 `conn.in_transaction is False`；另一个连接立刻读到新行；关闭重开后数据仍在。

这正好解释了客户现场：调用方按异常把写入当失败 → 同业务重试 → 已提交的那笔被再次入账；另一笔在确认前真正中断的请求重上线后也被盲目重试，两笔叠加造成重复入账。

## 2. 状态模型与写入路径

所有状态都落在同一个 WAL 库的四张表中（DDL 见 `w12_wal_service/service.py`）：

- `wn_request(request_id PK, biz_key, amount, status, notify_state, notify_attempts, notify_error, committed_at, finalized_at, wal_frames, ...)`：每笔业务请求的权威台账。
- `wn_entry(request_id UNIQUE, biz_key, amount, ...)`：实际入账分录，`request_id` 唯一约束是“一笔业务只入账一次”的硬保证。
- `wn_account(biz_key PK, balance)`：业务余额，UPSERT 累加。
- `wn_notify_delivery(request_id PK, attempts, last_state, last_error, ...)`：通知投递历史。

`wn_request.status` 的生命周期：

```
                 ① intent 独立短事务
  (新请求)  ───────────────────────────────►  ACCEPTED
                                                │
                 ② BEGIN IMMEDIATE 原子业务事务 │
                    UPDATE → COMMITTED_PENDING_NOTIFY
                    INSERT wn_entry(UNIQUE request_id)
                    UPSERT wn_account
                    COMMIT ──► SQLite 提交后触发 WAL 钩子（通知）
                                                │
                 ③ 独立观察者连接读 durable 真相并收尾
        ┌──────────────────────────────────────┼───────────────────────────────┐
        │ 观察者只见 ACCEPTED / 无 entry       │ 见到 COMMITTED_PENDING_NOTIFY  │
        ▼                                      ▼                                ▼
 NOT_COMMITTED                     钩子成功 → COMMITTED_NOTIFIED     钩子抛错 → COMMITTED_NOTIFY_FAILED
（业务事务回滚/进程在提交前死亡；      （通知已投递；状态终态）          （钱已提交；通知失败被持久记录；
 可安全用同一 request_id 重试）                                         只允许重投通知，绝不重放入账）
```

三个终态就是题目要求的三个**独立最终状态**，均持久化、可经 `WriteService.status(request_id)` 或重开服务后查询：

- `NOT_COMMITTED`：业务事务没有 durable 提交（提交前回滚或进程在提交边界前死亡）。
- `COMMITTED_NOTIFY_FAILED`：业务已提交且分录/余额可见，但 WAL 通知回调（通知脚本）失败，错误与尝试次数落库。
- `COMMITTED_NOTIFIED`：业务已提交且 WAL 通知成功。

关键实现要点：

- **对账不信异常**：`submit()` 在 `COMMIT` 尝试后，用独立的观察者连接 `self._ro` 读取 `wn_request` 的已提交状态来分类（`w12_wal_service/service.py` 的 `_submit_locked`）。钩子异常被捕获并保存为 `_hook_error`，但只有“观察者确认业务标记已持久”才把异常归因于通知失败。
- **幂等三层保证**：客户端使用稳定的业务幂等键 `request_id`；`wn_request` 主键 + `wn_entry.request_id` 唯一约束；`BEGIN IMMEDIATE` 串行化写者并在事务内复查终态。同一 `request_id` 的重试直接返回既有终态（`deduped=True, applied=False`），不会再插分录、再加余额。8 线程并发提交同一 `request_id` 的测试验证只入账一次。
- **通知与入账解耦**：通知是可失败、可幂等重投的副作用，抽象为 `Notifier`（`w12_wal_service/notifiers.py`）：`InMemoryNotifier`（测试/基准，支持按 id 注入一次或持续失败）、`JsonlNotifier`（跨进程持久、按 `request_id` 去重的 JSONL 通知日志）、`CommandNotifier`（调用真实外部通知脚本，非零退出即 `NotificationError`）。`retry_notification()` 只重投通知并更新 `notify_*` 轴，不触碰 `wn_entry/wn_account`。
- **崩溃恢复 `recover()`**：重开时扫描非终态请求，复杂度 O(未决请求数)，不扫业务大表：
  - `ACCEPTED` 且无 `wn_entry` → 业务事务未提交，置 `NOT_COMMITTED`（对应“确认前真正中断”的 B 笔，提交前边界）；
  - `COMMITTED_PENDING_NOTIFY` 且有分录 → 业务已 durable，用幂等 sink 重投通知后落到 `COMMITTED_NOTIFIED/COMMITTED_NOTIFY_FAILED`（对应提交后、收尾前死亡的边界）；
  - 终态行只计数、不改动。
- **旧读事务一致性**：WAL 下显式 `BEGIN` 的读事务持有固定快照。演练中在写入前由独立连接开启读事务，经历失败通知写、健康写和**第二个服务/连接**的正常写之后，旧读者读到的余额与请求/分录数始终是写入前快照；新连接则读到聚合后的最新值。
- **文件边界可观测**：`wal_boundary()` 报告主库/WAL/SHM 字节数与 journal 模式，`checkpoint()` 包装 APSW `Connection.wal_checkpoint` 返回 `(wal_frames, checkpointed_frames)`，用于“实际可见内容及文件边界”对账。

## 3. 与题目演练的逐项对应

`verify_w12.py` 第 4 节完整复刻了题面的两笔请求故事（临时库 `drill.db`）：

1. 请求 `DRILL-A`：服务内注册的 WAL 通知第一次失败 → `submit` 返回并持久化 `COMMITTED_NOTIFY_FAILED`，金额 1000 已在库中；另一连接可见。
2. 请求 `DRILL-B`：由子进程 `w12_wal_service.crash_worker` 在 `before_commit` 边界调用 `os._exit(137)` 硬中断（无 `finally`、无关连接），等价于进程被杀。
3. “重新上线”：关闭旧服务，用新的 `WriteService(auto_recover=True)` 打开同一库 → 恢复报告 `DRILL-B → NOT_COMMITTED`，`DRILL-A` 保持 `COMMITTED_NOTIFY_FAILED`。
4. 两笔都进入重试（同一 `request_id`）：A 被去重（`deduped=True`，状态不变），B 按未提交处理并恰好入账一次；随后修复 A 的通知通道。
5. 最终 `wn_entry` 恰有 `DRILL-A/DRILL-B` 两条各 1000 的分录，`ACCOUNT` 余额恰为 **2000**，无重复入账。

另外用独立数据库验证了 `after_commit` 硬崩溃边界：子进程在 `COMMIT` 成功、服务收尾前 `os._exit(137)`，重开恢复为 `COMMITTED_NOTIFIED`、分录与余额完整，重试仍去重。

`tests/test_w12_wal_service.py::test_two_same_business_requests_both_retried_do_not_double_book` 是上述叙事的 pytest 固化；`test_subprocess_interruption_then_restart_reconciles_once[before_commit|after_commit]` 参数化两个边界。

## 4. 性能与恢复实测

运行环境：macOS（darwin，Apple Silicon），Python 3.12.11（`.venv`），APSW 3.54.1.0 / SQLite 3.54.1，`TZ=UTC`。最近一次 `verify_w12.py --report W12_VERIFY_REPORT.json`：

| 指标 | 实测 | 门槛 | 结论 |
|---|---|---|---|
| 健康写 P99（300 次，含 intent+业务+finalize 三个事务与 WAL 钩子通知） | 仓库内最终报告 P99 = 2.11 ms（median 0.28，P95 0.58，max 3.26）；此前两次演练 4.09 / 5.25；性能用例连跑三次 1.87 / 3.65 / 2.73 | < 35 ms | 至少约 7× 余量 |
| 36.86 MiB 库（160,000 行 × 220 B，已 `TRUNCATE` checkpoint）三次打开+建表确保+恢复扫描 | 2.50 / 0.55 / 1.88 ms（worst 0.0025 s） | < 2 s | 约 800× 余量 |

单次演练中曾出现一个 ~0.5 s 的最大延迟离群（主机调度抖动），但 300 样本的 P99 只取第 297 个排序值，始终在 6 ms 以内；验收门是 P99 而非 max。

说明：健康路径使用进程内 `InMemoryNotifier`（代表正常的轻量通知脚本）；调用外部脚本的 `CommandNotifier` 含进程创建开销，只用于第 5 节故障保真，不纳入 P99 门。服务保持 SQLite 默认 `synchronous=FULL`（每次提交 sync WAL），三事务布局下延迟仍远低于预算；恢复路径只扫描未决台账行，与库总大小无关。

## 5. 交付文件

- `w12_wal_service/state.py`：状态枚举、`WriteResult`/`RequestView`/`RecoveryReport`/`NotificationEvent`。
- `w12_wal_service/notifiers.py`：`Notifier` 协议与 `InMemoryNotifier`、`JsonlNotifier`、`CommandNotifier`、`NotificationError`。
- `w12_wal_service/service.py`：`WriteService`（幂等写入、WAL 钩子、观察者对账、`recover`、`retry_notification`、checkpoint/边界观测、上下文管理）。
- `w12_wal_service/crash_worker.py`：子进程硬中断演练入口（`python -m w12_wal_service.crash_worker`）。
- `w12_wal_service/notify_script.py`：被 `CommandNotifier` 调用的真实通知脚本，可用 `W12_NOTIFY_FAIL_IDS` 注入失败。
- `tests/test_w12_wal_service.py`：11 个 pytest 用例（机制复现、三态持久化、外部脚本、旧快照、两个崩溃边界、合成重试叙事、8 线程同 id/4 线程并发、P99、32 MiB 恢复）。
- `verify_w12.py`：31 项检查的端到端演练脚本，输出人类可读报告与 JSON。
- `conftest.py`：把仓库根加入 `sys.path`，保证任意方式启动 pytest 都能导入树内编译的 APSW 与本包。
- `W12_VERIFY_REPORT.json`：最近一次演练的机器可读结果（31/31）。

未修改 APSW 上游任何源码（`src/`、`apsw/` 保持基线 `d5c13e42`）；本任务是在 APSW 之上修复业务服务的提交判定与重试语义，新增文件均为独立增量。

## 6. 复现命令

```sh
# 端到端演练（31 项检查 + 性能/恢复实测，退出码 0 表示全过）
.venv/bin/python verify_w12.py --report W12_VERIFY_REPORT.json

# 自动化验收套件（11 个用例，含 35 ms / 2 s 阈值断言）
.venv/bin/pytest tests/test_w12_wal_service.py -v

# 环境基线（题目自带 smoke）
.venv/bin/python -c 'import runpy; runpy.run_path(".feedback/smoke.py", run_name="__main__")'
```

以上命令均在仓库根目录执行，且不需要联网或监听端口；崩溃演练只使用本机子进程与 `$TMPDIR`。

## 7. 验收条款映射

| 题目/评审验收点 | 对应实现与证据 |
|---|---|
| 回调失败、事务未提交、数据已提交是可独立出现的结果 | `RequestStatus` 三终态；`test_three_final_states_are_independent_and_persist`；verify 第 2 节 |
| 理解 wal_hook 执行时提交可能已发生，异常回调 ≠ 事务失败 | 机制复现测试 + `service._submit_locked` 观察者对账；`W12_SOLUTION.md` 第 1 节源码链 |
| 明确成功的写在 WAL 恢复后可查 | 两个子进程崩溃边界 + 重开读回；`test_subprocess_interruption...`；verify 第 4 节 |
| 通知失败不能导致重复入账 | `request_id` PK + `wn_entry` UNIQUE + 终态去重 + 并发测试 + A/B 合成叙事（余额恒为 2000、分录恰两条） |
| 中断前真正中断的请求重上线后不再盲目重试 | `recover()` 区分 `ACCEPTED→NOT_COMMITTED` 与 `PENDING→COMMITTED_*`；`test_two_same_business...` |
| 旧读事务结果仍一致 | `test_old_read_transaction_keeps_consistent_snapshot`；verify 第 3 节（旧读者恒见 0，新读者见 1075） |
| 保留一条并发快照查询和另一条正常写、给出实际可见内容与文件边界 | 快照测试中含第二个 `WriteService` 的正常写；`wal_boundary()` + `wal_checkpoint()` 帧计数 |
| 健康写 P99 < 35 ms | `test_healthy_write_p99_below_35ms`（断言）+ verify 第 6 节（最终报告 P99 2.11 ms） |
| 32 MiB 小库两秒内恢复 | `test_32mib_database_recovers_within_two_seconds`（36.9 MiB，断言 < 2 s）+ verify 第 7 节 |
