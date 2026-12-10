# W30 验收工程：取消提交等待与 SQLite 恢复后的事务结果对齐

对应题目 `FB-20261209-SS-W30`（aiosqlite，上游 `9b127ce` / 基线 `553a989`）。

## 根因

`aiosqlite` 把每个连接的操作放进单条 worker 线程串行执行。`Connection.commit()`
在事件循环线程创建一个 `asyncio.Future` 并把 `(future, commit)` 投入队列；调用方
用 `asyncio.wait_for(..., timeout=...)` 超时或 `task.cancel()` 时，被取消的只是
**等待这个 future 的协程**（旧实现里被取消的还有 future 本身），worker 线程里的
`sqlite3.Connection.commit()` 仍会执行完。于是出现题目中的现象：

- 第一笔（`r1`）的提交实际已经 durable，重开后有值；
- 调用方只观察到超时/取消，把它标成“未发生”；
- 盲目重试会重放已确认的整组业务，甚至覆盖另一个请求（`r2`）已持久化的内容；
- 崩溃时 WAL 未整理完，SQLite 自身恢复只保留已提交事务、丢弃残缺尾，但应用缺少
  一套与真实提交边界对齐的、可查询的结果状态。

## 库内修复

- `aiosqlite/core.py`
  - `_execute` 改用 `asyncio.shield(future)`：等待方取消不再取消 worker 负责
    resolve 的 future，操作的真实结果始终可收敛。
  - 新增 `CommitState` / `CommitOutcome` 与 `Connection.commit(receipt_id=...)`：
    提交边界在 worker 线程记录 `pending → committed/failed`，等待被取消后仍可通过
    `db.get_commit_outcome(id)` / `outcome.wait()` 查到真实终态。`commit()` 无参
    调用保持向后兼容（返回值由 `None` 变为 `CommitOutcome`，不影响 `await`）。
- `aiosqlite/outcomes.py`（新模块，已从 `aiosqlite` 顶层导出）
  - `TxState`：`waiting / wait_cancelled / committed / not_committed /
    rolled_back / unknown`，三种要求的结果互不相同、可查询。
  - `OutcomeLedger`：在**与业务整组更新同一个事务**里写 `aiosqlite_txn_receipts`
    回执；另用 `aiosqlite_txn_intents` 预先提交 `pending` 意图。回执与业务原子
    可见，因此“有 committed 回执 = 整组已提交”；崩溃后残留 `pending` 意图且无回执
    的整组即 `not_committed`，没有任何成功状态。
  - `write(request_id, steps, ...)` 幂等：已存在 committed 回执时直接返回
    `replayed=True, applied=False`，**不再执行整组语句**，所以恢复出的已确认业务
    不会重放，也不会牵连其他请求的行。
  - `submit(...) -> WriteHandle`：流水线是独立 asyncio task；`handle.wait()` 的
    超时/取消只取消等待并把状态记为 `wait_cancelled`，不影响 worker 提交；
    `handle.peek_state()` / `ledger.peek_state()` 可在提交仍被阻塞时只读内存状态，
    不向同一 worker 队列排队。
  - `state()` / `reconcile(attempted=...)` / `reconcile_path()` 供重开后的新
    进程对账。

## 验收脚本

`w30_acceptance.py` 是与题目逐条对应的可执行规格，全部使用真实文件库、WAL、
子进程硬退出和独立进程重开：

```sh
.venv/bin/python .feedback/w30/w30_acceptance.py all
# 分阶段：writer（硬退出 137）/ reopen（对账+重试）/ perf（P99）/ fdcheck（10 次重开）
.venv/bin/python .feedback/w30/w30_acceptance.py all --gate-mode after
```

`all` 依次在独立子进程中运行：

1. `writer`：闸门把 `r1` 的**组提交**卡在 worker 线程（`before` 模式在真实
   commit 前阻塞，`after` 模式在真实 commit 后阻塞）；调用方 0.25s 超时取消
   等待，观测到 `wait_cancelled`；放行后 `r1` 最终 `committed`。
2. `r2` 经第二个独立 `aiosqlite.connect` 正常提交。
3. `r3` 是一组两条更新，只写 `pending` 意图、组语句留在未提交事务中，随后
   `os._exit(137)` 硬退出（不 close、不 checkpoint；现场 WAL 约 70–82 KiB）。
4. `reopen`（新进程）：SQLite 自动恢复；断言 `r1=first-value`、`r2=second-value`
   存在且 `r3a/r3b` 不可见；三态分别为 `wait_cancelled`（writer 现场）、
   `committed`（r1/r2）、`not_committed`（r3）且彼此不同。
5. 用会改写 `r1` 内容的步骤重试 `r1`：回执短路、不重放，`r1` 原值与 `r2` 内容
   均不变、行数不变；重试真正未提交的 `r3` 则整组只生效一次，再次重试幂等。
6. `perf`：300 次健康小写台账写（含意图与回执两次短提交），P99 实测约
   1–12 ms，阈值 45 ms。
7. `fdcheck`：10 次 `OutcomeLedger.open/close` 与 10 次原生 `aiosqlite.connect`
   重开，Linux 走 `/proc/self/fd`、macOS 回退 `lsof`；FD 增量为 0，worker
   线程数不增长。

退出码 0 表示全部检查通过；stdout 中 `W30_RESULT {...}` 是机器可读报告。

## 库回归测试

```sh
.venv/bin/python -m pytest aiosqlite/tests/test_outcomes.py -v
.venv/bin/python -m aiosqlite.tests          # 上游 SmokeTest + 新 OutcomeLedgerTest
```

`aiosqlite/tests/test_outcomes.py` 覆盖：取消等待不撤销已提交事务、核心
`CommitOutcome` 跨任务取消可查、三态对账、确认重试不重放且不波及他请求、
失败组原子回滚、10 次重开 FD 不增长（Linux）、P99 < 45 ms，以及以子进程方式
运行本验收脚本的端到端用例。

## 应用侧正确用法（模式）

```python
ledger = await OutcomeLedger.open("app.db")  # WAL + 回执表
try:
    handle = ledger.submit("request-42", [
        ("update account set balance = balance - ? where id = ?", (10, "A")),
        ("insert into ledger_log(request_id) values (?)", ("request-42",)),
    ], group_id="group-42", payload={"amount": 10})
    try:
        await asyncio.wait_for(handle.wait(), timeout=2.0)
    except asyncio.TimeoutError:
        # 等待被取消不等于事务失败：查询真实终态，不要直接重放。
        state = ledger.peek_state("request-42")          # wait_cancelled / committed
        receipt = await ledger.state("request-42")       # 落库回执为准
        if receipt.state is TxState.COMMITTED:
            ...  # 已确认，禁止重放；需要时用同一 request_id 重试只会拿回执
finally:
    await ledger.close()

# 进程崩溃后，在新进程里：
report = await reconcile_path("app.db", attempted=["request-42", "request-43"])
# report.committed -> 已确认业务（重试幂等）；report.pending -> 未提交整组（无成功状态）
```
