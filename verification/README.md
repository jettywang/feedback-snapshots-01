# W34 验收：区分写锁排队与过期读快照

对应题目 `FB-20261209-SS-W34`（UID 76503）。本目录的脚本把题目描述的
“Ruby 盘点服务用已打开的读事务追加修订、并行写与 WAL 整理交错、重开后
已确认修订重复报名”完整复现并逐条验收。

## 改动概览（gem 本体）

- `lib/sqlite3/constants.rb`：新增 `ErrorCode::BUSY_RECOVERY`(261)、
  `BUSY_SNAPSHOT`(517)、`BUSY_TIMEOUT`(773)。
- `lib/sqlite3/errors.rb`：新增 `SQLite3::BusySnapshotException < BusyException`；
  异常新增 `#extended_code`、`#busy_snapshot?`、`#waitable_lock?`、`#primary_code`。
  即使连接没有打开 `extended_result_codes`，C 层也会用
  `sqlite3_extended_errcode()` 识别 517 并抛出专用类，且该异常的 `#code`
  直接给出 517。
- `ext/sqlite3/exception.c`：按扩展码把 `SQLITE_BUSY_SNAPSHOT` 映射到新异常类，
  三个 raise 入口都写入 `@code`（调用返回码，保持兼容）与 `@extended_code`。
- `lib/sqlite3/database.rb`：新增 `Database#transaction_with_retry`。
  - `BusySnapshotException`：快照已过期，等待无用；回滚后用新快照重跑整个块。
  - 其余 `BusyException`（可继续等候的写锁）：先依赖连接自身的
    `busy_timeout`/`busy_handler`，超时后回滚并指数退避重试。
  - 块必须可重复执行；盘点修订用稳定 revision id +
    `INSERT ... ON CONFLICT(revision_id) DO NOTHING`，并与库存增量在同一事务提交。
- 测试与验收：`test/test_w34_busy_snapshot_recovery.rb`（9 个 minitest）、
  `test/support/inventory_ledger.rb`（盘点服务参考实现）、
  `verification/w34_inventory_recovery.rb`（29 项端到端检查）。

## 构建原生扩展（离线环境）

工作区已构建并安装好 `lib/sqlite3/sqlite3_native.bundle`（链接系统 SQLite
3.51，含 `BUSY_SNAPSHOT`）。如需重新构建：

```sh
bash verification/build_extension.sh
```

标准打包构建（mini_portile 下载 SQLite 3.54）在当前无网络沙箱中不可用；
系统 SQLite 与基线运行时（`.venv` 中预置 bundle 同样链接
`/usr/lib/libsqlite3.dylib`，版本 3.51.0）行为一致。

## 运行端到端验收

```sh
bash .feedback/ruby-env.sh verification/w34_inventory_recovery.rb
```

全部通过时末尾输出 `W34_RESULT PASS`、`W34_SUMMARY total=29 passed=29 failed=0`。
覆盖：

1. 普通写锁竞争：精确抛出 `SQLite3::BusyException`，`code=5`，`waitable_lock?=true`；
   Ruby busy 回调在持锁线程释放后被调用 21 次、约 131ms 后重试成功。
2. 过期读快照：默认（未开扩展码）即抛出 `BusySnapshotException`，
   `code=extended_code=517`，立即返回（约 0.1ms），busy 回调调用 0 次；
   rollback 后连接仍可用。
3. 交错场景：4 个并行写线程（64 笔）、1 个 checkpoint 线程（48 次
   PASSIVE/TRUNCATE，其中 16 次 TRUNCATE 因旧读者钉住 WAL 返回 busy）、
   1 个一直打开的旧读事务（快照计数与库存始终停在开局值）、10 次
   “旧读事务直接追加”全部被识别为 snapshot 并经幂等助手恢复，无一笔朴素提交。
4. 重开对账：96 个 revision id 重放后全部 `:duplicate`，无重复分组；
   三个商品的 `inventory.stock == 种子 + SUM(delta)` 全部成立；
   重开后可继续写并再次重开稳定。
5. 崩溃恢复：子进程写入 24 笔崩溃批次后被 `SIGKILL`（实测有 6–7 笔先落回执），
   重开经 WAL 恢复可见已提交修订；整批重放后 24 个 id 各一行
   （6–7 duplicate + 17–18 applied），widget 库存恰为 148
   （=100 + Σ(1..3)×8）。
6. 性能：1000 次健康账本短写 P99 约 0.4–2.6ms（预算 35ms，余量 >13×）；
   2000 次裸插入 P99 < 0.2ms。

## 运行新增单元测试

```sh
ruby -Ilib -Itest test/test_w34_busy_snapshot_recovery.rb
```

预期 `9 runs, 34 assertions, 0 failures, 0 errors`。

## 环境说明

本沙箱的 Seatbelt 对 `Process.fork` + SQLite 连接继承不稳定：上游套件中
若干 `*_raise_does_not_deadlock_other_threads_using_the_connection` 与
`test_discarding.rb` 的 fork 用例在**未修改的基线 C 扩展**上同样会出现子进程
段错误/空管道（崩溃栈位于 fork 后 `ForkSafety.discard` 关闭继承连接的
os_log 路径），以及 macOS 自带 libsqlite3 不导出 `sqlite3_enable_load_extension`
导致 `test_load_extension_is_defined_on_expected_platforms` 失败。这些都是
环境噪声，与本补丁无关；本验收脚本的崩溃阶段改用 `Process.spawn` 子进程 +
`SIGKILL`（并清空 ForkSafety 跟踪列表），主流程不依赖进程内 fork。
