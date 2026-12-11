# T004 批次派发局部失败后的成员对账 — 验收脚本

本目录是题面验收条件的可复现实验，全部通过 `.lab/lab.py` 在隔离 Linux 容器中运行；
每次请求都会新建两个独立 PostgreSQL 17（`LAB_OLD_HOST` / `LAB_NEW_HOST`）和最多 4 个
对等客户端容器，工作区挂载为 `/work`，并使用本仓库 `lib/` 的代码（`RUBYLIB=/work/lib`）。

## 双库 + 单进程核心验收（旧库全收、新库一笔约束失败、同凭证补齐、逐批摘要对账）

```bash
python3 .lab/lab.py --seconds 240 -- ruby t004/acceptance.rb both
```

`both` 会并发运行 `side old` 与 `side new` 两个子场景：

- old：业务批次 `BB-T004` 的 4 个成员全部受理并完成，回执 4/4。
- new：另一个批次 `BB-NEIGHBOR` 先占用同号成员 `#2`；`BB-T004#2` 由服务端触发器
  注入真实 `UniqueViolation (23505)` 约束失败并回滚该成员受理。
- 修复前的缺陷（已用独立复现脚本确认）：批次按已受理的 3 个成员完成，回执假“全收”；
  按成员号（不按业务批次作用域）的朴素对账会把 `BB-T004#2` 顶替成 `BB-NEIGHBOR#2`；
  对已完成批次用同凭证补齐被 `Batch::AlreadyFinished` 拒绝。
- 修复后：带 manifest 的批次在缺成员时保持 `enqueued`，`Batch#receipt` 精确给出
  `missing_member_keys=["BB-T004#2"]`，且不触发成功回调；用同一业务凭证
  `BB-T004#2` 补齐后，实测回执翻转耗时约 40–90 ms（上限 2000 ms），成员恰好执行一次，
  success/finish 回调各一次；最终 `member_digest` 与客户台账在两库逐键一致。
- 同时有 200+ 普通作业在真实 `SolidQueue::Worker`（`queues: "*"`）下持续投递，
  p99 约 50–60 ms、最大约 110 ms，无超过 2 s 的超时。

成功标志：`T004_COMPARISON_JSON {"match":true,...}` 与 `T004_ACCEPTANCE_OK`，
进程退出码 0；每个检查打印 `T004_CHECK <name> PASS`。

## 三个生产容器持续压测（`--peers 3`）

```bash
python3 .lab/lab.py --peers 3 --seconds 240 -- ruby t004/acceptance.rb fleet
```

- peer 0 作为协调者运行上面的双库核心验收（`T004_FLEET_CORE_OK`）。
- peer 1/2 各自为 old/new 两个库启动持续 35 s 的普通作业生产+消费子进程
  （每侧约 1550 个作业，全部 drained，p99 ≈ 52 ms，零 >2 s），打印
  `T004_FLEET_SUPPORT_OK peer=<n> side=<old|new>`。
- 三个对等容器、两个独立 PostgreSQL 同时持续运行。

## 仓库自带 minitest 在夹具中的运行

夹具镜像含 Rails 8.1 / minitest 6 / sqlite3 / pg，但不含 mocha/debug；
`test-shims/` 提供仅覆盖 `batch_test.rb` 所用 `any_instance.stubs/raises/unstub`
的最小 mocha 与空 debug 桩。`run_batch_tests.rb` 用 SQLite 准备
`test/dummy/db`（主库迁移 + `queue_schema.rb`），然后运行指定测试文件：

```bash
python3 .lab/lab.py --seconds 240 -- sh -c \
  'RUBYLIB=/work/t004/test-shims:/work/lib \
   T004_TEST_FILES=test/models/solid_queue/batch_test.rb,test/models/solid_queue/batch_member_test.rb,test/models/solid_queue/batch_pending_migrations_test.rb,test/integration/batch_lifecycle_test.rb \
   ruby t004/run_batch_tests.rb'
```

最近一次结果：61 runs / 361 assertions / 0 failures / 0 errors。

## 文件

- `schema_pg.sql`：PostgreSQL 版 Solid Queue 全量 schema（含新增
  `solid_queue_batches.batch_key` 与 `solid_queue_batch_members`），以及题面的
  客户台账 `t004_batches/t004_members`、执行证据表和约束失败门控表/触发器。
- `boot.rb`：从 `/work/lib` 加载本仓库代码并用 Zeitwerk 装配 `app/models`、`app/jobs`，
  按 `T004_SIDE=old|new` 连接对应 PostgreSQL。
- `scenario_lib.rb`：约束门控、逐成员受理（台账 + Batch 入队同事务）、
  朴素同号对账、真实作业 drain 等辅助方法。
- `acceptance.rb`：`side|both|support|fleet` 四个子命令与全部断言/计时。
- `run_batch_tests.rb`、`test-shims/`：仓库测试的夹具运行器与桩。
