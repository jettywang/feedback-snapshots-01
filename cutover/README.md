# 定时校正：跨两套 PostgreSQL 的设备锁与结算迁移

替代 Sequel 直连单库 `pg_advisory_lock` 的新库。设备粒度互斥、fencing、
幂等结算与在线切流全部在 `cutover/` 内，不修改 Sequel 源码。

## 要解决的故障

旧实现把锁绑定在单个数据库连接/单库事务上：

- 两个服务实例连到两套库后，同一设备号在每套库各拿一把锁 → 同一设备两次校正重叠。
- 另一台设备被长事务占住时，后来的连接一直阻塞在锁等待上，旁路设备也无法前进。

## 正确性原语

- **路由代际**：`drill_control.generation`（权威存放在 old 库）。奇数代际新租约走
  old，偶数代际走 new；回退再写回奇数。在途租约始终留在它获取时的库，直到释放，
  所以切流不会让一台设备同时在两套库上活动。
- **fencing token**：每库一张 `routing_seq` 单行序列，租约获取时在同一事务内自增，
  令牌随租约与结算流水落库，用于拒绝陈旧持有方。
- **单持有方**：
  - 库内：部分唯一索引 `device_leases_active_uk (device_id) WHERE released_at IS NULL`，
    加上获取事务里的 `pg_advisory_xact_lock(hashtextextended(device_id,0))` 串行化并发。
  - 跨库：获取前查询对端库是否仍有该设备的活动租约；有则抛 `PeerBusy`，对端不可达则
    失败关闭（`PeerUnavailable`），绝不发放第二把锁。
- **幂等结算**：`settlements.settle_id = lease_id`（UUID），`INSERT ... WHERE NOT EXISTS`
  + 主键 / `(device_id, attempt_no)` 唯一约束。连接在结算中断开后用同一键重试，
  已提交则命中 `AlreadySettled`，不会产生第二条流水。
- **可核对锁记录**：长占用期间用独立长连接持有会话级 advisory lock，并把 `pg_locks`
  快照（含 bigint 锁的 `classid/objid/objsubid` 三元组）写入 `lock_snapshots`；
  结算流水带相同 `lease_id` 与 `fencing_token`，可逐项对应。
- **协调安全**：屏障键以 `LAB_EXPERIMENT` 命名空间隔离，协调表只 upsert 不截断，
  避免快成员推进时清掉慢成员的屏障键。

## 文件

- `sql/schema.sql`：两套库共用的幂等 DDL。
- `lib/cutover.rb`：`Router`（代际/屏障/度量）、`LeaseManager`（获取/校验/结算/释放/快照）。
- `lib/worker.rb`：端到端工作单元与 `FailureInjector`（在提交前、提交后两个确定点断连）。
- `bin/migrate.rb`：单独向 old/new 应用 DDL（演练本身也会幂等自举建表）。
- `bin/drill.rb`：4 容器 SPMD 演练与 `Reconciler` 自动核对。
- `spec/stats_and_retry_spec.rb`：纯 Ruby 单元测试（本地可跑）。

## 运行

Linux 实验容器使用系统原生 gem（`/opt/feedback-gems`），不能用强制 darwin
`GEM_HOME` 的 `.feedback/ruby-env.sh`；`-I/work/lib` 让容器加载本仓库的 Sequel。

```sh
# 可选：单独迁移到两套库
python3 .feedback/lab.py -- ruby -I/work/lib cutover/bin/migrate.rb

# 四容器并行演练：old -> 切到 new（含长占用阻塞验证）-> 回退 old
python3 .feedback/lab.py --peers 4 --seconds 240 -- ruby -I/work/lib cutover/bin/drill.rb

# 本地纯 Ruby 单元测试（无需数据库）
bash .feedback/ruby-env.sh cutover/spec/stats_and_retry_spec.rb
```

核对报告写入 `cutover/run/report.json`。

## 演练覆盖的场景

- 4 个并行写入容器，旁路设备按 peer 分区、同库并发写入。
- 一台设备（`dev-LONG`）在 old 长占用 14s，期间切到 new：new 侧获取被 `PeerBusy`
  拒绝，长占用结束后再回退，旁路设备全程继续前进。
- 两台设备分别在结算事务 **提交前**（回滚路径）与 **提交后**（已落库路径）被
  `pg_terminate_backend` 断连，随后正常重试，均只保留一条流水。

## 验收断言（Reconciler，最近一次 4 容器演练全部通过）

1. `single_active_holder`：库内与跨库均无活动租约时间窗重叠。
2. `one_settlement_per_lease`：111 个已结算租约各恰好一条流水。
3. `no_duplicate_device_attempt`：无重复 `(device_id, attempt_no)`。
4. `locks_match_ledger`：advisory 锁三元组与长占用租约/结算的 fencing token 逐项对应。
5. `long_hold_blocked_new_side`：长占用在 old 时 new 侧 `PeerBusy` 且无租约。
6. `no_double_settle_after_kill`：两个断连点重试后都只有一条流水。
7. `latency_within_budget`：108 个旁路样本，各阶段 P99 相对健康基线增幅 ≤ 80 ms
   （实测 old 20.96 / new 16.89 / 回退 16.53 ms）。
8. `phases_present`：old / cutover_new / rollback_old 三阶段都有流量。
9. `metric_breakdown`：每阶段都有 `settled` 结果，非结算结果（PeerBusy、断连注入）可见可查。
