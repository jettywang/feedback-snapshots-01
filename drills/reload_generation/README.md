# ConnectionPool 换代失败与恢复演练（可复跑）

本目录是一次**纯本地、可重复执行**的故障演练：值班对 `ConnectionPool#reload`
执行配置代数换代（gen1 `cfg-v1-old` → gen2 `cfg-v2-new`）时，第一轮清理回调在
**已经关闭两个空闲旧连接之后**抛错；池中同时存在一个被其他线程持有、跨过换代的
旧租约。演练用本地假客户端复现失败，执行一套带台账的恢复流程，并按两种线程顺序
证明：旧对象不会被发给新作业，旧对象不会被重复清理，且新配置在满足判据时才安全开放。

- 被测库：仓库内的 `connection_pool` 3.0.3（真实 `ConnectionPool#reload / checkout / checkin / discard_current_connection / shutdown` 路径）
- 依赖：仅 Ruby 标准库（`json` / `thread` / `time`），无需网络、外部后端、端口或 gem 安装
- 最近一次正式复跑：`run_id=20261206-030052`，3 个场景、38 项断言（A/B 各 14、C 10）全部通过，退出码 0
- 阴性对照：把故障注入改为不触发后，演练如预期判 `FAIL`（`round1_cleanup_raised_after_some_idle_closed` 失败），证明断言有效

## 一键复跑

```sh
# 仓库根目录下（任选其一）
ruby drills/reload_generation/run_drill.rb
./drills/reload_generation/run.sh

# 或使用仓库自带的 feedback bundle（与基线测试同一环境）
.feedback/bundle-env exec ruby drills/reload_generation/run_drill.rb

# 把日志写到指定目录（默认 drills/reload_generation/logs/）
ruby drills/reload_generation/run_drill.rb "$TMPDIR/reload-drill-logs"

# 仓库测试体系内的等价断言（临时日志目录，hermetic）
.feedback/bundle-env exec ruby test/test_reload_generation_drill.rb
```

运行约 10 毫秒级，全部线程用 `Queue` 握手做确定性调度，没有 `sleep` 竞态；
重复运行会覆盖 `logs/` 下的产物，事件序号与判定结果稳定可复现。

## 交付产物

| 文件 | 内容 |
| --- | --- |
| `logs/drill.log` | 人类可读时间线：每条事件带全局序号、毫秒时间、场景、线程、事件名与关键字段 |
| `logs/drill.jsonl` | 结构化事件流（每行一个 JSON），可直接 `jq` / 脚本核对借还关与代数 |
| `logs/drill-result.json` | 机器裁决：每个场景的 14/14/10 项检查、顺序标记、每个假客户端的 `close_count` |
| `logs/SUMMARY.txt` | 中文裁决摘要与安全门结论 |
| `lib/fake_client.rb` | `FakeClient`（带代数标签、幂等 `close!`、使用计数）、`ConfigSwitch`、`ClientLedger`、`LeaseRegistry` |
| `lib/recovery.rb` | 故障注入 `CleanupFault/RoundOneCleanup`、`GenerationGuard`、`RecoveryCoordinator`（R1–R5）、`GuardedBorrow` |
| `lib/drill_runner.rb` | 拓扑搭建、场景 A/B/C 编排、不变量审计、报告生成 |
| `run_drill.rb` / `run.sh` | 入口 |

## 演练拓扑（每个场景一个全新池）

场景 A/B 使用 `size: 4` 的池，工厂块每次从 `ConfigSwitch#current` 读取当前代数：

1. 线程 `A-borrow-first/old-lease-holder` **最先**真实 `checkout` 拿到 `A-C-001`（gen1），
   执行一条在途旧作业后停在释放握手点，租约一直持有到主流程发信号——这是“跨过换代的在用租约”。
2. 三个 warm 线程并发 `checkout` 分别创建 `A-C-002 / A-C-003 / A-C-004`（均 gen1），
   全部借出后才统一放行 `checkin`，于是空闲栈里确定性地有 3 个不同的旧连接。
3. 此时台账：4 个 gen1 客户端（3 空闲 + 1 租约），`@created=4`，`pool.idle=3`。

场景 C 是守卫自检：把一个 gen1 客户端直接注入空闲栈，模拟“绕过归还策略的旧连接被重新入队”。

## 故障注入与第一轮真实结果

值班调用的就是真实 API：

```ruby
pool.reload { |conn| cleanup.call(conn) }   # cleanup = RoundOneCleanup（带故障计划）
```

故障计划 `raise_on_call: 3`：第一轮按栈 LIFO 顺序清理 3 个空闲对象——

- 第 1 次回调关闭 `A-C-004`（`CLIENT_CLOSE close_count=1`）；
- 第 2 次关闭 `A-C-003`（`close_count=1`）；
- 第 3 次处理 `A-C-002` 时，回调在调用 `close` **之前**抛出
  `ReloadDrill::CleanupCallbackError`（模拟清理钩子自身崩溃）。

异常沿真实栈传播：`RoundOneCleanup#call` → `TimedStack#shutdown_connections`
（`lib/connection_pool/timed_stack.rb:189`）→ `TimedStack#shutdown`
（`lib/connection_pool/timed_stack.rb:99`）→ `ConnectionPool#reload`。

日志 `RELOAD_CALL_FAILED` 记录异常类、消息与前 4 行 backtrace；
`GATE_DIAGNOSTIC_AFTER_FAILURE` 记录：

- `shutdown_block_present=true`：当前 gem 的 `TimedStack#shutdown(reload: true)`
  只有在 `shutdown_connections` 正常返回后才执行 `@shutdown_block = nil`
  （`lib/connection_pool/timed_stack.rb:100`），回调抛错会跳过复位，残留的清理块把
  `pop` 挡在 `PoolShuttingDownError`；紧接着的 `POST_FAILURE_BORROW_REFUSED`
  证实故障后新借用被拒绝——**此时新配置还不能打开**。
- `idle=0`：三个空闲条目都已被 `shutdown_connections` 弹出队列（弹栈发生在回调之前），
  其中两个已关、一个 `A-C-002` 仍开着；`created_count=1` 只簿记了仍在外的 `A-C-001`。
  也就是说，**池栈自身已经丢失了对 `A-C-002` 的引用**，恢复必须靠外部清理台账清点。

## 恢复步骤（R1–R5，全部对应日志事件）

1. **R1 捕获失败轮**（`RECOVERY_STEP R1_capture_failed_round`）：保存异常、回调调用次数
   （`cleanup_invocations=3`）和残留闸门状态，禁止把异常吞掉或直接重试 `reload`。
2. **R2 台账分类**（`INVENTORY_CLASSIFICATION`）：以 `ClientLedger`（工厂制造过的每个对象）
   为权威清单，把 gen1 对象分成三类：
   - `already_cleaned=[A-C-003,A-C-004]`：已有 `CLIENT_CLOSE` 且 `closed?=true`，**不得再关**；
   - `finalizable_idle=[A-C-002]`：已被弹栈但回调在关闭前崩溃、仍打开，**可由恢复流程收尾**；
   - `leased_crossing=[{client_id:A-C-001, thread:.../old-lease-holder}]`：另一线程仍持有，
     标记为 `must_not_issue`，归还时走 discard 而不是重新入队；
   - `must_not_issue` 列出全部 4 个 gen1 id：任何 gen1 对象都不得发给 gen2 新作业。
3. **R3 台账兜底收尾**（`R3_finalize_remaining_idle_old`）：对 `finalizable_idle`
   调用幂等的 `ClientLedger#finalize!` → `FakeClient#close!`，`A-C-002` 恰好关闭一次。
4. **R3b 重试幂等探针**（`R3b_idempotent_retry_probe`）：对所有非租约旧对象再执行一遍
   收尾（模拟恢复任务至少一次重试）。三个对象全部产生
   `CLIENT_CLOSE_DUPLICATE_SKIP ... close_count=1` 与 `LEDGER_FINALIZE close_performed=false`，
   证明重复清理被幂等闸挡住。
5. **R4 清除残留闸门**（`R4_clear_reload_gate` + `RECOVERY_RELOAD_DRAIN`）：用一个
   **绝不抛错、台账幂等**的清理块再调用一次真实的 `pool.reload`。它替换并跑完
   `TimedStack#@shutdown_block`，成功后把 reload 闸门复位为 `false`；本次栈 drain=0
   （待收尾对象已在 R3 由台账处理）。日志 `shutdown_block_present_after=false`。
6. **R5 跨代租约 discard 归还**：持有线程在归还前设置
   `pool.discard_current_connection { |c| coordinator.finalize_crossing_lease(c) }`，
   再真实 `pool.checkin`。`ConnectionPool#checkin` 的 discard 分支
   （`lib/connection_pool.rb:136`）会 `decrement_created` 并执行清理块、**不把连接 push 回栈**；
   清理块经台账关闭 `A-C-001` 恰好一次，并从 `LeaseRegistry` 注销。

## 何时能安全打开新配置（两个闸门）

恢复流程在 R4 后具备打开新代数的条件，但“安全开放”的时点取决于策略，演练用 A/B 两种
顺序分别证明：

- **服务闸门（顺序 A：恢复后第一次借用在前，最后旧租约归还在后）**
  R1–R4 完成、空闲旧对象全部对账终态、唯一跨代租约已绑定 discard-on-return 且所有新借用
  经 `GenerationGuard` 校验后，即可把 `ConfigSwitch` 指针推进到 gen2 并承接新作业，
  **不必等旧租约归还**。本次复跑的稳定序号：`CONFIG_ADVANCE seq=54` →
  首次新借用 `BORROW new-job-1 A-C-005 gen=2 seq=57`（守卫 `GENERATION_GUARD_OK`，
  工厂因读到新指针而创建 gen2 的 `A-C-005`）→ 第二次借用复用同一 gen2 空闲连接 →
  发释放信号 → 旧租约 `RETURN route=discard A-C-001 seq=73` 并关闭。
  顺序断言 `ordering_A_borrow_precedes_last_return`：`borrow_seq=57 < return_seq=73`。
- **回收闸门（顺序 B：最后旧租约归还在前，恢复后第一次借用在后）**
  若值班策略要求“所有旧资源先回收再切流”，则在 R4 后先放行持有线程：
  `B` 场景中 `RETURN route=discard B-C-001 seq=142` → `LAST_OLD_LEASE_TERMINAL_BEFORE_CUTOVER`
  → `CONFIG_ADVANCE seq=146` → 首次新借用 `B-C-005 gen=2 seq=149`。
  顺序断言 `ordering_B_last_return_precedes_borrow`：`return_seq=142 < borrow_seq=149`。
- **守卫兜底（场景 C）**：即使归还策略被绕过、一个 gen1 旧连接被重新塞进空闲栈，
  带代数校验的 `GuardedBorrow` 第一次 `checkout` 就拿到 `G-C-001 gen=1`，
  `GENERATION_GUARD_REFUSE`（seq=178）→ 经 discard 隔离关闭（`GUARD_QUARANTINE_CHECKIN` seq=181，
  `close_count=1`）→ 重试创建 `G-C-002 gen=2`（seq=183），作业只在 gen2 上执行。

**放行判据（清单）**：

1. 第一轮异常已捕获、分类并落日志，没有静默 partial state；
2. 台账中每个旧代数对象都有终态处置：`closed_confirmed` / `recovery_finalized` /
   `discard_on_return`，且 `close_count == 1`；
3. 残留 reload 闸门已被一次成功的恢复 `reload` 清除（`shutdown_block_present=false`），
   新 `checkout` 不再抛 `PoolShuttingDownError`；
4. 配置代数指针在开放瞬间原子推进到 gen2，工厂此后只造 gen2 客户端；
5. 所有新作业借用都经过代数守卫；跨代旧租约走 discard 归还，杜绝重新入队。

满足 1–5 即“对新作业安全开放新配置”（服务闸门）；若组织要求旧连接物理全部关闭，
则再加一条“最后一个旧租约已归还并关闭”（回收闸门，对应顺序 B）。

## 不变量与断言（每次运行自动校验，失败即非零退出）

- `all_gen1_clients_closed`：A/B 各 4 个、C 1 个 gen1 客户端最终全部 `closed?`；
- `no_double_cleanup_on_gen1`：每个 gen1 客户端 `close_count == 1`（R3b 重试探针额外产生
  duplicate-skip 日志但计数不增）；
- `idle_queue_contains_only_current_generation`：审计时真实 `TimedStack#@que` 中只有 gen2；
- `no_old_generation_use_after_cutover`：`CONFIG_ADVANCE` 序号之后不存在任何 gen≠2 的
  `CLIENT_USE`（切换前 holder/warmup 对旧连接的在途使用是预期且被记录的）；
- `no_lease_left_registered`：`LeaseRegistry` 无残留租约；
- 顺序标记断言 A（借用先于归还）、B（归还先于借用）；
- C 的拒绝/隔离/单次关闭/作业落在 gen2/队列只剩 gen2 五项。

## 日志事件字典（与“真借真还真关真代数”对应）

- 借用：`BORROW`（含 `client_id/gen/job/route=checkout/attempt`）、`LEASE_ACQUIRED`、`GENERATION_GUARD_OK/REFUSE`
- 使用：`CLIENT_USE`（每次假命令，带 `gen` 与动作）、`NEW_JOB_WORK`
- 归还：`RETURN`（`route=queue` 正常回栈 / `route=discard` 隔离）、`GUARD_QUARANTINE_CHECKIN`、`LEASE_RELEASED_FROM_REGISTRY`
- 关闭：`CLEANUP_INVOKE` / `CLEANUP_CALLBACK_CLOSED` / `CLEANUP_FAULT_RAISED` /
  `CLIENT_CLOSE` / `CLIENT_CLOSE_DUPLICATE_SKIP` / `LEDGER_FINALIZE`
- 换代：`CLIENT_FACTORY_CREATE`（工厂实际采用的代数）、`CONFIG_ADVANCE`（`from_gen→to_gen`、gate 说明）、
  `SAFETY_GATE_EVALUATED`
- 恢复与裁决：`RELOAD_CALL_START/FAILED`、`GATE_DIAGNOSTIC_AFTER_FAILURE`、
  `POST_FAILURE_BORROW_REFUSED`、`RECOVERY_STEP`（R1–R5/R3b）、`INVENTORY_CLASSIFICATION`、
  `RECOVERY_RELOAD_DRAIN`、`INVARIANT_CHECK`、`DRILL_ASSERTION`、`SCENARIO_VERDICT`、`RUN_FINISH`

## 演练暴露的库级边界（供生产加固参考，本次未改库代码）

- `ConnectionPool::TimedStack#shutdown` 在 reload 模式下若清理块抛错，
  `@shutdown_block = nil if reload` 不会执行，池会停在“关闭中”，所有后续 checkout 抛
  `PoolShuttingDownError`，直到再次成功调用 `reload/shutdown`（见
  `lib/connection_pool/timed_stack.rb:92`）。
- reload 只在调用当时清理**空闲栈**；跨代在途租约在 reload 返回后才归还时，由于
  reload 已复位 `@shutdown_block`，`TimedStack#push` 会把旧对象正常重新入队
  （现有测试 `test_length_after_shutdown_reload_with_checked_out_conn` 固化了该行为），
  因此旧代数连接可能被后续新作业借到。

本演练的恢复层用仓库**既有公开机制**闭环上述两个边界：幂等清理台账 + 第二次成功
`reload` 清闸门 + `discard_current_connection` 让跨代租约归还即销毁 + 借用时代数守卫与
隔离重试。生产化时可把这套台账/守卫下沉为池的“代数（generation）”能力，或在值班 Runbook
中直接采用本目录的 `RecoveryCoordinator` 流程。
