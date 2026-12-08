# 双后端切流：两阶段在疑事务恢复验收

账本服务（`ledger/` 包，基于 SQLAlchemy 2.x + psycopg3）向两套独立
PostgreSQL（演练中的 `LAB_OLD_*` 旧端与 `LAB_NEW_*` 新端）写结算流水。
本目录是任务 SS-261208-T06 的确定性恢复实现与真并发验收窗口。

## 协议（为什么恢复结果是确定的）

每个结算批次 `batch_id` 全局唯一（实验号 + 容器 peer + 序号 + 随机后缀），
每个端使用带侧别命名空间的 GID：`LG_OLD_<batch_id>` / `LG_NEW_<batch_id>`。

1. **PLANNED**：两端各自独立事务提交 `ledger.batch_journal`（含精确 GID、
   载荷摘要、完整载荷）。这是 prepare 之前就落盘的归属锚点。
2. **PREPARE**：两端分别在 SQLAlchemy 两阶段事务中写入 `settlement_flow`
   与 `account_balance` 原子增量，然后 `PREPARE TRANSACTION`。
3. **DECIDED（提交点）**：只有两端都 prepare 成功后，才在两端持久化
   `decision='COMMIT'`。该记录是协调者的唯一提交决策。
4. **COMMIT**：逐端 `COMMIT PREPARED`，日志置 `DONE`。

恢复（`ledger/recovery.py`，重载后的全新进程）对每一端：

- 用 SQLAlchemy `Connection.recover_twophase()` / `pg_prepared_xacts` 取本地
  prepared GID，**只在本端 journal 中按精确 GID 归属**；无归属者记为
  `UNATTRIBUTED` 且不触碰（验收要求最终为零）。
- 按全局 `batch_id` 合并两端 journal，应用唯一判定规则：
  - 任一端存在持久 `COMMIT` 决策 → 该批次 `COMMIT PREPARED` 所有仍 prepared
    的参与者，并逐行核对两端载荷完整；
  - 否则（prepare 阶段断线/崩溃，从未到达提交点）→ `ROLLBACK PREPARED`，
    并核对两端业务行均不可见。
- 已被前一轮或协调者自己定稿的 GID 返回 `already_gone`，过程幂等；跑两遍
  恢复，第二遍不再产生任何解析动作。

这区分了“旧端已准备后掉线”（无 COMMIT 决策 → 取消，两端不可见）与
“末次确认丢失”（有 COMMIT 决策且可能已在某端提交 → 确定提交，流水完整），
且不使用业务表当前可见性代替决策（prepared 未提交的行本来就不可见）。

**身份防撞**：即使两端临时使用相同本地事务编号（演练故意让 X 批在旧端、
Y 批在新端都使用裸 GID `txn-777`，且结果相反：X 回滚 / Y 提交），恢复按
`(side, 精确 GID)` + 全局批次归属，绝不串动作。

## 验收窗口（两套独立 PG + 不少于三个并发写入容器）

在仓库根目录执行（由 `.feedback/lab.py` 在隔离 Linux 夹具中创建
`postgres:17-alpine` old/new 两套实例与 3 个 peer 容器，共享本 worktree）：

```sh
python3 .feedback/lab.py --peers 3 --seconds 240 -- \
  python3 acceptance/run_acceptance.py
# 或： ./acceptance/run_lab.sh
```

拓扑与时间线（脚本按 `LAB_PEER` 分配角色，靠
`acceptance/.state/<LAB_EXPERIMENT>/markers/` 原子文件屏障同步）：

- peer 0（编排/重载恢复节点，同时也是写入容器）：建表 → 第 1 波并发写入 →
  等待 peer1/2 → 以**全新进程**运行 `recover --pass 1`（模拟应用重载后的
  启动对账）→ 释放 `recovery.done` → 第 2 波（恢复后新请求，全新 worker
  子进程）→ 等待 peer1/2 第 2 波 → `recover --pass 2` 幂等复核 →
  汇总 `verdict.json` 并打印 `ACCEPTANCE_PASS/FAIL`。
- peer 1：两波各 12 批 × 2 线程真实并发双写；第 1 波后注入
  `fault-a`（旧端 prepare 后用 `pg_terminate_backend` 切断新端连接）与
  `fault-a2`（两端 prepare 后进程猝死、无决策）。
- peer 2：两波同样并发；注入 `fault-b`（两端提交确认均已落地后进程猝死、
  未写 DONE/回执丢失）与 `fault-collision`（`txn-777` 跨端同号反向场景）。

判据（`acceptance/verify.py` 全部进入 verdict checks）：

- 正常批次成功率 100%（3 容器 × 2 波 × 12 批 = 72 批，每批 4 条流水，
  3 线程级 + 容器级真实并发与账户行锁竞争）。
- 两个恢复 pass 的 `unattributed=[]`，最终两端 `pg_prepared_xacts` 为空。
- A/A2/X 全部按 ABORT 解析且两端查不到业务行；B/Y 按 COMMIT 解析且两端
  流水逐行完整。
- `txn-777` 在旧端归属 X→ROLLBACK、新端归属 Y→COMMIT，零串动作。
- 两端 `settlement_flow` 总行数相等且等于预期；`account_balance` 两端相等
  且与流水按账户求和一致。

单容器调试拓扑（同一夹具内用子进程扮演 peer1/2，便于快速迭代）：

```sh
python3 .feedback/lab.py --peers 1 --seconds 240 -- \
  python3 acceptance/run_acceptance.py solo
```

纯逻辑单测（宿主 `.venv` 即可，无需数据库）：

```sh
.venv/bin/python -m pytest acceptance/test_protocol.py -q
```

## 产物

- `acceptance/.state/<LAB_EXPERIMENT>/verdict.json`：完整判据与每一项检查。
- `.../reports/recovery-pass{1,2}.json`：恢复报告（seen/attributed/actions/
  batches/verification）。
- `.../faults/*.json`：故障注入清单（批次、GID、预期结果）。
- `.../stats/peer*-wave*.json`：各容器各波次写入统计。
- `acceptance/LAST_RUN.log`：最近一次三容器验收的完整终端输出。

## 代码布局

- `ledger/identity.py`：全局批次/侧别限定 GID、本地编号源。
- `ledger/models.py`：`ledger` schema（流水、账户余额、批次 journal、
  恢复事件）与规范载荷摘要。
- `ledger/backend.py`：单端 SQLAlchemy/psycopg3 引擎、journal、
  `pg_prepared_xacts` 快照、幂等 `COMMIT/ROLLBACK PREPARED`。
- `ledger/coordinator.py`：PLANNED→PREPARE→DECIDED→COMMIT 协调与故障步骤。
- `ledger/recovery.py`：确定性恢复规则、归属、解析与核对。
- `acceptance/`：多容器编排、故障驱动、判据与单测。
