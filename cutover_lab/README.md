# 订单归档：双旧分片 → 新合并库的安全切换

## 要解决的根因

两台独立的旧 PostgreSQL 各自从同一个整数空间发号。同一个整数主键在两个分片里
代表**不同**的业务订单。直接合并到新库时，若仍用裸整数当主键 / 外键，后写入的
订单子明细就会挂到另一个订单下（错挂），重试还会产生重复记录。

## 核心设计：全局稳定身份，而不是裸整数

每个业务订单的真实身份是三元组 `(tenant_id, source_shard, source_order_id)`，
对外渲染成不可变、确定性的 `order_uid`（`ordercutover/identity.py`）：

```
ord:<tenant>:<shard>:<legacy_id>
```

- 新库 `archive_order` 用自己的代理主键，绝不复用旧裸整数。
- 父订单对三元组加唯一约束 `uq_order_global_identity`；同整数只要分片或租户不同
  就允许共存，只有三元组完全相同才算重复。
- 子明细 `archive_order_line` 对 `(order, line_no)` 唯一，upsert 始终带父订单，
  因此不同订单的第 1 行不会互相合并；子行同时冗余存 `source_shard` 以便对账。
- 批量回执 `archive_batch_receipt` 对 `(batch, source_shard, source_order_id)` 唯一，
  批次本身用 `idempotency_key` 幂等。

逐笔入口 `repository.create_order_single` 与批量入口 `bulk_import_orders` 都基于
`get_or_create` / `update_or_create` + 自然唯一约束，因此失败重试天然不重复、不错挂。

## 物理拓扑

- 旧主机 `LAB_OLD_HOST`：两个互相独立的库 `lab_shard_a`、`lab_shard_b`（各自序列）。
- 新主机 `LAB_NEW_HOST`：一个合并库 `lab_consolidated`。
- `router.py` 保证旧表只落分片、归档表只落 default；跨库绝不建立外键关系。

## 按租户的切换状态机（`cutover.py`）

`legacy → dual_write → cutover → new`，任意阶段可 `rollback`。

- 每个请求只有**一个同步主写**；另一个库通过有界异步复制管道
  （`replication.py`，进程内 outbox）幂等追平，避免同步双写把跨主机往返放进
  请求关键路径。
- 进入“读新库”的 `cutover/new`、以及回退前先 `pipeline.drain()`，保证读不到
  尚未追平的数据，且 `order_uid` 在所有阶段解析到同一业务订单。
- 回退后身份不变，再次切换无需重新映射。

## 验证

在隔离 Linux 实验环境里运行（数据库在每次调用间是临时的，因此所有步骤都在
**单次调用**内完成；并发用单进程多线程共享同一套实时库）：

```sh
# 功能 + 并发压测，一次全新建库
python3 .feedback/lab.py --seconds 200 -- python cutover_lab/entry_all.py
# 仅功能
python3 .feedback/lab.py --seconds 150 -- python cutover_lab/entry_functional.py
# 仅并发压测 / P99
python3 .feedback/lab.py --seconds 150 -- python cutover_lab/entry_stress.py
```

覆盖的硬性断言：

- 两个分片发出相同整数主键，合并后仍是两个独立父订单，子明细各归其主。
- `order_uid` 在 dual_write / cutover / new / 回退后都解析到同一业务订单，
  父、子、批量回执可逐笔对账。
- 至少两个租户在切换窗口交叉写入；一批在目标库失败后用同一幂等键重试，
  两个库都不留错挂或重复。
- 切换阶段请求零失败；P99 与**同并发口径**的单库健康基线相比 ≤ 130%
  （实测约 1.18–1.27）。
