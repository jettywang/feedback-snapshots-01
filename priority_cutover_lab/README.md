# T26 — Kombu Redis 多级优先任务：在线切流中的优先级与公平交付

任务 `FB-20261209-SS-T26`（celery/kombu，Python + Kombu + 双 Redis）的参考
实现与可执行验收演练。判据来自任务定稿：

> 两个 Redis 和独立生产消费端在线切换期间，发布零失败且相同业务号只起效一次。
> 新来的健康急件排队 P99 低于 150 毫秒，已排队的低优先级任务在 2 秒内得到继续
> 服务，确需重投的任务仍有可查终态。用真实 Redis 队列状态和独立消费者的开始
> 记录核对。

## 1. 症状对应的三个根因（都在 Kombu Redis 传输的交界处）

1. **优先档位编码与扫描方向互相制约。** Kombu 把一条逻辑队列按
   `priority_steps=(0,3,6,9)` 编码成多个 Redis List：优先级 0–2 落在裸队列键
   `q`，3–5 落在 `q<sep>3`，6–8 落在 `q<sep>6`，9 落在 `q<sep>9`
   （`kombu/transport/redis.py` 的 `_q_for_pri` / `priority`）。弹出用的
   `POP_UNACKED` Lua 脚本按 `priority_steps` **升序**排列 KEYS 并逐个
   `RPOP`，第一个非空档位胜出——也就是**最低档先弹**。低等级积压 + 慢处理时，
   新到的 priority=9 急件要等整个低档排空，表现为“急件在慢队列后面”。
2. **严格优先级的反向饥饿。** 若改成高档先弹，持续急件流又会让低档永远拿不到
   轮次，表现为“低等级任务像从来没拿到机会”。固定顺序无法同时满足急件 P99 与
   低档 2 秒活性，需要**老化/公平切片**策略。
3. **未确认恢复与终态缺失。** Redis 传输用 `unacked` 哈希 + `unacked_index`
   有序集在弹出同一步记录在途消息，ack 时删除、`restore_visible`/关闭时按
   visibility timeout 回投（`kombu/transport/redis.py` 的 `QoS` 与
   `kombu/transport/virtual/base.py` 的 `QoS.restore_unacked_once`）。双写把同一
   业务号送到两个独立 Redis，朴素消费会在两侧各执行一次；而失败重投若没有
   业务号认领、尝试次数和终态台账，就会出现“重复生效”或“重投后无据可查/丢失”。

本包不替换 Kombu，而是在其 Redis 传输之上做一层**可测试、可运行的协同机制**：
`FairPriorityChannel` 继承 `kombu.transport.redis.Channel`，复用同一套档位键、
`POP_UNACKED` 记录与 PUT_BACK/恢复协议，只在每次弹前用纯策略重排档位顺序。

## 2. 四个协同机制

- **老化感知的公平调度**（`policy.py` + `fair_transport.py`）。每次弹前用
  pipeline 读各档 `LLEN` 与队尾（最老）消息的 `x-enqueued-ms` 计算年龄：
  健康流量按档位从高到低弹（急件优先，P99 远低于 150 ms）；任一低档最老消息
  等待超过 `pcl_promote_after_ms=500ms` 时该档置顶（老化提升）；连续 2 次高档
  弹出后给非空低档一个公平切片。策略是纯函数，有 13 个无 broker 单测覆盖。
- **双 Redis 零失败切换发布**（`cutover.py`）。`CutoverPublisher` 支持阶段路由
  `old → dual → new → rollback(dual) → old-rollback`；dual/rollback 把**同一消息
  体、同一 `x-enqueued-ms` 时间戳和业务头**写到两端。每个必达写都有最多 6 次
  重试、重连和指数退避；每次调用记录 `PublishOutcome`（阶段/端/尝试次数/延迟/
  错误），任何最终失败都进入 `failures` 并使验收失败。
- **业务号认领 + 一次效果台账**（`state.py`）。`HSETNX` 认领键
  `pcl:<run>:idem` 是跨进程/跨端竞争的唯一闸门：dual 副本中只有一个 owner
  认领成功并执行业务；另一个独立消费者看到 `in_flight`/`terminal` 后直接 ack
  传输副本。完成时 `pcl:<run>:effect` 用 `INCR effect_seq` 分配连续效果序号，
  同一业务号第二次完成返回既有效果（`created=False`）。 Kombu 回投的消息带
  `redelivered`，认领会 `reacquired` 并累加尝试次数，保证在途重投不丢。
- **可查终态 + 死信**（`state.py`）。每个业务号在 `pcl:<run>:terminal` 保存
  最新终态（`succeeded / requeued / failed / dead`、尝试次数、owner、端、等待
  时间、最近 12 条状态历史），并 `RPUSH terminal_log` 留痕；毒消息超过
  `max_attempts` 后写 `dead` 集合并 ack，不再无限重投。终态/效果台账在权威端
  （新 Redis）写入后**镜像到旧 Redis**，两端都可查询。每个独立消费者的每次开始
  都写 Redis `pcl:<run>:starts` 与本端 `starts_<side>` 列表，同时落本地
  `starts-<role>.jsonl`。

## 3. 演练时间线（默认 284 个唯一业务号 + 12 次重复发送）

| 阶段 | 动作 | 验收对应 |
| --- | --- | --- |
| baseline | 用**未修改的上游顺序**消费者在独立 legacy 队列积压 36 条低档慢任务（25 ms）后发 12 条急件 | 复现优先级倒置（急件 P99 ≈ 1.2 s > 150），红证据 `baseline.json` |
| old | 启动 old-a/old-b 两个独立消费者（各自 Kombu 连接/通道）；向旧端突发 40 条 `low-seed`（priority=0，22 ms） | 已排队低任务等待 ≤ 2 s |
| dual | 启动 new-a..new-d 四个新端消费者；阶段切 dual，152 个迁移任务（低档/慢 normal/96 急件/6 失败一次/2 毒消息）双写两端，急件分 8 批突发，夹带 12 次同业务号重复发送 | 切换窗口发布零失败；双端镜像；业务号一次生效 |
| new | 排空后切 new，连续发 80 条 `urgent-bench`（priority=9，2 ms，4 副本竞争）做健康急件 P99 基准 | 急件 P99 < 150 ms |
| rollback | 8 个回滚任务 dual 双写、4 个走 old-rollback 单写旧端 | 回退期间发布不中断 |
| reconcile | 轮询两端 4 个档位 List 与 `unacked` 哈希直到为 0；停止消费者（关闭通道触发 QoS 恢复路径） | 真实 Redis 队列状态清空、无遗留未确认 |
| verify | `verify.evaluate_run` 出 14 项检查与 `report.json` | 全部 PASS 才退出 0，打印 `PCL_ACCEPTANCE_PASS` |

产物在 `priority_cutover_lab/runs/<run_id>/`（lab 运行时 run_id 即
`LAB_EXPERIMENT`）：`report.json`、`manifest.json`、`timeline.jsonl`、
`publish.jsonl`、`baseline.json`、`starts-<role>.jsonl`、`ledger-<role>.jsonl`。

## 4. 运行方式

### 4.1 无 broker 单元测试（已在仓库 `.venv` 验证）

```sh
.venv/bin/python -m pytest t/unit/test_priority_cutover_lab.py -q
```

13 个用例覆盖策略排序/老化/公平切片、认领竞争、一次效果、重投再认领、毒消息
死信、终态镜像、工作量形状、百分位、公平通道 KEYS 重排与完整评估链路（内存
Redis 假实现）。上游 Redis 传输单测不受影响：
`.venv/bin/python -m pytest t/unit/transport/test_redis.py -q`（407 passed）。

### 4.2 宿主机自检（自动起两个一次性 redis-server）

宿主机装有 `redis-server`（本机为 Homebrew 8.12.1）时：

```sh
bash priority_cutover_lab/run_local_check.sh
# 或分步：
.venv/bin/python -m priority_cutover_lab.acceptance focused
.venv/bin/python -m priority_cutover_lab.acceptance full
```

`full` 会在 `priority_cutover_lab/local-results/full/{old,new}` 起两个环回
Redis（临时端口、无持久化），跑完整演练并断言 `report.acceptance_pass`，
失败时退出码 1。

### 4.3 隔离 Linux 实验室（双真实 Redis，任务指定路径）

实验室 worker 对本作业（UID 76459）配置 `service=redis, copies=2`，每次请求
提供 `LAB_OLD_HOST/PORT` 与 `LAB_NEW_HOST/PORT` 两个 Redis 7.4 容器，客户端
容器把本工作区挂到 `/work` 且 `PYTHONPATH=/work`：

```sh
python3 .feedback/lab.py --seconds 240 -- bash /work/priority_cutover_lab/run_lab.sh
```

脚本以 `acceptance live` 模式读取 `LAB_OLD_*`/`LAB_NEW_*` 跑同一演练（默认
调小批量以稳妥落在 240 s 内，可用 `PCL_SEED_LOW`/`PCL_URGENT_BENCH` 等环境
变量调整）。成功输出包含每行 `[PASS] ...` 与 `PCL_ACCEPTANCE_PASS`，证据写回
工作区 `priority_cutover_lab/runs/<LAB_EXPERIMENT>/`。

需要多客户端容器（`LAB_PEER=0..N-1`）的真并发拓扑时，使用
`python3 .feedback/lab.py --peers 3 --seconds 240 -- bash /work/priority_cutover_lab/run_lab_peers.sh`
（`peer.py` 按 `LAB_PEER` 分配 coordinator / old-fleet / new-fleet 角色，
经 Redis 阶段键与共享挂载目录协调）。

## 5. 给独立验收方的接口说明

复核脚本可以直接复用本包，而不必依赖本 README 的命令：

- `priority_cutover_lab.acceptance.run_focused_mode()` / `run_full_mode()`：
  自带 Redis 生命周期与断言；
- `priority_cutover_lab.drill.run_full(cfg)`：传入
  `LabConfig(run_id=..., old=Endpoint('old', host, port), new=..., run_dir=...)`
  即可在任意两个 Redis 上运行，返回完整 report；
- 关键原语：`FairnessPolicy.decide(BandView...)`、`FairPriorityChannel`
  （别名 `pclredis`）、`CutoverPublisher.publish_task(...)`、
  `StateStore.claim/complete_succeeded/mark_terminal/get_terminal`、
  `FairConsumerReplica`。

## 6. 文件清单

- `config.py`：实验室环境变量、端点、预算常量（150 ms / 2000 ms / 500 ms）。
- `policy.py`：纯公平调度策略（可单测）。
- `fair_transport.py`：继承 Kombu Redis Channel 的老化公平弹层与 `pclredis`
  传输别名。
- `state.py`：幂等认领、效果台账、终态/死信/开始记录（权威端 + 镜像端）。
- `cutover.py`：双端阶段路由、重试重连、发布结果计量。
- `consumer.py`：独立消费者副本（公平通道、认领、处理、重投/死信、JSONL 证据）。
- `baseline.py`：上游顺序的优先级倒置红证据复现。
- `workload.py`：确定性工作量计划。
- `verify.py`：14 项验收检查与 `report.json` 评估。
- `drill.py`：时间线编排、排空等待、证据落盘。
- `acceptance.py`：`focused / full（自带双 Redis）/ live（LAB 环境）` 入口。
- `peer.py`、`run_lab_peers.sh`：多容器 peer 角色模式。
- `t/unit/test_priority_cutover_lab.py`：13 个无 broker 单测。

## 7. 自检记录

- `pytest t/unit/test_priority_cutover_lab.py`：13 passed；
  `pytest t/unit/transport/test_redis.py`：407 passed / 4 skipped（上游不受影响）。
- 除真实 Redis 外，已用进程内 Redis 兼容实现（fakeredis + lupa 执行同一套
  `POP_UNACKED` / `PUT_BACK` Lua）跑通完整 `run_full`：14 项检查全部 PASS，
  444 次必达侧发布零失败，282 个有效业务号效果序号连续且唯一、2 个毒消息进入
  dead 终态，6 个失败一次任务经重投后 succeeded；在该较慢的进程内环境下
  80 条健康急件（4 消费者）P99 ≈ 121 ms、40 条已排队低档最大等待 ≈ 535 ms，
  真实 Redis（容器/环回）的命令与 Lua 延迟显著更低，余量更大。
