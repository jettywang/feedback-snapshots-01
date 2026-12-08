# T10 验收证据：广播路由跨代的交付对齐

任务 `SS-261208-T10`（celery/kombu @ `e42ae1bd`，Python + Kombu + 两个真实
RabbitMQ 4.4.1 实例）。所有数字来自实验室 Linux 夹具内对 `LAB_OLD_HOST=10.4.1.2`
（旧端 `rabbit@old`）与 `LAB_NEW_HOST=10.4.1.3`（新端 `rabbit@new`）的真实
AMQP/HTTP 演练，不是模拟。

## 复现命令

在仓库根目录（宿主机）通过 `.feedback/lab.py` 提交到隔离 Linux 夹具：

```sh
# 对齐方案的 500 事件正式验收（13 项检查全 PASS，进程退出码 0）
python3 .feedback/lab.py --seconds 240 -- \
  python /work/cutover_lab/drill.py --mode aligned --events 500

# 朴素重载的故障复现（红证据：复现“独立两份、共用漏件”）
python3 .feedback/lab.py --seconds 240 -- \
  bash /work/cutover_lab/run_legacy_check.sh
```

夹具内 `/work` 即本工作区；`LAB_*` 环境变量由夹具注入。也可在夹具内直接
`python -m cutover_lab.drill --mode aligned --events 500`。

本次留档的两次决定性运行：

| 运行 | run_id | 报告 | 结论 |
| --- | --- | --- | --- |
| 对齐验收（绿） | `79c458c007` | `aligned-report-500.json`、`aligned-evidence-500.json`、`lab-result-aligned.json` | `acceptance_pass=true`，13/13 PASS，lab code=0 |
| 朴素重载复现（红） | `d2fa33b060` | `legacy-report-500.json`、`legacy-report-500.json` | `symptoms_reproduced=true`，退出 0（复现故障本身） |

完整逐事件账本与时间线在 `cutover_lab/runs/79c458c007/`（`ledger-*.jsonl`、
`deliveries-*.jsonl`、`publish.jsonl`、`timeline.jsonl`、`producer_report.json`、
`cutover_confirmation.json`、`late_subscription.json`）与
`cutover_lab/runs/d2fa33b060/`。

## 判据逐项核对（对齐运行 79c458c007，500 个带序号事件 1..500）

- **500 个带序号事件由独立生产者进程发送且完整有序**：`publish.jsonl` 恰好
  500 条，序号 `[1..500]`；生产者是 drill 拉起的独立 OS 进程
  （`python -m cutover_lab.roles producer`），对两端同一 `event_uid` 双写。
  检查 `producer_500_sequenced` PASS。
- **正常发布响应 P99 ≤ 100ms**：双写一次（旧+新）延迟
  p50=0.136ms、p95=0.253ms、**p99=0.377ms**、max=0.679ms（500 样本），
  远低于 100ms 上限。检查 `publish_p99_under_100ms` PASS。
- **切换前中后，实际绑定过的独立订阅各得一份**：`indep-a`、`indep-b` 两个
  独立持久 fanout 队列，业务账本均为 **processed=500，seq=1..500，每个序号
  处理器恰好执行 1 次**（`non_single_exec={}`）。传输层共 680 次投递
  （旧端 500 + 新端 180），其中跨代镜像的 180 次重复被持久账本幂等抑制
  （`duplicate_deliveries_suppressed=180`），业务侧始终一份。检查
  `indep_indep-a_one_copy`、`indep_indep-b_one_copy` PASS。
- **共用组总共处理一份**：`workers`（2 副本竞争）与 `backlog`（2 副本）两个
  共用持久队列，组账本均为 **500 个序号各处理 1 次**；投递副本覆盖
  `O1/O2`（旧代竞争）与 `N1/N2`（新代竞争），证明多副本竞争消费与跨代
  交接下组内恰好一次。检查 `shared_workers_once`、`shared_backlog_once` PASS。
- **旧端一个组积压时重载**：`backlog` 队列在重载前只声明绑定、不起消费者，
  AMQP 被动声明实测 **`messages_ready=182, consumers=0`**（检查阈值 ≥120）；
  平滑重载时该组两个副本上线，随后 **排空到 `messages=0, consumers=2`**
  （`backlog_drained.drained=true`）。检查
  `old_backlog_observed_and_cleared` PASS。
- **切换确认后才加入的订阅按声明边界起算**：`late` 在 `cutover_confirmation.json`
  （边界 320，确认时间 18:03:55Z）之后、序号屏障 400 暂停期间才在**新端**
  声明队列/绑定并启动（`late_subscription.json` 时间 18:03:57Z，
  `after_confirmation=true`）；它只收到 **401..500 共 100 个序号**，
  `outside_history=[]`，且投递仅来自新端。检查
  `late_subscription_boundary`、`late_registered_after_confirmation` PASS。
- **两个实例都持续接收事件**：每个既有角色的投递账本同时含 `old` 与 `new`
  两个 broker 的记录；`late` 仅 `new`。检查 `dual_brokers_received_stream` PASS。
- **broker 实际拓扑核对**：Management API 列出的 fanout 绑定中，旧端含 4 个
  既有队列、新端含 4 个既有队列 + `indep-late`，全部 `durable=true`。
  检查 `broker_topology_bindings_durable` PASS。
- **回切终态归属正确且队列清空**：回切后 AMQP 被动声明实测旧端
  `indep-a=1 消费者、indep-b=1、workers=2、backlog=2`，消息均为 0；新端
  既有 4 队列消费者=0（新代副本已在回切交接时优雅退役）、`indep-late=1`
  且消息 0；旧端不存在 `indep-late`（`null`）。检查
  `final_switchback_ownership` PASS。
- **流程完整**：时间线含 21 个阶段（建拓扑→生产者启动→积压观测→平滑重载→
  积压排空→320 屏障→旧端追平边界→4 次跨代交接→切换确认→恢复→400 屏障→
  新增订阅→生产完成→新端追平→回切→旧尾排空→末次重载→收尾），
  `choreography_phases_complete` PASS。

## 红证据：朴素重载确实复现题述故障（运行 d2fa33b060，同为 500 事件）

`cutover_lab/legacy.py` 刻意实现故障模式：重载只在新端加消费者、不 fence 旧端
独立消费者，且不排空/对账旧端积压组。结果（`legacy-report-500.json`）：

- `symptoms.independent_duplicates=true`：`indep-a` 原始投递 815
  （旧端 500 + 新端 315），序号 **186..500 共 315 个被收两份**
  （`duplicated_seq_count=315, max_copies=2`）——对应“独立组偶尔收两份”。
- `symptoms.shared_group_loss=true`：旧端 `group-backlog` 全程无消费者，
  AMQP 实测终态 **`messages_ready=500` 被搁置**；重载后新端同名队列在约
  seq186 才绑定，组内只处理 **186..500 共 315 个**，**缺失 1..185 共 185 个**
  （`missing_seq_count=185`）——对应“共用组反而有漏”。
- `symptoms.old_backlog_stranded=true`。

对齐方案与朴素实现的差别正是本仓库 `cutover_lab/` 交付的机制：同一业务身份
双写、持久幂等账本、先排空过边界再 fence 的世代交接、确认后的声明边界。

## 环境备注

- 该夹具的 RabbitMQ Management HTTP（15672）对队列只返回拓扑记录
  （`durable/state/arguments/bindings` 等），不提供可靠的实时
  `messages_ready/consumers` 计数（`/api/consumers` 恒空）；因此运行期
  深度/消费者观测统一走 AMQP 被动 `queue.declare` 的 `message_count`/
  `consumer_count`（`cutover_lab/topology.py::QueueProbe`），Management API
  仅用于绑定/持久化等拓扑旁证。AMQP 数据面为真实 RabbitMQ，竞争消费、fanout
  路由与持久化均按标准语义工作。
- 纯逻辑单测（账本去重/重载重建/多副本线程安全、边界窗口、百分位、检查点
  收缩）：`.venv/bin/python -m pytest t/unit/test_cutover_alignment.py -q`
  → 6 passed。
