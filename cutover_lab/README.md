# T10 — 广播路由跨代时不同订阅归属的交付对齐

Task `SS-261208-T10`（celery/kombu，Python + Kombu + 双 RabbitMQ）的参考实现与
可执行验收演练。场景与判据完全来自任务定稿：

> 运营事件靠 Kombu 广播。一部分订阅端声明自己的持久队列，一部分是多副本共用
> 一条队列。双写期间一次平滑重载以后，独立组偶尔收两份，共用组反而有漏。两个
> RabbitMQ 实例都持续接收事件。切换前中后，实际绑定过的独立订阅都要得到各自的
> 一份，共用组总共处理一份。只在切换确认之后才加入的订阅应按声明时的边界起算。
> 让独立容器发 500 个带序号事件，并在旧端一个组积压时重载和回切。现有组没有丢
> 件，新增组不会收到边界外的历史，正常发布响应 P99 不超过 100 毫秒。

## 为什么会出现“独立收两份、共用有漏”

双写把同一条带业务序号的事件同时送进**两个相互独立的 RabbitMQ 世代**（旧
`LAB_OLD_HOST` / 新 `LAB_NEW_HOST`）。RabbitMQ 的 fanout 只保证“发布时刻已绑定
的队列各得一份”，它不知道两个 broker 上的同名拓扑属于同一条逻辑订阅；Kombu 的
声明缓存（`Connection.client.declared_entities`，按实体名 hash）又只在单个
`Connection` 生命周期内有效，和 broker 端的绑定生命周期不是一回事。朴素重载把
消费端切到新端时常见两个错误：

1. **独立订阅重复**：重载只“加上”新端消费者，没有 fence 旧端连接/消费者，旧端
   per-subscription 持久队列仍在绑定、仍有活消费者；双写的同一 `event_uid` 被
   两个世代各投递一次，业务侧因此收两份。
2. **共用组漏件**：共用组的旧队列在重载时已有积压（ready），朴素切换把副本整体
   搬到新端并在新端重新声明同名队列（绑定从声明时刻才开始），既不排空旧端积压、
   也不做账本对账；旧端前缀永远留在旧队列里，组内只处理了新端后缀 → 缺号。

## 对齐方案（四个协同机制）

- **同一业务身份贯穿双写**：生产者对旧/新两端发布完全相同的消息体与头
  `x-event-uid=<run>-<seq>`、`x-event-seq`；序号 `1..500` 由独立生产者进程
  （`cutover_lab.roles producer`）分配，双写每次调用的延迟单独计量。
- **按逻辑订阅维护持久交付账本**（`ledger.py`）：每个独立订阅/共用组一个
  `DeliveryLedger`，所有 AMQP 投递写入 `deliveries-<role>.jsonl`（传输账，含跨
  代镜像与 redeliver），每个 `event_uid` 的首次投递才执行业务并写入
  `ledger-<role>.jsonl`；重复镜像一律 ack 丢弃。账本可在重载后从文件重建，
  多竞争副本线程安全。这把“at-least-once 传输”收敛成“业务恰好一次”。
- **先排空过边界、再 fence、后交接的世代所有权协议**（`aligned.py`）：切换在
  精确序号屏障处暂停生产 → 旧端各角色账本追平边界且队列排空 → 优雅停止旧端副本
  （当前消息先 ack，短 drain 超时退出，关闭连接）→ 在新端声明队列/绑定并启动副本
  → 管理 API 核对消费者数 → 写 `cutover_confirmation.json` 确认 → 恢复生产。
  回切反向执行同一协议，旧端在 fence 期间累积的镜像尾部由同一账本去重排空。
- **声明边界即订阅边界**：切换确认之后才加入的 `late` 独立订阅，在第二个序号屏障
  （400）之后、生产暂停期间才在**新端**声明队列与绑定并启动消费者，随后才恢复；
  因此它物理上只能收到 `401..500`，不可能拿到边界外历史。

拓扑命名全部带本次 run  id 前缀 `t10-<run_id>-...`，可重复执行、可按前缀清理：

- fanout 交换机：`t10-<run_id>-events`（两端 durable）
- 独立订阅队列：`t10-<run_id>-indep-indep-a`、`...-indep-b`、`...-indep-late`
- 共用组队列：`t10-<run_id>-group-workers`（2 副本竞争）、`...-group-backlog`
  （重载前只绑定不消费，制造并验证旧端积压）

## 演练时间线（aligned，500 事件）

| 序号/阶段 | 动作 | 验收对应 |
| --- | --- | --- |
| setup | 两端声明 fanout；旧端声明全部既有队列/绑定（含 backlog） | 实际绑定可被管理 API 核对 |
| start | 独立生产者进程双写 500 序号事件，记录每次双写延迟 | 500 有序；P99≤100ms |
| seq≈180 | 观测旧端 `group-backlog` ready 积压（≥120） | 旧端一个组积压 |
| reload | indep-a/b、workers 平滑重载；backlog 两副本上线排空积压 | 平滑重载零丢件 |
| seq=320 屏障 | 生产暂停；旧端账本全部追平 320、队列排空 | 边界精确 |
| cutover | 旧端 fence → 新端声明+起副本 → 消费者核对 → 写确认 → 恢复 | 切换前中后对齐 |
| seq=400 屏障 | **确认之后**声明 `indep-late`（仅新端）并起消费 | 新订阅按声明边界起算 |
| 500 done | 新端追平 500；late 收 401..500 | 现有组完整；新增无历史 |
| switch-back | 现有角色回切旧端，排空旧端 321..500 镜像尾部（账本去重） | 回切不重不漏 |
| final reload | 旧端权威舰队再次平滑重载；新端既有角色副本退役，late 留新端 | 终态所有权清晰 |
| verify | 管理 API 快照 + 账本 + 生产指标 → 10 项检查 | 全部 PASS 才退出 0 |

`legacy` 模式（`legacy.py`）刻意实现朴素重载：旧端独立消费者不退役（重复两份）、
旧端 backlog 永不排空（前缀缺失），用于复现任务描述的故障症状，证明验收判据有
“牙齿”。

## 运行方式

在宿主机（本仓库工作区）通过 `.feedback/lab.py` 提交到隔离 Linux 夹具（RabbitMQ
在 `LAB_OLD_HOST`/`LAB_NEW_HOST`，管理端口 15672，凭据 `LAB_USER`/`LAB_PASSWORD`）：

```sh
# 完整对齐验收（脚本内含 24 事件冒烟 + 500 事件正式演练）
python3 .feedback/lab.py --seconds 240 -- bash /work/cutover_lab/run_aligned_check.sh

# 朴素故障复现（红证据）
python3 .feedback/lab.py --seconds 240 -- bash /work/cutover_lab/run_legacy_check.sh

# 只跑 500 对齐演练（在夹具容器内 /work 下也可直接跑）
python -m cutover_lab.drill --mode aligned --events 500
python -m cutover_lab.drill --mode legacy  --events 500

# 清理两端 t10-* 拓扑 / 查看现状
python -m cutover_lab.manage cleanup --prefix t10-
python -m cutover_lab.manage snapshot --prefix t10-
```

> 批量任务共用一个实验室调度器，请求可能排队数分钟；`lab.py` 客户端会等待结果。
> 每次演练的全部产物在 `cutover_lab/runs/<run_id>/`：`report-aligned.json`
> （逐项检查）、`evidence.json`（完整证据）、`timeline.jsonl`、
> `publish.jsonl`、`producer_report.json`、各角色 `ledger-*.jsonl` 与
> `deliveries-*.jsonl`、`cutover_confirmation.json`、`late_subscription.json`。

## 单元测试（无需 broker）

```sh
.venv/bin/python -m pytest t/unit/test_cutover_alignment.py -q
```

覆盖账本首次投递/去重/重载重建/多副本线程安全、新增订阅边界窗口、百分位与短
事件数的检查点收缩。

## 文件说明

- `config.py`：实验室环境变量、两端端点、run 目录与检查点。
- `admin.py`：RabbitMQ Management HTTP API 客户端（队列/绑定/消费者/深度/清理）。
- `topology.py`：Kombu fanout/持久队列声明与事件身份。
- `ledger.py`：`DeliveryLedger` 幂等账本与 `Timeline` 阶段时间线。
- `metrics.py`：P50/P95/P99 延迟统计。
- `producer.py` / `producer_process.py` / `roles.py`：独立双写生产者进程与角色 CLI。
- `runtime.py`：`ConsumerReplica`（每副本独立 Kombu 连接/线程、优雅停止）与 `ConsumerFleet`。
- `aligned.py`：对齐演练编排（切换/确认/新增边界/回切/重载）。
- `legacy.py`：朴素重载故障复现。
- `verify.py`：10 项验收检查与报告摘要。
- `drill.py`：CLI 入口；`manage.py`：拓扑清理/快照。

## 实跑结果（2026-12-08，实验室双 RabbitMQ 4.4.1）

- 对齐演练 run `79c458c007`（500 事件）：`report-aligned.json` 中 **13/13 检查
  PASS、`acceptance_pass=true`、进程退出码 0**。关键数据：发布双写 P99
  **0.377ms**（限 100ms）；`indep-a/indep-b/workers/backlog` 业务账本均为
  1..500 各恰好一次，180 条跨代镜像重复被账本幂等抑制；`late` 恰好 401..500；
  旧端积压组重载时实测 182 条 ready/0 消费者，随后排空；回切终态旧端消费者
  1/1/2/2、新端既有队列 0、`late` 在新端 1。
- 朴素重载复现 run `d2fa33b060`（500 事件）：独立订阅 186..500 共 315 个序号
  收两份；共用积压组缺失 1..185 共 185 个，旧队列终态搁置 500 条。
- 逐项数据与命令见 `evidence/ACCEPTANCE.md`；机器可读报告在
  `evidence/aligned-report-500.json`、`evidence/legacy-report-500.json`，
  完整逐事件账本在 `runs/<run_id>/`。

**测量通道注意**：本夹具的 Management HTTP（15672）队列对象只含拓扑字段，
不返回实时 `messages_ready/consumers`；运行期深度与消费者数由
`topology.QueueProbe` 用 AMQP 被动 `queue.declare`（declare-ok 的
`message_count/consumer_count`）获取，Management API 仅用于绑定/持久化核对。

## 作为库使用

核心可复用件不依赖演练脚本：

```python
from cutover_lab.ledger import DeliveryLedger
from cutover_lab.topology import QueueProbe, declare_queue
from cutover_lab.runtime import ConsumerFleet
```

`DeliveryLedger` 提供跨重载/跨 broker 的幂等对账；`ConsumerFleet`/
`ConsumerReplica` 提供每副本独立连接、优雅停止与世代交接；`AlignedDrill`
是把协议编排成完整验收的参考实现。
