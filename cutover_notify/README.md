# T14 — 换库切流中的 savepoint 回滚隔离与提交后通知

SS-261208-T14「迁移中 savepoint 回滚和真实提交后通知的隔离」的可运行修复与
验收演练。一个 Django 服务在两套独立 PostgreSQL（旧库 `LAB_OLD_HOST`、新库
`LAB_NEW_HOST`）之间切流，把领域事件送往通知系统。本目录给出**修正后的
事务性通知管线**和一条在一次性 Linux 实验容器里跑完全部判据的演练脚本。

## 两个原始故障的根因与修法

1. **内层保存点回滚了，通知仍发出**
   错误写法是在事务内（或 `post_save` 时）立即推送通知——此时保存点尚未
   定局，内层段回滚后通知无法撤回。修正：通知的唯一快路径是
   `transaction.on_commit(..., using=alias, robust=True)`，回调只在外层
   事务真正 `COMMIT` 后执行；Django 6.2 的
   `BaseDatabaseWrapper.savepoint_rollback` 会按注册时的 savepoint 快照
   丢弃回滚保存点内注册的钩子（`django/db/backends/base/base.py:405`、
   `django/db/backends/base/base.py:727`）。业务行与 outbox 行在同一事务，
   回滚后本就不存在。演练里保留了 `naive_inline_notification_repro`
   复现旧写法（6 个回滚段产生 6 条假通知、库里无行）作为对照。

2. **旧库已提交、切到新库后事件一直等不到**
   切流后若通知/中继只绑定新 alias，旧库提交的事件就无人认领。修正有两层：
   - 每个 `on_commit` 钩子显式绑定写入所用的 DB alias（`old`/`new`），
     旧库提交的钩子在旧连接上触发，与后续权威切换无关；
   - 独立 consumer/relay 每 0.25s 同时扫描 **old 与 new** 两张
     `nc_event` outbox 表，对台账里缺失的已提交行直接投递（覆盖钩子丢失、
     进程重启、broker 抖动）。通知台账用 SQLite `event_id PRIMARY KEY`
     幂等去重，队列与扫描两条路径重复投递也只落一条通知。

重复提交凭据（`credential`）在每张库上有唯一约束，写入前跨 old/new 查寻，
重复 POST 返回 `replayed` 且不再注册第二个钩子。

## 拓扑（一次 lab 调用内持续运行的进程）

lab worker 只为每个实验拉起两套 PostgreSQL 容器（`fs<id>-old`、
`fs<id>-new`，postgres:17，`wal_level=logical` 等参数）和一个挂载本工作树
于 `/work` 的客户端容器（`PYTHONPATH=/work`，因此直接使用本仓库被修改/
基线的 Django）。演练在该客户端容器内以独立进程保持三个角色全程运行：

- `run_broker.py`：通知系统入口，HTTP `127.0.0.1:18081/enqueue`，
  fsync 追加 `queue.jsonl`；
- `run_consumer.py`：独立通知消费容器（进程），tail 队列 + 双库 outbox
  扫描，写幂等台账 `notifications.sqlite3`，并回写 `notify_state=sent`；
- `run_writer.py`：独立写入容器（进程），Django HTTP 服务
  `127.0.0.1:18082`，提供 `/events`、`/seed`、`/authority`、`/stats`、
  `/healthz`；演练中按验收要求**重启一次**（= 服务重载），重启前后各写
  一条里程碑落库 `*-reload-before@old` 与 `*-reload-after@new`。

运行期产物全部在 `cutover_notify/run-data/<run_id>/`（绑定挂载回主机）：
`verdict.json`（全部判据与指标）、`report.txt`、`logs/{broker,consumer,
writer}.log`、`queue.jsonl`、`notifications.sqlite3`、`authority.json`。

## 验收判据（`notifycut/reconcile.py` 自动裁决）

- 每个回滚保存点凭据：两个库都查不到行，通知台账 0 条；
- 每个确认提交凭据：权威库恰好 1 行、台账恰好 1 条通知，`event_id`/alias
  完全一致；
- 无幻影通知、无重复通知，DB 凭据集合与台账集合相等；
- 正常请求业务失败数为 0，writer 最终 `errors=0`；重复凭据全部
  `replayed` 且不产生重复行/通知；
- 通知延迟 P99：切流阶段（queue 快路径）相对无切流 baseline 的 P99 增量
  ≤ 120 ms（脚本同时输出 p50/p95/p99/max 与扫描恢复延迟）。

## 运行方式

主机侧快速逻辑自测（SQLite 双 alias + 160 并发混合请求，无需服务）：

```sh
.venv/bin/python cutover_notify/selftest_sqlite.py
```

在批次 Linux 实验环境跑完整真实 PG + 多进程演练（从仓库根目录，经
`.feedback/lab.py`；每次调用是全新环境，所以**整条演练必须在一次调用里
完成**）：

```sh
python3 .feedback/lab.py --seconds 240 -- \
  python cutover_notify/run_drill.py --quick
# 正式证据跑（默认 12s baseline、两个 7s 切流窗口、并发 4、全局限速 45 req/s）：
python3 .feedback/lab.py --seconds 240 -- \
  python cutover_notify/run_drill.py
```

默认负载为限速混合流（`--rate 45`）：每次运行产生约 540+315+315 个逻辑
请求、约 1174 个确认提交与 305 个内层回滚凭据；两次连续真实 PG 运行均
PASS，P99 增量 +0.45ms / +0.79ms（预算 +120ms），详见 `EVIDENCE.md`。

常用参数：`--base-seconds`、`--cut-window-seconds`、`--concurrency`、
`--quick`，或环境变量 `T14_BASE_SECONDS`/`T14_CUT_WINDOW_SECONDS`/
`T14_CONCURRENCY`。脚本退出码 0 即全部判据通过；结尾打印
`DRILL` 段 `VERDICT: PASS` 与 `verdict.json` 路径。

仅做 Django 核心机制探针（两 alias 上 savepoint 钩子隔离）也可单独运行：

```sh
python3 .feedback/lab.py --seconds 120 -- \
  python -c "import sys; sys.path.insert(0,'/work/cutover_notify'); \
from notifycut.bootstrap import setup_django; setup_django(); \
from notifycut import service; print(service.core_savepoint_probe())"
```

## 代码地图

- `notifycut/settings.py`：old/new 双 PostgreSQL alias（环境变量注入），
  `default` 镜像 old；
- `notifycut/models.py`：`EventRecord`（事件 + outbox 合一，凭据唯一）；
- `notifycut/service.py`：幂等提交、内层回滚场景、孤儿提交播种、核心探针、
  旧错误写法复现、建表；
- `notifycut/broker_server.py` / `consumer_worker.py` /
  `writer_server.py`：三个长期进程；
- `notifycut/loadgen.py`：60% 正常 / 25% 内层回滚 / 15% 重复凭据的并发
  混合负载与期望集合；
- `notifycut/reconcile.py`：落库 ↔ 通知台账的逐条对账与 P99 预算；
- `notifycut/drill.py`：进程监护、阶段编排、重载切流、drain、裁决落盘。
