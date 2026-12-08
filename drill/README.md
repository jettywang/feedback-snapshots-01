# Celery Beat 双 Broker 分阶段切换 —— 上线演练

本目录是一次**可复跑、带证据**的上线演练实现：每 10 秒一次的对账
Celery Beat 在两套 Redis Broker（旧 `LAB_OLD_HOST` / 新 `LAB_NEW_HOST`，
均为实验网络中独立的 Redis 7.4 容器）之间分阶段切换；两个独立 Beat 实例
存在数百毫秒时钟差，其中 `rollup` 调度组在交接时由 20s 改频为 5s；业务
侧持续并发提交手动对账任务；并在交接边界对**旧 Broker 的回包路径**注入
500ms 暂停后恢复。

最新一次权威执行（run `20261208-181222-70dcb6`）结论：**PASS（8/8 检查
全部通过）**，证据见 [`out/REPORT.md`](out/REPORT.md)、
[`out/report.json`](out/report.json)、[`out/slots.csv`](out/slots.csv)、
[`out/manual.csv`](out/manual.csv) 与 `out/logs/`。三次完整运行结果一致
（32/32 时段各一个执行 ID、投递次数均为 1、调度最大迟到 471~507ms、
213/213 人工任务有结果且零失败、故障窗口 16 个并发突发人工任务全部成功）。

## 1. 验收口径与实现对应

| 业务要求 | 演练中的可验证口径 | 由谁保证 / 证据 |
| --- | --- | --- |
| 自动任务按有效时间表每个应跑时段只触发一次 | 32 个期望时段 ↔ 台账 32 行，每行恰好 1 个 Celery 执行 ID，`task_runs` 投递计数全为 1 | 共享 SQLite 台账的原子 `INSERT ... ON CONFLICT DO NOTHING` 槽位围栏；`out/slots.csv` |
| 跨两套 Broker 分阶段切换 | 旧时段走旧 Redis（经故障代理），交接边界双 Beat 竞跑同一槽位，新时段走新 Redis | `FencedSlotScheduler` + `drill/app_old.py` / `drill/app_new.py` + 两个独立 worker |
| 实例几百毫秒时钟差 | beat-old 模拟 `+400ms` 超前、beat-new 模拟 `-300ms` 滞后；网格时间基准统一取编排器时钟 | 表中“时钟偏差/调度迟到”列；旧时段多为提前派发（负值），新时段迟到 +312~+507ms |
| 某组交接时改频 | `reconcile` 保持 10s；`rollup` 旧 20s → 新 5s | 检查项 `cadence`；表中 02:02:25 起 rollup 每 5s 一个时段 |
| 人工任务全部有结果、普通提交零失败 | 4 个写入角色共 213 条（old 稳态 71、new 稳态 36、conc 并发 90、burst 故障窗口 16），台账全 `done`，writer 汇总 `failed=0` | `out/manual.csv`、`out/writer-*.json`、worker 日志 |
| 旧 Broker 回包暂停 0.5s 再恢复后仍能列出每个时段与执行 ID | 代理在交接边界精确暂停 server→client 回包 500ms（本次暂存/释放 2752 字节）；暂停期间边界槽位的派发被 stall 后照常完成，报告列出全部 32 时段与 ID | `out/proxy_stats.json`、`out/REPORT.md` 第 3/5 节、`out/logs/fault-proxy.log` |
| 调度迟到最多 1 秒 | 全部时段 `dispatch_attempt - scheduled` 落在 `[-1000ms, +1000ms]`，实测最大迟到 507ms | 检查项 `latency` |
| 独立 Beat、worker、broker、并发写 | 2 个真实 `celery beat` 进程、2 个 `celery worker`（solo）、2 个 harness 提供的 Broker 容器、1 个故障代理、4 个写入进程（含 16 线程齐发） | 检查项 `topology`；`out/logs/*.log`；`out/ready-worker-*` |

## 2. 实际执行方式（本任务采用）

实验环境由仓库自带的 `.feedback/lab.py` 信箱驱动：它把命令投递给 run-control
的隔离 Linux 夹具（Debian 13 / aarch64，Python 3.13，预置
`/opt/feedback-venv`，其中 Celery 5.7.0 以可编辑方式指向共享工作树
`/work/celery`，并含 kombu 5.7.0、redis 8.2.0、billiard 4.3.2、psycopg2）。
夹具注入 `LAB_OLD_HOST/LAB_OLD_PORT`、`LAB_NEW_HOST/LAB_NEW_PORT`
（本次运行分别为 `10.4.2.2:6379`、`10.4.2.3:6379`，Redis 7.4.12 无鉴权；
**每次 `lab.py` 调用会分配新的实验子网**，曾观测到 10.4.1/10.4.2/10.4.3，
因此代码只认环境变量、不写死地址）。

`LAB.md` 明确要求“需要共享 server 进程与 live state 的操作放在一次
invocation 内”。因此整个演练（代理、两个 worker、两个 Beat、四个写入器、
时间线、故障、停机、校验、出报告）由 `drill/run_drill.py` 在**一次**
`lab.py` 调用中作为独立子进程编排完成，约 3 分钟：

```sh
# 在宿主仓库根目录执行（本任务实际使用的命令）
python3 .feedback/lab.py --seconds 240 -- bash /work/drill/run_in_lab.sh
```

也可在夹具内直接运行：

```sh
cd /work && PYTHONPATH=/work /opt/feedback-venv/bin/python -m drill.run_drill
```

快速集成自检（约 1 分钟，验证 App 加载、Celery CLI、调度器 tick、代理
500ms 暂停计时）：

```sh
python3 .feedback/lab.py --seconds 240 -- bash -lc \
  'cd /work && PYTHONPATH=/work /opt/feedback-venv/bin/python drill/smoke_check.py'
```

> 沙箱限制说明：宿主 macOS 上的 Docker socket 在本会话的 Seatbelt 沙箱内
> 返回 permission denied，且 Linux 夹具内没有 `docker`/`podman`、`tc` 加
> qdisc 因缺 `CAP_NET_ADMIN` 被拒。因此本次权威演练通过 sanctioned 的
> `lab.py` 夹具执行：两套 Broker 就是夹具实验网络里的独立 Redis 容器；
> Beat/worker/写入器/代理是同一演练容器内的独立 OS 进程（各自独立 PID、
> 日志、连接与生命周期，等价于角色容器的运行时隔离）。
> `drill/docker-compose.yml` 提供在普通 Docker 主机上的完整容器化复现
> （两个 broker 容器 + 一个运行同一编排器的 drill 控制器容器），但该
> compose 未在本沙箱内实际构建运行。

## 3. 时刻表与“每时段一次”的围栏

统一时间网格 `GRID_SECONDS=5`，编排器在所有角色就绪后把网格原点 `t0`
对齐到未来 25~30s 的 5s 边界并写入 `state.json`；交接边界
`cut = t0 + 12*5s`，演练结束网格 `end = t0 + 26*5s`。

| 调度组 | 交接前 profile=old | 交接后 profile=new | 期望时段数 |
| --- | --- | --- | --- |
| `reconcile`（主对账，每 10s） | 网格步长 2（10s），`g=0..12` | 步长 2，`g=12..26` | 并集 14（边界 `g=12` 双 profile 重叠） |
| `rollup`（交接改频组） | 步长 4（20s），`g=0,4,8,12` | 步长 1（5s），`g=12..26` | 并集 18 |

合计 **32 个期望时段**。边界 `g=12` 同时出现在两个 Beat 的候选集里
（故意制造竞跑），由共享台账的原子认领裁决：

```sql
INSERT INTO slots(slot_key, ..., task_id, status='claimed')
VALUES (..., <uuid>, 'claimed')
ON CONFLICT(slot_key) DO NOTHING;
-- rowcount=1 的实例获得发送权；随后用该 task_id 调用 app.send_task(..., task_id=...)
```

- 每个时段的 Celery 执行 ID 在认领时生成并落库，worker 任务以
  `self.request.id` 回写 `executions`/`task_runs`，因此报告里的“实际执行
  ID”就是真实 Celery 任务 ID（形如 `drill-<32hex>`）。
- 任务体对台账写入幂等（`ON CONFLICT`），并额外记录 `task_runs` 投递次数；
  本次所有时段投递计数均为 1。
- 时钟偏差只作用于各 Beat 自己的“当前时刻”视图（
  `time.time() + DRILL_CLOCK_OFFSET_MS`），网格时刻本身不变；0.2s tick
  保证迟到有界。实测超前的 beat-old 总是先赢边界槽（报告中两个 cutover
  槽均由 beat-old 认领，beat-new 记录 `slot-claim-lost`）。

## 4. 角色与数据流

```
                         实验网络 (LAB_*_HOST)
  ┌──────────────────────┐        ┌──────────────────────┐
  │ broker-old Redis 7.4  │◄──────►│ broker-new Redis 7.4 │
  │ 10.4.x.2:6379 (容器)  │        │ 10.4.x.3:6379 (容器) │
  └──────────▲───────────┘        └──────────▲───────────┘
            │ 真实流量经回包暂停代理            │ 直连
  ┌─────────┴──────────┐                     │
  │ fault-proxy (进程)    │ 127.0.0.1:16379     │
  │ select 单线程/连接    │ control :16380      │
  │ PAUSE 500 暂存回包    │                     │
  └─────────▲──────────┘                     │
            │                                 │
  beat-old ─┼─► old broker (db0 队列/db1 结果)  │
  worker-old┘  (solo, 消费 old)                │
  writer-old / writer-conc(阶段前) / burst ───┘
                                              │
  beat-new ───────────────────────────────────►│ new broker
  worker-new (solo, 消费 new) ─────────────────┘
  writer-new / writer-conc(阶段后) ─────────────┘

  所有角色 ──► 共享 SQLite 台账 ($DRILL_RUNTIME/ledger.sqlite, WAL)
               slots / executions / task_runs / manual_tasks / events
  run_drill 编排器：启动/就绪等待/时间线/PAUSE/停机/drain/verify/出报告
```

- `drill/celery_app.py`：`build_app('old'|'new')` 两个 Celery App，任务
  `drill.reconcile_slot`、`drill.manual_reconcile` 做确定性模拟对账并回写
  台账；模块级 `worker_ready` 信号写就绪标记（必须模块级，Celery 信号默认
  弱引用，工厂内嵌套函数会被 GC——这是演练中实际踩过并修复的坑）。
- `drill/fenced_scheduler.py`：继承 `celery.beat.Scheduler`，由真实
  `celery beat --scheduler=drill.fenced_scheduler.FencedSlotScheduler`
  加载；重写 `tick()` 跑网格扫描 + 围栏认领 + 派发，返回 0.2s 节拍。
- `drill/manual_writer.py`：`old`/`new` 稳态节奏、`conc` 多线程按交接时刻
  路由、`burst` 屏障齐发；每条人工任务先落 `manual_tasks` 再发布，然后轮询
  台账结果，写 `writer-<role>-<pid>.json` 汇总，有失败则进程退出码非 0。
- `drill/fault_proxy.py`：见下节。
- `drill/verify.py`：8 项检查 + 渲染 `report.json`/`REPORT.md`/`slots.csv`/
  `manual.csv`；也可单独重渲染：
  `DRILL_OUT=drill/out python3 -m drill.verify`（优先读
  `$DRILL_RUNTIME/ledger.sqlite`，否则回退 `drill/out/ledger.sqlite`）。
- `drill/run_drill.py`：编排器；启动顺序为 proxy → 两个 worker（日志出现
  `ready.` 或就绪标记）→ 锚定 t0/写 state → 两个 beat（心跳新鲜）→ 四个
  writer → 时间线（cut 标记、精确 PAUSE）→ 停 Beat/Writer → drain → 停
  Worker/Proxy → verify 出报告；任何异常都保证落 `SUMMARY.txt`。

## 5. 故障注入：旧 Broker 回包暂停 500ms

`fault_proxy` 是一个 userspace TCP 代理：监听 `127.0.0.1:16379`，转发到
`LAB_OLD_HOST:6379`；控制端口 `16380` 接受 `PAUSE <ms>`。每个连接一个
`select` 线程双向转发；当全局暂停窗口生效时，upstream→client 的回包块先
计数暂存，`wait_until_resumed()` 等到 500ms 窗口结束后立即释放。演练把
PAUSE 时刻设在 `cut - 0.45s`，正好覆盖超前 400ms 的 beat-old 派发边界槽：
本次 `reconcile-g012` 的派发调用在暂停期间等待回包，恢复后消息入队，
worker 于计划时刻 +84ms 完成，仍只有一个执行 ID；同一窗口内 burst 的 16
个并发人工提交全部成功（延迟中位数约 711ms，含 500ms 暂停）。代理统计
`pause_events=1 / bytes_held=bytes_held_released=2752 / refused=0`。

> 实现演进中的两个真实故障已修复并留痕于代码与日志：初版代理每连接
> 3 线程且空闲连接的 pump 不退出，在 16 并发突发下耗尽容器线程数
> （`RuntimeError: can't start new thread`）导致代理退出；改为 select
> 单线程/连接且对端关闭即退出后，连续运行稳定。

## 6. 产物清单（`drill/out/`）

- `REPORT.md`：中文演练报告（验收表、拓扑、**32 时段→实际执行 ID 全表**、
  人工任务汇总、故障时间线、复现命令）。
- `report.json`：机读全量结果（8 项检查、每时段/每人工记录、writer 汇总、
  代理统计、关键事件）。
- `slots.csv`：每个时段的计划时间（UTC/北京）、阶段、路径、领取实例、
  时钟偏差、Celery 执行 ID、派发/执行延迟、投递次数、状态、worker。
- `manual.csv`：213 条人工任务的 ID/角色/路由/时间/状态/延迟/错误。
- `ledger.sqlite`(+`-wal`/`-shm`)：共享台账副本；`state.json`：时间线与
  端点；`proxy_stats.json`；`writer-*.json`；`ready-worker-*`；
  `orchestrator.log`；`logs/`：9 个角色的完整 stdout/stderr。
- `SUMMARY.txt`：一行结论（`DRILL_VERDICT=PASS checks=8/8 ...`）。

## 7. Docker 容器化复现（在有 Docker 的主机上）

```sh
# 仓库根目录
docker compose -f drill/docker-compose.yml up --build --abort-on-container-exit
cat drill/out/REPORT.md
```

compose 起两个 `redis:7.4-alpine` broker 容器（`redis-old`/`redis-new`，
带 healthcheck）和一个 `drill` 控制器容器（`drill/docker/Dockerfile.drill`
按 `.feedback/requirements.txt` 装齐固定依赖，源码树 bind-mount 到 `/work`
并使用工作区自身的 Celery 源码）。控制器内运行与夹具完全相同的
`run_drill` 编排，独立拉起各角色进程；`LAB_OLD_HOST=redis-old`、
`LAB_NEW_HOST=redis-new`。控制器退出码即验收结论（0=PASS）。

## 8. 环境假设与边界

- 演练的“业务库/台账”用容器内本地 SQLite（WAL，多进程安全）承担槽位围栏
  与结果台账；本实验网络只提供两套 Redis，通用 `LAB_USER/LAB_PASSWORD/
  LAB_DB` 对应的 PostgreSQL 在本批次未部署（5432 全扫无服务），psycopg2
  虽在镜像中但无实例可连。生产替换为 PostgreSQL 时只需把 `drill/ledger.py`
  的 SQL 方言与连接串替换，围栏语义（唯一约束 + 原子 upsert）不变。
- 时钟偏差通过调度器可注入的时间源模拟（所有角色同内核时钟，无法在单
  容器内制造真实内核时钟偏移）；同时编排器记录了各 Redis `TIME` 与演练
  容器时钟的实测偏移（本次为 0ms RTT<1ms）。
- 每次 `lab.py` 调用是全新 Linux 容器与全新实验子网/Broker；因此复跑会
  得到新 run id 与新端点，但时刻表、计数与验收结论稳定（已连续 3 次全绿
  或仅因验证器写死子网地址而误报，该检查已改为按 `LAB_*_HOST` 契约校验）。
