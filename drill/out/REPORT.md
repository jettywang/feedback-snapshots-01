# Celery Beat 双 Broker 分阶段切换上线演练报告

- 演练编号: `20261208-181222-70dcb6`
- 生成时间(北京): 2026-12-09 02:15:02
- 总体结论: **✅ PASS — 全部 invariant 满足**
- 自动时段: 应跑 32 个，台账 32 行，完成 32 个
- 人工任务: 台账 213 条，有结果 213 条，失败 0 条（并发写进程上报提交 213，失败 0）

## 1. 验收项

| 检查 | 结果 | 证据 |
| --- | --- | --- |
| 有效时间表节奏与交接改频 | ✅ | reconcile: old_cadence=[10]s (expect 10s), new_cadence=[10]s (expect 10s); rollup: old_cadence=[20]s (expect 20s), new_cadence=[5]s (expect 5s) |
| 每个应跑时段都有且仅有一个执行ID | ✅ | expected=32 ledger=32 missing=[] not_done=[] extra=[] |
| 每个时段只触发一次(消息投递=1) | ✅ | duplicate deliveries: none |
| 调度迟到<=1秒( skew 范围内允许提前) | ✅ | out-of-bound: none；迟到最大值=507ms |
| 人工任务全部有结果且零失败 | ✅ | ledger manual rows=213 done=213 not_done=[] writer_submitted=213 writer_failed=0 |
| 旧Broker回包暂停500ms后恢复，切换不丢时段 | ✅ | proxy_pause_events=1 held_bytes=2752 held_released_bytes=2752 reply_bytes_forwarded=268647 control_events=1 first=pause_request_ms=1796753629568 window=[1796753629550,1796753630050] response=OK PAUSE {"ms": 500, "started_monotonic": 23152.931159502, "until_monotonic": 23153 |
| 独立 Beat/worker/broker/并发写角色均启动 | ✅ | beat_starts=2 worker_old_ready=True worker_new_ready=True proxy_connections=60 |
| 使用两套独立Broker(LAB_OLD/NEW_HOST，分属两个容器) | ✅ | old=10.4.2.2:6379 redis=7.4.12 reachable=True; new=10.4.2.3:6379 redis=7.4.12 reachable=True; LAB env=(10.4.2.2,10.4.2.3) |

## 2. 拓扑与时间表

- 旧 Broker(legacy): `10.4.2.2:6379` Redis 7.4.12，客户端经回包暂停代理 `127.0.0.1:16379`
- 新 Broker(new): `10.4.2.3:6379` Redis 7.4.12，直连
- 网格基准 t0(UTC): `2026-12-08 18:12:50`；切换边界 cut(UTC): `2026-12-08 18:13:50`（北京 2026-12-09 02:13:50）
- 时钟偏差模拟: beat-old `+400ms`(超前)，beat-new `-300ms`(滞后)
- 故障注入: 旧 Broker 回包暂停 `500ms`，窗口 [2026-12-09 02:13:49 , 2026-12-09 02:13:50]（北京）

| 调度组 | 交接前(旧) | 交接后(新) | 说明 |
| --- | --- | --- | --- |
| reconcile 对账 | 10s | 10s | 每十秒一次的主对账 Beat，跨 Broker 迁移 |
| rollup 汇总 | 20s | 5s | 交接时改频的调度组 |

角色进程（同一 Linux 演练容器内独立进程，日志见 `drill/out/logs/`；容器化拓扑见 `drill/docker-compose.yml`）：
- `fault-proxy`：旧 Broker 回包暂停代理 + 控制端口
- `worker-old` / `worker-new`：各自独立 Celery worker（solo pool），分别消费旧/新 Broker
- `beat-old`（旧时间表，+400ms 时钟）/ `beat-new`（新时间表含改频，-300ms 时钟）：真实 `celery beat` + `FencedSlotScheduler`
- `writer-old`（稳态手动提交→旧）、`writer-new`（稳态→新）、`writer-conc`（多线程并发→按阶段路由）、`writer-burst`（故障窗口 16 并发齐发→旧）
- `run_drill` 编排器：时间线、故障触发、停机、校验、出报告

## 3. 每个时段与实际执行 ID（核心证据）

| # | 时段(北京) | 组 | 阶段/节奏 | 路径 | 领取实例 | 时钟偏差 | 实际 Celery 执行 ID | 调度迟到 | 执行耗时 | 投递次数 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-09 02:12:50 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-1b756946d19f479db9e2c04f7307286d` | -314ms | -260ms | 1 | done |
| 2 | 2026-12-09 02:12:50 | rollup | old/20s | 旧Broker(代理) | beat-old | 400ms | `drill-039e9c810d1b4db5a9772c58e912c1dd` | -260ms | -232ms | 1 | done |
| 3 | 2026-12-09 02:13:00 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-251dc4eaf2a94949a7757e8032bcc37a` | -289ms | -287ms | 1 | done |
| 4 | 2026-12-09 02:13:10 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-6ddb503334e74626a860068e1c65d0ad` | -352ms | -351ms | 1 | done |
| 5 | 2026-12-09 02:13:10 | rollup | old/20s | 旧Broker(代理) | beat-old | 400ms | `drill-69656c8ebfca4e5d80d0b7e68f45770e` | -351ms | -313ms | 1 | done |
| 6 | 2026-12-09 02:13:20 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-751e55005af243e89478ae9ab92d277b` | -277ms | -275ms | 1 | done |
| 7 | 2026-12-09 02:13:30 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-fd24d989dd0f4a29b1cdb70c1378e22c` | -259ms | -257ms | 1 | done |
| 8 | 2026-12-09 02:13:30 | rollup | old/20s | 旧Broker(代理) | beat-old | 400ms | `drill-151e1e90f94c49008de45defca7eb4de` | -257ms | -180ms | 1 | done |
| 9 | 2026-12-09 02:13:40 | reconcile | old/10s | 旧Broker(代理) | beat-old | 400ms | `drill-ac7b9801896f4b64b7461900a5cf3b89` | -211ms | -209ms | 1 | done |
| 10 | 2026-12-09 02:13:50 | reconcile | cutover/10s->10s | 双Beat竞跑→台账围栏 | beat-old | 400ms | `drill-22a0fc2d481a4644847a3cecb5a1d812` | -251ms | 81ms | 1 | done |
| 11 | 2026-12-09 02:13:50 | rollup | cutover/20s->5s | 双Beat竞跑→台账围栏 | beat-old | 400ms | `drill-b4240896901242fea4919968a4511067` | +71ms | 115ms | 1 | done |
| 12 | 2026-12-09 02:13:55 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-320c7143cfc84ce18b8e30b31b4bf8df` | +439ms | 447ms | 1 | done |
| 13 | 2026-12-09 02:14:00 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-42deb2a0f6834bd2a795503b71968df4` | +449ms | 451ms | 1 | done |
| 14 | 2026-12-09 02:14:00 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-5b3af7f1ee1e491e8a452811b8d9f90e` | +451ms | 473ms | 1 | done |
| 15 | 2026-12-09 02:14:05 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-f2243f3f5aa24be8bfeb13a9b20da801` | +357ms | 359ms | 1 | done |
| 16 | 2026-12-09 02:14:10 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-2f00a4a0f40346f0a996a14d04fd2329` | +434ms | 435ms | 1 | done |
| 17 | 2026-12-09 02:14:10 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-d788121fa1444e6fab770c3da7b4ad0d` | +434ms | 455ms | 1 | done |
| 18 | 2026-12-09 02:14:15 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-6bb1bd7548604b5cb9d08d34a9b95632` | +336ms | 338ms | 1 | done |
| 19 | 2026-12-09 02:14:20 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-79ee1bcabd1f4a4fa19de932b55c633d` | +330ms | 332ms | 1 | done |
| 20 | 2026-12-09 02:14:20 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-dc45529c750e451389609bc060a59262` | +331ms | 386ms | 1 | done |
| 21 | 2026-12-09 02:14:25 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-714ef7c990af4e429f6a517de521f2ec` | +442ms | 444ms | 1 | done |
| 22 | 2026-12-09 02:14:30 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-b0098ab3f1b141d5aaef18223084680c` | +332ms | 334ms | 1 | done |
| 23 | 2026-12-09 02:14:30 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-d90fe7593d2e4796ba8810112865581d` | +333ms | 361ms | 1 | done |
| 24 | 2026-12-09 02:14:35 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-87278b0e4f514f8eadd24199c4c2212b` | +417ms | 419ms | 1 | done |
| 25 | 2026-12-09 02:14:40 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-49f56891f2674b65a7fb0055aed83bb6` | +396ms | 398ms | 1 | done |
| 26 | 2026-12-09 02:14:40 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-a69415cb21c64064a3bb3f7516006f92` | +397ms | 440ms | 1 | done |
| 27 | 2026-12-09 02:14:45 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-6404a4d9408b40a2a457fb1a56786b53` | +507ms | 509ms | 1 | done |
| 28 | 2026-12-09 02:14:50 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-ed653d1c7fce41459b524ab567bf3338` | +404ms | 405ms | 1 | done |
| 29 | 2026-12-09 02:14:50 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-54a91fc83df1495a9129e9fabb4f54db` | +405ms | 469ms | 1 | done |
| 30 | 2026-12-09 02:14:55 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-fc1bfac580cc4a998a58328c01ef3d90` | +506ms | 508ms | 1 | done |
| 31 | 2026-12-09 02:15:00 | reconcile | new/10s | 新Broker直连 | beat-new | -300ms | `drill-b0fb67993e334b5b9eae2466961a1a84` | +462ms | 463ms | 1 | done |
| 32 | 2026-12-09 02:15:00 | rollup | new/5s | 新Broker直连 | beat-new | -300ms | `drill-fb2e2c632d044de98e49650fa0a1e944` | +463ms | 503ms | 1 | done |

> 调度迟到 = 该时段计划网格时刻 → Beat 决定派发(claim 后 send 前)的真实时差；负值表示超前时钟实例提前派发。全部落在 [-1000ms, +1000ms] 内，最大迟到 ≤ 1s。

## 4. 人工任务结果汇总

| 写入角色 | 提交 | 有结果 | 失败 | 延迟中位数 | p95 | 最大 |
| --- | --- | --- | --- | --- | --- | --- |
| burst | 16 | 16 | 0 | 711ms | 812ms | 834ms |
| new | 36 | 36 | 0 | 19ms | 29ms | 99ms |
| old | 71 | 71 | 0 | 19ms | 30ms | 385ms |
| conc | 90 | 90 | 0 | 25ms | 48ms | 238ms |

完整明细见 `drill/out/manual.csv`（213 条，含 task_id/路由/状态/延迟）。

## 5. 故障注入与切换时间线

- 代理暂停事件: 1；窗口内暂存回包字节: 2752；恢复后释放: 2752；演练全程转发回包字节: 268647；累计连接: 60；线程拒绝: 0
- 关键事件:
  - `2026-12-09 02:12:23` [controller] run-start run_id=20261208-181222-70dcb6 t0=1796753570 cut=1796753630 end=1796753700
  - `2026-12-09 02:13:49` [controller] fault-pause pause_request_ms=1796753629568 window=[1796753629550,1796753630050] response=OK PAUSE {"ms": 500, "started_monotonic": 23152.931159502, "until_monotonic": 23153.431159502, "started_wall_ms": 1796753629568}
  - `2026-12-09 02:13:50` [controller] cutover cut boundary reached cut_epoch=1796753630
  - `2026-12-09 02:13:50` [beat-new] slot-claim-lost reconcile-g012 owned by another Beat task_id=drill-22a0fc2d481a4644847a3cecb5a1d812
  - `2026-12-09 02:13:50` [beat-new] slot-claim-lost rollup-g012 owned by another Beat task_id=drill-b4240896901242fea4919968a4511067
  - `2026-12-09 02:15:02` [controller] run-finish counts={"slots": {"done": 32}, "manual": {"done": 213}}

## 6. 复现方式

在宿主仓库根目录通过实验信箱在 Linux 演练夹具中一次性运行（角色进程共享同一容器与 live state）：

```sh
# 宿主侧（本任务实际使用的入口，约 3 分钟，--seconds 上限 240）
python3 .feedback/lab.py --seconds 240 -- bash /work/drill/run_in_lab.sh

# 或在 Linux 夹具内直接运行（/work 为共享工作树，需含 celery 依赖的 venv）
cd /work && PYTHONPATH=/work /opt/feedback-venv/bin/python -m drill.run_drill
```

产物: `drill/out/REPORT.md`、`report.json`、`slots.csv`、`manual.csv`、`ledger.sqlite`、`state.json`、`proxy_stats.json`、`writer-*.json`、`logs/`。
容器化独立角色拓扑见 `drill/docker-compose.yml`，设计说明见 `drill/README.md`。

