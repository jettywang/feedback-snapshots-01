# SSE 背压下的恢复订阅中间件（R076 / UID 78201）

针对题面故障的可运行实现与验收：慢连接停读时写阻塞不得拖垮同进程健康订阅；
`Last-Event-ID` 重连只交付未确认事件；原连接短暂停读后续传不丢段；退出订阅
两秒内释放；健康流 P99 < 100 ms；反复切换后积压回到基线。

## 交付物

| 文件 | 作用 |
| --- | --- |
| `litestar/response/sse_subscriptions.py` | 核心中间件：`HubConfig`、`SSEEvent`/`EventLog`（单调编号、有界保留）、`Subscription`（三个独立游标状态）、`SubscriptionHub`（注册表 + 发布 + 运行时配置 + 快照/释放历史）、`SubscriptionSSE` 与 `SubscriptionSSEResponse`（每帧写超时、串行发送锁、断连监视、幂等释放）。已从 `litestar.response` 导出。 |
| `test_apps/sse/subscription_hub_app.py` | 参考 Litestar 服务（`app` 可直接被 uvicorn 加载）：SSE 端点 + 控制/观测 API。 |
| `test_apps/sse/check_subscription_recovery.py` | 真实回环端到端验收脚本：启动真实 uvicorn 子进程（单一 PID/端口，全程不重启），用原始 HTTP/1.1 SSE 客户端与真实 TCP 流控复现整个事件序列，26 项断言，输出 `SSE_SCENARIO_REPORT` JSON。 |
| `tests/unit/test_response/test_sse_subscriptions.py` | pytest 套件（15 个用例）：游标/严格 `Last-Event-ID`、门控 send 竞态、写超时释放、断连释放、背压宽限、同步突发不误杀、ASGI 全链路、管理 API。 |
| `experiments/sse_recovery/run_unit_checks.py` | 不依赖 pytest 插件/仓库 conftest 的等价运行器，直接 asyncio 执行上述全部用例。 |

未修改 `litestar/response/sse.py` 与 `litestar/response/streaming.py` 的既有行为；
新中间件构建在 `ServerSentEventMessage` 的帧编码与 `ASGIStreamingResponse` 生命周期之上。

## 三层独立状态（修复的核心）

1. **事件编号层 `EventLog`**：全局追加、连续单调 `seq`，每帧 SSE 写 `id: <seq>`；
   `publish()` 只做日志追加与唤醒，**同步且不等待任何订阅者**，因此慢连接无法
   对发布者或其他订阅产生队头阻塞。
2. **连接进度层 `Subscription`**：
   - `after_id`/`confirmed_id`：重连请求的 `Last-Event-ID`（客户已确认位置），
     续传从 `after_id + 1` 开始（严格大于，不重发确认事件）；无该头的新连接从
     当前日志尖端开始，只收未来事件；
   - `written_seq`：本连接最后一次 ASGI `send` 成功返回的事件号（真实接收进度），
     仅在写完成后推进。原连接暂停期间事件留在共享日志，恢复后按游标补齐，无缺段；
   - `write_wait_ms`/`inflight_bytes`/`last_write_latency_ms`：连接级写等待观测。
3. **活动订阅层 `SubscriptionHub` 注册表**：断连监视、每帧 `write_timeout`、
   每订阅背压上限（带 `backlog_grace`，避免突发排空期间误杀健康客户端）都会
   幂等摘除并记录 `recent_releases`；`snapshot()` 中 `active_subscriptions`、
   `event_seq`、每个连接的 `written_seq/pending_events` 严格对应。

## 参考服务协议

- `GET /sse`、`GET /events`：`text/event-stream`；每帧带 `id: <seq>`。
  支持请求头 `Last-Event-ID: <n>`（或 `?last_event_id=<n>`）。
- `GET /health`：`{"status":"ok","pid":...}`（用于核对同一 PID 全程在线）。
- `POST /admin/publish`：`{"data": <str|int|bytes|object>, "event"?: str}` → `{"seq": n, ...}`。
- `POST /admin/publish-batch`：`{"events": [{"data": ...}, ...]}` → 编号区间。
- `GET/POST /admin/config`：运行时调整 `write_timeout`、`max_pending_events`、
  `max_pending_bytes`、`backlog_grace`、`ping_interval`、`retention_*`；
  收紧与撤回都是进程内原子更新，无需重启。
- `GET /admin/state`、`/admin/subscriptions`、`/admin/metrics`：一致快照。

启动：

```bash
python -m uvicorn test_apps.sse.subscription_hub_app:app --host 127.0.0.1 --port 8765
```

## 验收运行与实测结果

Linux 隔离实验室容器（Python 3.13，工作区挂载 `/work`，环路可用）：

```bash
python3 .lab/lab.py --seconds 220 -- python test_apps/sse/check_subscription_recovery.py
# 全量（5 个切换周期、200 个计时事件）：26/26 PASS，exit 0
```

最近一次全量结果（共享宿主有并发负载时）：

- 健康流交付 P99：H1 8.82 ms、H2 8.84 ms（阈值 100 ms）；轻量快速运行约 0.8 ms。
- 人为冻结的老连接（停读、`SO_RCVBUF=2048`、400×32 KiB 突发）实测
  `pending_bytes ≈ 11.6 MiB`、`inflight_bytes=32787`、`write_wait_ms` 可见，
  并在 `write_timeout=0.5s` 后以 `reason="write_timeout"` 被释放；其余退出均为
  `client_disconnect`，显式关闭到注册表消失最大 24.8 ms（阈值 2 s）。
- `Last-Event-ID=10` 重连只收到 11、12；暂停 60 段后原连接恢复收到完整 13..72。
- 5 轮收紧/撤回 + 连接/暂停/关闭后，仅剩 2 个长健康订阅且 `pending=0`；
  RSS 约 73.5→73.6 MB 平稳；服务端日志无 Traceback。

单元/竞态检查（macOS Python 3.12 `.venv` 与 Linux Python 3.13 均为 15/15）：

```bash
.venv/bin/python experiments/sse_recovery/run_unit_checks.py
# 或在完整开发环境：
.venv/bin/python -m pytest tests/unit/test_response/test_sse_subscriptions.py -o addopts='' -q
```

环境变量（验收脚本可选）：`SSE_SCENARIO_CYCLES`（默认 5）、
`SSE_SCENARIO_TIMED`（默认 200）。脚本把服务端日志写到 `.lab/scenario-server.log`、
阶段进度写到 `.lab/scenario-progress.log`（均在 `.git/info/exclude` 忽略范围内）。
