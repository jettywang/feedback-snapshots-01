# 热切换出站转发（egress cutover）

基于 Twisted 的 TCP 转发服务，支持在**不重启进程、不重建监听 socket** 的前提下
切换出站（egress）网段，并满足以下保证：

- **进程内即时生效**：偏好与健康状态保存在加锁的 `EgressRouter` 中，配置热加载
  （轮询原子替换的 JSON 文件，或 `SIGHUP`）后原子换表。
- **已建会话不受影响**：每个下游连接在建立时绑定一个 `Egress`，之后切换偏好不会
  重路由或触碰现存连接，长会话继续走原 upstream transport。
- **新请求只用确认健康的出口**：`ProxyServer.connectionMade` 当下调用
  `router.select()`，仅返回第一个 `healthy=True` 的出口；无健康出口时直接拒绝，
  绝不猜测地址。
- **迟到结果不会串单**：每个请求持有独立的 `UpstreamClientFactory` 与 connector，
  Twisted 把该次连接的成功/失败交回同一工厂；下游提前断开时仅 `stopConnecting()`
  自己的 connector，迟到结果在本工厂内被幂等丢弃，不会转给另一份请求。
- **零失败与低延迟**：旧网段持续不可用时，健康检查将其标记为 down，新请求全部走
  健康出口；指标记录连接建立延迟并可计算 P99。

## 模块

- `forwarder.py`：`Egress`/`EgressRouter`、请求级 `UpstreamClient(Factory)`、
  `ProxyServer(Factory)`、`ForwarderMetrics`。
- `health.py`：`HealthMonitor`，周期 TCP 探测，单飞（single-flight）+ 超时兜底，
  结果经 router 原子更新；被移除出口的迟到探测结果会被忽略。
- `config.py`：JSON 配置模型、`ConfigWatcher`（mtime 轮询、原子写、坏配置保持现状）。
- `service.py` / `__main__.py`：组装监听 + 健康检查 + 热加载，处理 `SIGHUP`。
- `drill.py`：端到端切换演练（模拟旧网段失效、热切换、长会话保活、零失败、P99）。

## 配置格式

```json
{
  "listen_port": 9000,
  "connect_timeout": 5.0,
  "egress": [
    {"name": "healthy-a", "host": "10.0.10.1", "port": 9101},
    {"name": "healthy-b", "host": "10.0.20.1", "port": 9101}
  ],
  "healthy": ["healthy-a"]
}
```

数组顺序即偏好顺序，`healthy` 是初始已确认健康的出口名集合；运行期由
`HealthMonitor` 持续刷新。文件应通过写临时文件 + `rename` 原子替换。

## 运行

```sh
python -m egress_cutover --config /path/to/egress.json --probe-interval 1
# 切换：原子替换配置文件，或
kill -HUP <pid>
```

## 测试与演练

```sh
python -m twisted.trial egress_cutover
python -m egress_cutover.drill
```

测试在允许本地端口绑定的环境运行（隔离 lab 中可用；受限沙箱宿主上仅纯逻辑单测可运行）。
