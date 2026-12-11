# devices.events 双 broker 切换事故：复现、诊断与修复

## 事故现象

- 两台独立的 RabbitMQ 上有同名 topic 交换机 `devices.events`，但路由约定不同
  - 旧 broker：`device.<region>.<event>`，如 `device.eu.reading`
  - 新 broker：`<region>.device.<event>`，如 `eu.device.reading`
- 切换后部分旧客户端仍向旧 broker 写旧格式路由键
- 为"不丢消息"，迁移桥（Bunny 中继）原样转发旧键，并在新 broker 上加了一条"临时"兜底绑定 `device.# -> region.us.inbox`
- 结果：新 broker 管理页能看到消息流量，但所有旧格式消息（含 eu 区域）全部漏进 us 订阅者的队列

## 根因

同名交换机不等于同一路由契约。旧键 `device.eu.reading` 在新 broker 的绑定集合下本不应路由到任何队列，
兜底绑定 `device.#` 把它接进了错误区域的队列。诊断工具输出（事故状态）：

```
new broker exchange devices.events (topic), key "device.eu.reading":
  -> region.us.inbox  (binding "device.#")        <- 跨区泄漏
  x  region.eu.inbox  (binding "eu.device.#" does not match)
```

## 工具

- `incident/topology.rb` 两台 broker 的拓扑与两种路由约定、键翻译 `device.<region>.<event>` -> `<region>.device.<event>`
- `incident/explain_routes.rb` 诊断 CLI：对给定路由键，逐台 broker 模拟 AMQP topic 匹配，解释实际订阅集合（命中/未命中的绑定都列出）
- `incident/relay.rb` 桥接中继，`passthrough` 为事故版本，`translate` 为修复版本
- `incident/verify.rb` 端到端验证：复现泄漏 -> 热修复 -> 崩溃恢复 -> 撤回/回滚演练 -> 断言报告

## 修复（两台 broker 与生产流量不中断）

1. 部署 `translate` 中继：消费旧 broker 的 `bridge.staging`（绑定 `#`），把旧键翻译成新键后发到新 broker
2. 翻译只在键严格匹配旧约定且区域/事件已知时进行，无法翻译的键投递到旧 broker 的 `migration.parked` 隔离队列，绝不猜测路由
3. 中继生效后删除新 broker 上的兜底绑定 `device.#`，泄漏通道关闭
4. 恰好一次语义：发布侧用稳定 `message_id`（缺失时取 payload 的 SHA-256），中继按批流水线（批量发布、每批一次 confirm 等待）避免确认 RTT 拖垮吞吐；目标侧确认（publisher confirms，含隔离队列）后先写持久去重记录再 ack 源消息；崩溃恢复或撤回后重启时，已中转的消息按去重记录跳过，不会多送
5. 消费端仍应对 `message_id` 幂等：确认与去重记录之间存在亚毫秒级的崩溃窗口，这是跨 broker 恰好一次的理论边界

## 验证（incident/verify.rb）

- A1 事故状态下 eu 消息确实漏进 us 队列（复现）
- A2 修复后每条消息只到达其承诺区域的队列
- A3 无业务消息丢失
- A4 SIGKILL 崩溃恢复、撤回/回滚演练后仍恰好一次
- A5 无法翻译的键全部进入隔离队列，从未被路由
- A6 稳态订阅延迟 P99 < 300 ms（演练期间被暂存的消息只延迟不丢失，单独报告）

运行：

```
python3 .lab/lab.py --seconds 220 -- ruby incident/verify.rb
```
