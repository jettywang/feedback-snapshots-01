# 旗标配置变动 · 全局订阅 vs 客户端订阅接收者选择 — 复现证据报告

- 生成时间（UTC）：2026-12-04T17:11:15Z
- 运行环境：Ruby 4.0.7，openfeature-sdk 0.8.1（源码 `lib/`，git `06a0347`）
- 复现脚本：`incident-repro/reproduce_subscription_routing.rb`
- 事件类型：`PROVIDER_CONFIGURATION_CHANGED`；两侧复用同一合成变动 `CFG-CHANGE-20261205-0001`，变更旗标 `audit.flag.demo`（本地夹具，非真实发布配置）
- Provider：`OpenFeature::SDK::Provider::InMemoryProvider`（本地、带 `EventEmitter`）；全程无网络、无真实发布配置改动

## 1. 结论（故障分析可直接引用）

1. **全局订阅（API 级）** 进入 `Configuration` 内唯一的全局 `EventDispatcher` 桶；一次事件对该事件类型的**全部**全局回调按注册顺序触发，与 provider 实例、domain 无关。分发前在锁内 `dup` 快照，锁外依次调用。
2. **客户端订阅（Client 级）** 按 `client.metadata.domain` 经 `Configuration#provider(domain:)` 解析当前绑定的 provider，仅当解析出的 provider 与发事件 provider 是**同一对象**（`equal?`）时，该客户端桶才进入本次分发列表；客户端桶按客户端首次注册顺序、桶内按订阅注册顺序拼接后调用。
3. **两个域共享同一个 provider 实例** 时，一次 `emit_event` 会同时命中两个域的客户端桶：两条独立审计流各收到同一次变动（预期的扇出/共用）。
4. **重复投递只来自订阅映射重叠**：同一逻辑监听器若同时挂在全局桶与匹配的客户端桶，或同一回调身份挂到共享 provider 的多个域，一次事件会被调用多次；每个桶内每条订阅每次事件至多一次，分发器本身不重复。
5. **只移除一个回调** 按处理器对象身份从对应桶 `delete`：仅该订阅在后续事件中消失，同桶其余订阅与另一域的订阅不受影响，剩余相对顺序不变。
6. **回调正在分发时移除**：当前轮遍历的是分发前快照（全局 `Array#dup`；客户端 `flat_map` 新建数组），被移除的回调在**当前事件仍会执行**，下一次事件才缺席；回调移除自身同理。
7. **分发中对同一 provider 嵌套发事件** 会进入线程内按 provider 排队的队列，当前一轮全部处理器结束后再按序投递（OpenFeature 5.3.5 顺序保证）；审计侧若看到“同一次变动”二次到达，需区分是外部第二次变更还是处理器触发的嵌套事件。

## 2. 重跑方式

```sh
# 完整证据包（两侧 + 三个条件，写入 incident-repro/evidence/）
ruby incident-repro/reproduce_subscription_routing.rb

# 两侧各跑一次同样的事件（各自独立证据目录）
ruby incident-repro/reproduce_subscription_routing.rb --side=global
ruby incident-repro/reproduce_subscription_routing.rb --side=client

# 或一键执行全部并保存控制台日志
bash incident-repro/run.sh
```

机器可读证据：`subscription-map.json`（订阅时映射）、`receipts.json`（实际收件记录）、`emissions.json`（每次发射的桶顺序前后快照）、`mutations.json`（分发中移除等变更）、`checks.json`（不变量判定）、`evidence-bundle.json`（合并包）。

## 3. SDK 路由代码位置

| 机制 | 位置 |
| --- | --- |
| 全局桶注册 / 按对象移除 | `lib/open_feature/sdk/event_dispatcher.rb:18`、`lib/open_feature/sdk/event_dispatcher.rb:31` |
| 全局分发：锁内快照、锁外顺序调用 | `lib/open_feature/sdk/event_dispatcher.rb:47` |
| 全局处理器先跑（无域过滤） | `lib/open_feature/sdk/configuration.rb:406` |
| 客户端处理器：按 domain 解析 provider 并 `equal?` 匹配 | `lib/open_feature/sdk/configuration.rb:411` |
| domain → provider 解析（缺省回退 nil 域） | `lib/open_feature/sdk/configuration.rb:45` |
| 同一非 domain-scoped provider 可绑定多个域 | `lib/open_feature/sdk/configuration.rb:155`、`lib/open_feature/sdk/configuration.rb:173` |
| 同 provider 分发中嵌套事件的线程内队列 | `lib/open_feature/sdk/configuration.rb:294` |
| 客户端注册/移除（按 client 分桶） | `lib/open_feature/sdk/configuration.rb:64`、`lib/open_feature/sdk/configuration.rb:76` |

## 4. 两侧各跑一次同样的事件

两侧使用完全相同的业务事件 `{"change_id":"CFG-CHANGE-20261205-0001","change_kind":"flag_configuration","flags_changed":["audit.flag.demo"]}`（`emission_id` 仅为证据关联字段）。

### 4.1 客户端订阅侧（`side-client`，两个域共享同一本地 provider）

拓扑：`audit-stream-alpha` 与 `audit-stream-beta` 两个 client 的 domain 都解析到同一个 provider 实例（`P_SHARED_TWO_DOMAINS`）。

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-CA-01 | audit-alpha-ingest | client | audit-stream-alpha | SUB-CA-01 |
| 2 | SUB-CA-02 | audit-alpha-archive | client | audit-stream-alpha | SUB-CA-01 → SUB-CA-02 |
| 1 | SUB-CB-01 | audit-beta-ingest | client | audit-stream-beta | SUB-CB-01 |
| 2 | SUB-CB-02 | audit-beta-archive | client | audit-stream-beta | SUB-CB-01 → SUB-CB-02 |
| 3 | SUB-CA-DUP | audit-shared-sink | client | audit-stream-alpha | SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP |
| 3 | SUB-CB-DUP | audit-shared-sink | client | audit-stream-beta | SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP |

发射 `EM-C-01`（第 1 次，provider `P_SHARED_TWO_DOMAINS` object_id=24）
  - 发射前实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP]；audit-stream-beta:[SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP]`
  - 发射后实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP]；audit-stream-beta:[SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP]`

实际收件顺序（全局阶段无处理器；客户端阶段按 alpha 桶 → beta 桶、桶内注册序）：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 1 | client | 1 | SUB-CA-01 | audit-alpha-ingest | audit-stream-alpha |
| 2 | client | 2 | SUB-CA-02 | audit-alpha-archive | audit-stream-alpha |
| 3 | client | 3 | SUB-CA-DUP | audit-shared-sink | audit-stream-alpha |
| 4 | client | 4 | SUB-CB-01 | audit-beta-ingest | audit-stream-beta |
| 5 | client | 5 | SUB-CB-02 | audit-beta-archive | audit-stream-beta |
| 6 | client | 6 | SUB-CB-DUP | audit-shared-sink | audit-stream-beta |

判定：一次 `EM-C-01` 被两个域的客户端桶分别投递；`audit-shared-sink` 这一逻辑监听器通过 `SUB-CA-DUP` 与 `SUB-CB-DUP` 收到两次（同一监听器身份、两条订阅身份），属于两域共享 provider 下的**预期共用扇出**。

## 5. 重复与预期共用判定

| 监听器身份 | 总收件次数 | 投递位置（case/emission:订阅[范围:域]） | 判定 |
| ----- | ----- | ---------------------------- | --- |
| audit-alpha-archive | 1 | side-client/EM-C-01:SUB-CA-02(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| audit-alpha-ingest | 1 | side-client/EM-C-01:SUB-CA-01(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| audit-beta-archive | 1 | side-client/EM-C-01:SUB-CB-02(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| audit-beta-ingest | 1 | side-client/EM-C-01:SUB-CB-01(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| audit-shared-sink | 2 | side-client/EM-C-01:SUB-CA-DUP(client:audit-stream-alpha)；side-client/EM-C-01:SUB-CB-DUP(client:audit-stream-beta) | 预期共用：同一逻辑监听器订阅在共享 provider 的两个域桶 |

- **预期共用**：`side-client` 中两个 domain 解析到同一 provider 对象，一次配置变动天然属于两个域的事件；`audit-alpha-*` 与 `audit-beta-*` 是两条独立流上的不同订阅，各收一次即为正确行为。
- **重复来源**：`audit-shared-sink` 用同一监听器身份登记了 `SUB-CA-DUP`（alpha）与 `SUB-CB-DUP`（beta）两条订阅，一次事件投递两次；若还在全局桶注册同一监听器，则会变为三次。SDK 不跨订阅去重，去重/归并应由审计消费端按 `change_id + listener` 或订阅映射完成。
- **无重复的情形**：`condition-remove-one` 中全局、alpha、beta 的监听器身份互不重叠，`EM-RM-01` 每个监听器恰好一次。

## 6. 不变量检查结果

| 结果 | 检查 | 期望 | 实际 |
| --- | --- | --- | --- |
| PASS | C-0a both domains resolve to the same provider instance | [24, 24] | [24, 24] |
| PASS | C-0b no nil-domain provider is bound in this topology | nil | nil |
| PASS | C-1 client side: six subscription deliveries | 6 | 6 |
| PASS | C-2 client delivery order is alpha bucket then beta bucket, registration order inside | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP", "SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP", "SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] |
| PASS | C-3 alpha domain receives only alpha subscriptions | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP"] | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP"] |
| PASS | C-4 beta domain receives only beta subscriptions | ["SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] | ["SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] |
| PASS | C-5 shared logical sink invoked once per domain (expected sharing) | 2 | 2 |
| PASS | C-6 stream listeners each invoked exactly once | [1, 1, 1, 1] | [1, 1, 1, 1] |

汇总：8/8 通过。


---
本报告由 `incident-repro/reproduce_subscription_routing.rb` 依据当次运行的证据数据生成；表中只列订阅身份（`SUB-*` / 监听器身份）、范围、域与顺序。
