# 旗标配置变动 · 全局订阅 vs 客户端订阅接收者选择 — 复现证据报告

- 生成时间（UTC）：2026-12-04T17:12:32Z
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

### 4.1 全局订阅侧（`side-global`，API 单例 + 默认域本地 provider）

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-G-01 | audit-global-ingest | global | nil（默认域） | SUB-G-01 |
| 2 | SUB-G-02 | audit-global-archive | global | nil（默认域） | SUB-G-01 → SUB-G-02 |
| 3 | SUB-G-03 | telemetry-config-watch | global | nil（默认域） | SUB-G-01 → SUB-G-02 → SUB-G-03 |

发射 `EM-G-01`（第 1 次，provider `P_GLOBAL_SIDE` object_id=24）
  - 发射前实时桶：全局`SUB-G-01 → SUB-G-02 → SUB-G-03`；客户端（无客户端桶）
  - 发射后实时桶：全局`SUB-G-01 → SUB-G-02 → SUB-G-03`；客户端（无客户端桶）

实际收件顺序：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 1 | global | 1 | SUB-G-01 | audit-global-ingest | - |
| 2 | global | 2 | SUB-G-02 | audit-global-archive | - |
| 3 | global | 3 | SUB-G-03 | telemetry-config-watch | - |

判定：全局桶不做 provider/域过滤，`EM-G-01` 的收件顺序与三条订阅的注册顺序完全一致（`SUB-G-01 → SUB-G-02 → SUB-G-03`），每个全局订阅恰好一次。

### 4.2 客户端订阅侧（`side-client`，两个域共享同一本地 provider）

拓扑：`audit-stream-alpha` 与 `audit-stream-beta` 两个 client 的 domain 都解析到同一个 provider 实例（`P_SHARED_TWO_DOMAINS`）。

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-CA-01 | audit-alpha-ingest | client | audit-stream-alpha | SUB-CA-01 |
| 2 | SUB-CA-02 | audit-alpha-archive | client | audit-stream-alpha | SUB-CA-01 → SUB-CA-02 |
| 1 | SUB-CB-01 | audit-beta-ingest | client | audit-stream-beta | SUB-CB-01 |
| 2 | SUB-CB-02 | audit-beta-archive | client | audit-stream-beta | SUB-CB-01 → SUB-CB-02 |
| 3 | SUB-CA-DUP | audit-shared-sink | client | audit-stream-alpha | SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP |
| 3 | SUB-CB-DUP | audit-shared-sink | client | audit-stream-beta | SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP |

发射 `EM-C-01`（第 1 次，provider `P_SHARED_TWO_DOMAINS` object_id=64）
  - 发射前实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP]；audit-stream-beta:[SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP]`
  - 发射后实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-CA-01 → SUB-CA-02 → SUB-CA-DUP]；audit-stream-beta:[SUB-CB-01 → SUB-CB-02 → SUB-CB-DUP]`

实际收件顺序（全局阶段无处理器；客户端阶段按 alpha 桶 → beta 桶、桶内注册序）：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 4 | client | 1 | SUB-CA-01 | audit-alpha-ingest | audit-stream-alpha |
| 5 | client | 2 | SUB-CA-02 | audit-alpha-archive | audit-stream-alpha |
| 6 | client | 3 | SUB-CA-DUP | audit-shared-sink | audit-stream-alpha |
| 7 | client | 4 | SUB-CB-01 | audit-beta-ingest | audit-stream-beta |
| 8 | client | 5 | SUB-CB-02 | audit-beta-archive | audit-stream-beta |
| 9 | client | 6 | SUB-CB-DUP | audit-shared-sink | audit-stream-beta |

判定：一次 `EM-C-01` 被两个域的客户端桶分别投递；`audit-shared-sink` 这一逻辑监听器通过 `SUB-CA-DUP` 与 `SUB-CB-DUP` 收到两次（同一监听器身份、两条订阅身份），属于两域共享 provider 下的**预期共用扇出**。

## 5. 条件二：只移除一个回调

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-R-G01 | global-watch | global | nil（默认域） | SUB-R-G01 |
| 1 | SUB-R-A01 | stream-alpha-primary | client | audit-stream-alpha | SUB-R-A01 |
| 2 | SUB-R-A02 | stream-alpha-secondary | client | audit-stream-alpha | SUB-R-A01 → SUB-R-A02 |
| 1 | SUB-R-B01 | stream-beta-primary | client | audit-stream-beta | SUB-R-B01 |

变更记录（移除动作）：

| # | 发射 | 动作方订阅 | 动作 | 目标订阅 | 说明 |
| --- | --- | ----- | --- | ---- | --- |
| 1 | EM-RM-01 | operator:main | remove_handler | SUB-R-A02 | unsubscribe exactly one alpha callback object |

发射 `EM-RM-01`（第 1 次，provider `P_REMOVE_ONE_CALLBACK` object_id=152）
  - 发射前实时桶：全局`SUB-R-G01`；客户端`audit-stream-alpha:[SUB-R-A01 → SUB-R-A02]；audit-stream-beta:[SUB-R-B01]`
  - 发射后实时桶：全局`SUB-R-G01`；客户端`audit-stream-alpha:[SUB-R-A01 → SUB-R-A02]；audit-stream-beta:[SUB-R-B01]`

`EM-RM-01` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 10 | global | 1 | SUB-R-G01 | global-watch | - |
| 11 | client | 1 | SUB-R-A01 | stream-alpha-primary | audit-stream-alpha |
| 12 | client | 2 | SUB-R-A02 | stream-alpha-secondary | audit-stream-alpha |
| 13 | client | 3 | SUB-R-B01 | stream-beta-primary | audit-stream-beta |

发射 `EM-RM-02`（第 2 次，provider `P_REMOVE_ONE_CALLBACK` object_id=152）
  - 发射前实时桶：全局`SUB-R-G01`；客户端`audit-stream-alpha:[SUB-R-A01]；audit-stream-beta:[SUB-R-B01]`
  - 发射后实时桶：全局`SUB-R-G01`；客户端`audit-stream-alpha:[SUB-R-A01]；audit-stream-beta:[SUB-R-B01]`

`EM-RM-02` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 14 | global | 1 | SUB-R-G01 | global-watch | - |
| 15 | client | 1 | SUB-R-A01 | stream-alpha-primary | audit-stream-alpha |
| 16 | client | 2 | SUB-R-B01 | stream-beta-primary | audit-stream-beta |

**判定**：操作员仅对 `SUB-R-A02` 对应的处理器对象调用一次 `client.remove_handler`。`EM-RM-01` 中四个订阅均收到；移除后 alpha 桶实时顺序只剩 `SUB-R-A01`。`EM-RM-02` 的收件顺序为 `SUB-R-G01 → SUB-R-A01 → SUB-R-B01`：被移除的 `SUB-R-A02` 缺席，同域的 `SUB-R-A01`、另一域的 `SUB-R-B01` 与全局 `SUB-R-G01` 全部照常且相对顺序不变——两条审计流互不影响。

## 6. 条件三（全局桶）：回调正在分发时移除

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-DG-01 | dispatch-remover-first | global | nil（默认域） | SUB-DG-01 |
| 2 | SUB-DG-02 | dispatch-victim-mid | global | nil（默认域） | SUB-DG-01 → SUB-DG-02 |
| 3 | SUB-DG-03 | dispatch-self-remover | global | nil（默认域） | SUB-DG-01 → SUB-DG-02 → SUB-DG-03 |
| 4 | SUB-DG-04 | dispatch-tail-survivor | global | nil（默认域） | SUB-DG-01 → SUB-DG-02 → SUB-DG-03 → SUB-DG-04 |

变更记录（移除动作）：

| # | 发射 | 动作方订阅 | 动作 | 目标订阅 | 说明 |
| --- | --- | ----- | --- | ---- | --- |
| 2 | EM-DG-01 | SUB-DG-01 | remove_handler_during_dispatch | SUB-DG-02 | first handler removes a later handler from the live bucket |
| 3 | EM-DG-01 | SUB-DG-03 | remove_self_during_dispatch | SUB-DG-03 | running handler unsubscribes itself |

发射 `EM-DG-01`（第 1 次，provider `P_DISPATCH_GLOBAL` object_id=216）
  - 发射前实时桶：全局`SUB-DG-01 → SUB-DG-02 → SUB-DG-03 → SUB-DG-04`；客户端（无客户端桶）
  - 发射后实时桶：全局`SUB-DG-01 → SUB-DG-04`；客户端（无客户端桶）

`EM-DG-01` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 17 | global | 1 | SUB-DG-01 | dispatch-remover-first | - |
| 18 | global | 2 | SUB-DG-02 | dispatch-victim-mid | - |
| 19 | global | 3 | SUB-DG-03 | dispatch-self-remover | - |
| 20 | global | 4 | SUB-DG-04 | dispatch-tail-survivor | - |

发射 `EM-DG-02`（第 2 次，provider `P_DISPATCH_GLOBAL` object_id=216）
  - 发射前实时桶：全局`SUB-DG-01 → SUB-DG-04`；客户端（无客户端桶）
  - 发射后实时桶：全局`SUB-DG-01 → SUB-DG-04`；客户端（无客户端桶）

`EM-DG-02` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 21 | global | 1 | SUB-DG-01 | dispatch-remover-first | - |
| 22 | global | 2 | SUB-DG-04 | dispatch-tail-survivor | - |

**判定**：`SUB-DG-01` 在自身投递中移除尚未执行的 `SUB-DG-02`，`SUB-DG-03` 在自身投递中移除自己。由于 `EventDispatcher#trigger_event` 使用锁内 `dup` 快照，`EM-DG-01` 仍按 `SUB-DG-01 → SUB-DG-02 → SUB-DG-03 → SUB-DG-04` 全部投递；发射后实时桶只剩 `SUB-DG-01 → SUB-DG-04`。`EM-DG-02` 仅 `SUB-DG-01 → SUB-DG-04` 收到。这解释了“移除动作当次事件里回调似乎仍执行”的现象。

## 7. 条件三（客户端桶）：回调正在分发时移除

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-DC-A01 | client-dispatch-trigger | client | audit-stream-alpha | SUB-DC-A01 |
| 2 | SUB-DC-A02 | client-dispatch-victim | client | audit-stream-alpha | SUB-DC-A01 → SUB-DC-A02 |
| 3 | SUB-DC-A03 | client-dispatch-self | client | audit-stream-alpha | SUB-DC-A01 → SUB-DC-A02 → SUB-DC-A03 |
| 1 | SUB-DC-B01 | client-beta-survivor | client | audit-stream-beta | SUB-DC-B01 |

变更记录（移除动作）：

| # | 发射 | 动作方订阅 | 动作 | 目标订阅 | 说明 |
| --- | --- | ----- | --- | ---- | --- |
| 4 | EM-DC-01 | SUB-DC-A01 | remove_client_handler_during_dispatch | SUB-DC-A02 | alpha first handler removes later alpha callback |
| 5 | EM-DC-01 | SUB-DC-A03 | remove_client_self_during_dispatch | SUB-DC-A03 | alpha running handler unsubscribes itself |

发射 `EM-DC-01`（第 1 次，provider `P_DISPATCH_CLIENT` object_id=272）
  - 发射前实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-DC-A01 → SUB-DC-A02 → SUB-DC-A03]；audit-stream-beta:[SUB-DC-B01]`
  - 发射后实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-DC-A01]；audit-stream-beta:[SUB-DC-B01]`

`EM-DC-01` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 23 | client | 1 | SUB-DC-A01 | client-dispatch-trigger | audit-stream-alpha |
| 24 | client | 2 | SUB-DC-A02 | client-dispatch-victim | audit-stream-alpha |
| 25 | client | 3 | SUB-DC-A03 | client-dispatch-self | audit-stream-alpha |
| 26 | client | 4 | SUB-DC-B01 | client-beta-survivor | audit-stream-beta |

发射 `EM-DC-02`（第 2 次，provider `P_DISPATCH_CLIENT` object_id=272）
  - 发射前实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-DC-A01]；audit-stream-beta:[SUB-DC-B01]`
  - 发射后实时桶：全局（无）；客户端`audit-stream-alpha:[SUB-DC-A01]；audit-stream-beta:[SUB-DC-B01]`

`EM-DC-02` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 27 | client | 1 | SUB-DC-A01 | client-dispatch-trigger | audit-stream-alpha |
| 28 | client | 2 | SUB-DC-B01 | client-beta-survivor | audit-stream-beta |

**判定**：客户端分发列表是在锁内由各客户端桶 `flat_map` 生成的新数组快照。`SUB-DC-A01` 分发中移除 `SUB-DC-A02`、`SUB-DC-A03` 自移除，均不影响 `EM-DC-01` 快照遍历，alpha 桶三个订阅与 beta 桶 `SUB-DC-B01` 全部按序收到；`EM-DC-02` 只剩 `SUB-DC-A01 → SUB-DC-B01`，且另一域 beta 流不受 alpha 域移除影响。

## 8. 条件三（重入）：分发中对同一 provider 嵌套发事件

| 桶内序 | 订阅身份 | 监听器身份 | 范围 | 域 | 订阅时刻桶顺序 |
| --- | ---- | ----- | --- | --- | ------- |
| 1 | SUB-N-01 | nest-trigger | global | nil（默认域） | SUB-N-01 |
| 2 | SUB-N-02 | nest-sibling | global | nil（默认域） | SUB-N-01 → SUB-N-02 |

变更记录（移除动作）：

| # | 发射 | 动作方订阅 | 动作 | 目标订阅 | 说明 |
| --- | --- | ----- | --- | ---- | --- |
| 6 | EM-N-OUT-01 | SUB-N-01 | emit_nested_same_provider | EM-NESTED-01 | re-entrant emit inside a handler; SDK queues it on this thread |

发射 `EM-N-OUT-01`（第 1 次，provider `P_NESTED_REEMIT` object_id=328）
  - 发射前实时桶：全局`SUB-N-01 → SUB-N-02`；客户端（无客户端桶）
  - 发射后实时桶：全局`SUB-N-01 → SUB-N-02`；客户端（无客户端桶）

`EM-N-OUT-01` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 29 | global | 1 | SUB-N-01 | nest-trigger | - |
| 30 | global | 2 | SUB-N-02 | nest-sibling | - |

发射 `EM-NESTED-01`（第 2 次，provider `P_NESTED_REEMIT` object_id=328）
  - 发射前实时桶：全局`SUB-N-01 → SUB-N-02`；客户端（无客户端桶）
  - 发射后实时桶：全局`SUB-N-01 → SUB-N-02`；客户端（无客户端桶）

`EM-NESTED-01` 实际收件：

| 收件序号 | 阶段 | 投递序 | 订阅身份 | 监听器身份 | 域 |
| ---- | --- | --- | ---- | ----- | --- |
| 31 | global | 1 | SUB-N-01 | nest-trigger | - |
| 32 | global | 2 | SUB-N-02 | nest-sibling | - |

**判定**：`SUB-N-01` 在 `EM-N-OUT-01` 投递中调用 `provider.emit_event` 重发同一变动；`Configuration` 的线程内队列把嵌套事件 `EM-NESTED-01` 排在当前 provider 队列之后，外层 `SUB-N-01 → SUB-N-02` 完成后才投递嵌套的 `SUB-N-01 → SUB-N-02`。完整收件序列为外层两条、嵌套两条，顺序确定。审计记录中若出现同 `change_id` 的第二轮投递，应先核对是否为处理器自身重入发射。

## 9. 重复与预期共用判定

| 监听器身份 | 总收件次数 | 投递位置（case/emission:订阅[范围:域]） | 判定 |
| ----- | ----- | ---------------------------- | --- |
| audit-alpha-archive | 1 | side-client/EM-C-01:SUB-CA-02(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| audit-alpha-ingest | 1 | side-client/EM-C-01:SUB-CA-01(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| audit-beta-archive | 1 | side-client/EM-C-01:SUB-CB-02(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| audit-beta-ingest | 1 | side-client/EM-C-01:SUB-CB-01(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| audit-global-archive | 1 | side-global/EM-G-01:SUB-G-02(global) | 单桶订阅：每次事件至多一次 |
| audit-global-ingest | 1 | side-global/EM-G-01:SUB-G-01(global) | 单桶订阅：每次事件至多一次 |
| audit-shared-sink | 2 | side-client/EM-C-01:SUB-CA-DUP(client:audit-stream-alpha)；side-client/EM-C-01:SUB-CB-DUP(client:audit-stream-beta) | 预期共用：同一逻辑监听器订阅在共享 provider 的两个域桶 |
| client-beta-survivor | 2 | condition-during-dispatch-client/EM-DC-01:SUB-DC-B01(client:audit-stream-beta)；condition-during-dispatch-client/EM-DC-02:SUB-DC-B01(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| client-dispatch-self | 1 | condition-during-dispatch-client/EM-DC-01:SUB-DC-A03(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| client-dispatch-trigger | 2 | condition-during-dispatch-client/EM-DC-01:SUB-DC-A01(client:audit-stream-alpha)；condition-during-dispatch-client/EM-DC-02:SUB-DC-A01(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| client-dispatch-victim | 1 | condition-during-dispatch-client/EM-DC-01:SUB-DC-A02(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| dispatch-remover-first | 2 | condition-during-dispatch-global/EM-DG-01:SUB-DG-01(global)；condition-during-dispatch-global/EM-DG-02:SUB-DG-01(global) | 单桶订阅：每次事件至多一次 |
| dispatch-self-remover | 1 | condition-during-dispatch-global/EM-DG-01:SUB-DG-03(global) | 单桶订阅：每次事件至多一次 |
| dispatch-tail-survivor | 2 | condition-during-dispatch-global/EM-DG-01:SUB-DG-04(global)；condition-during-dispatch-global/EM-DG-02:SUB-DG-04(global) | 单桶订阅：每次事件至多一次 |
| dispatch-victim-mid | 1 | condition-during-dispatch-global/EM-DG-01:SUB-DG-02(global) | 单桶订阅：每次事件至多一次 |
| global-watch | 2 | condition-remove-one/EM-RM-01:SUB-R-G01(global)；condition-remove-one/EM-RM-02:SUB-R-G01(global) | 单桶订阅：每次事件至多一次 |
| nest-sibling | 2 | condition-nested-reemit/EM-N-OUT-01:SUB-N-02(global)；condition-nested-reemit/EM-NESTED-01:SUB-N-02(global) | 单桶订阅：每次事件至多一次 |
| nest-trigger | 2 | condition-nested-reemit/EM-N-OUT-01:SUB-N-01(global)；condition-nested-reemit/EM-NESTED-01:SUB-N-01(global) | 单桶订阅：每次事件至多一次 |
| stream-alpha-primary | 2 | condition-remove-one/EM-RM-01:SUB-R-A01(client:audit-stream-alpha)；condition-remove-one/EM-RM-02:SUB-R-A01(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| stream-alpha-secondary | 1 | condition-remove-one/EM-RM-01:SUB-R-A02(client:audit-stream-alpha) | 单桶订阅：每次事件至多一次 |
| stream-beta-primary | 2 | condition-remove-one/EM-RM-01:SUB-R-B01(client:audit-stream-beta)；condition-remove-one/EM-RM-02:SUB-R-B01(client:audit-stream-beta) | 单桶订阅：每次事件至多一次 |
| telemetry-config-watch | 1 | side-global/EM-G-01:SUB-G-03(global) | 单桶订阅：每次事件至多一次 |

- **预期共用**：`side-client` 中两个 domain 解析到同一 provider 对象，一次配置变动天然属于两个域的事件；`audit-alpha-*` 与 `audit-beta-*` 是两条独立流上的不同订阅，各收一次即为正确行为。
- **重复来源**：`audit-shared-sink` 用同一监听器身份登记了 `SUB-CA-DUP`（alpha）与 `SUB-CB-DUP`（beta）两条订阅，一次事件投递两次；若还在全局桶注册同一监听器，则会变为三次。SDK 不跨订阅去重，去重/归并应由审计消费端按 `change_id + listener` 或订阅映射完成。
- **无重复的情形**：`condition-remove-one` 中全局、alpha、beta 的监听器身份互不重叠，`EM-RM-01` 每个监听器恰好一次。

## 10. 不变量检查结果

| 结果 | 检查 | 期望 | 实际 |
| --- | --- | --- | --- |
| PASS | G-1 global side: one receipt per subscription | 3 | 3 |
| PASS | G-2 global delivery order equals registration order | ["SUB-G-01", "SUB-G-02", "SUB-G-03"] | ["SUB-G-01", "SUB-G-02", "SUB-G-03"] |
| PASS | G-3 global receipts carry phase=global and domain=nil | [["global", nil], ["global", nil], ["global", nil]] | [["global", nil], ["global", nil], ["global", nil]] |
| PASS | G-4 global side replays canonical change id | "CFG-CHANGE-20261205-0001" | "CFG-CHANGE-20261205-0001" |
| PASS | G-5 every global listener invoked exactly once | [1, 1, 1] | [1, 1, 1] |
| PASS | C-0a both domains resolve to the same provider instance | [64, 64] | [64, 64] |
| PASS | C-0b no nil-domain provider is bound in this topology | nil | nil |
| PASS | C-1 client side: six subscription deliveries | 6 | 6 |
| PASS | C-2 client delivery order is alpha bucket then beta bucket, registration order inside | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP", "SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP", "SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] |
| PASS | C-3 alpha domain receives only alpha subscriptions | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP"] | ["SUB-CA-01", "SUB-CA-02", "SUB-CA-DUP"] |
| PASS | C-4 beta domain receives only beta subscriptions | ["SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] | ["SUB-CB-01", "SUB-CB-02", "SUB-CB-DUP"] |
| PASS | C-5 shared logical sink invoked once per domain (expected sharing) | 2 | 2 |
| PASS | C-6 stream listeners each invoked exactly once | [1, 1, 1, 1] | [1, 1, 1, 1] |
| PASS | R-1 baseline order spans global then alpha then beta | ["SUB-R-G01", "SUB-R-A01", "SUB-R-A02", "SUB-R-B01"] | ["SUB-R-G01", "SUB-R-A01", "SUB-R-A02", "SUB-R-B01"] |
| PASS | R-2 after removal alpha bucket keeps only the surviving subscription | ["SUB-R-A01"] | ["SUB-R-A01"] |
| PASS | R-3 other domain bucket untouched | ["SUB-R-B01"] | ["SUB-R-B01"] |
| PASS | R-4 global bucket untouched | ["SUB-R-G01"] | ["SUB-R-G01"] |
| PASS | R-5 removed subscription absent from the next event | false | false |
| PASS | R-6 surviving recipients keep routing order | ["SUB-R-G01", "SUB-R-A01", "SUB-R-B01"] | ["SUB-R-G01", "SUB-R-A01", "SUB-R-B01"] |
| PASS | R-7 removed listener received only the pre-removal event | 1 | 1 |
| PASS | R-8 alpha survivor receives both events | 2 | 2 |
| PASS | R-9 independent beta stream receives both events | 2 | 2 |
| PASS | R-10 global subscription receives both events | 2 | 2 |
| PASS | DG-1 current dispatch still calls every snapshotted handler | ["SUB-DG-01", "SUB-DG-02", "SUB-DG-03", "SUB-DG-04"] | ["SUB-DG-01", "SUB-DG-02", "SUB-DG-03", "SUB-DG-04"] |
| PASS | DG-2 two mid-dispatch removals were recorded | 2 | 2 |
| PASS | DG-3 live bucket after the emission contains only survivors | ["SUB-DG-01", "SUB-DG-04"] | ["SUB-DG-01", "SUB-DG-04"] |
| PASS | DG-4 removed listeners were invoked for the current event only | [1, 1] | [1, 1] |
| PASS | DG-5 next event uses the reduced bucket in order | ["SUB-DG-01", "SUB-DG-04"] | ["SUB-DG-01", "SUB-DG-04"] |
| PASS | DG-6 trigger and tail survivor each got both events | [2, 2] | [2, 2] |
| PASS | DC-1 client snapshot delivers alpha three then beta one | ["SUB-DC-A01", "SUB-DC-A02", "SUB-DC-A03", "SUB-DC-B01"] | ["SUB-DC-A01", "SUB-DC-A02", "SUB-DC-A03", "SUB-DC-B01"] |
| PASS | DC-2 alpha live bucket reduced to trigger | ["SUB-DC-A01"] | ["SUB-DC-A01"] |
| PASS | DC-3 beta live bucket unchanged | ["SUB-DC-B01"] | ["SUB-DC-B01"] |
| PASS | DC-4 removed alpha listeners still ran on the current event | [1, 1] | [1, 1] |
| PASS | DC-5 second client dispatch order | ["SUB-DC-A01", "SUB-DC-B01"] | ["SUB-DC-A01", "SUB-DC-B01"] |
| PASS | DC-6 beta survivor unaffected by alpha mid-dispatch removals | 2 | 2 |
| PASS | N-1 outer event order | ["SUB-N-01", "SUB-N-02"] | ["SUB-N-01", "SUB-N-02"] |
| PASS | N-2 nested event delivered after outer drain, same subscription order | ["SUB-N-01", "SUB-N-02"] | ["SUB-N-01", "SUB-N-02"] |
| PASS | N-3 full receipt sequence is outer pair then nested pair | [["EM-N-OUT-01", "SUB-N-01"], ["EM-N-OUT-01", "SUB-N-02"], ["EM-NESTED-01", "SUB-N-01"], ["EM-NESTED-01", "SUB-N-02"]] | [["EM-N-OUT-01", "SUB-N-01"], ["EM-N-OUT-01", "SUB-N-02"], ["EM-NESTED-01", "SUB-N-01"], ["EM-NESTED-01", "SUB-N-02"]] |
| PASS | N-4 trigger listener invoked once per emission (no loop) | 2 | 2 |

汇总：39/39 通过。


---
本报告由 `incident-repro/reproduce_subscription_routing.rb` 依据当次运行的证据数据生成；表中只列订阅身份（`SUB-*` / 监听器身份）、范围、域与顺序。
