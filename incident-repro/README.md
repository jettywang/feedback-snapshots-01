# 订阅接收者选择 · 最小复现与证据包

对应故障分析任务：运营在两条独立审计流中收到同一次旗标配置变动，需要确认
**全局订阅（API 级）** 与 **客户端订阅（Client / domain 级）** 各自如何选择接收者，
并覆盖以下三个条件：

1. 两个域共享同一个本地 provider 实例；
2. 只移除一个回调（其余订阅与另一审计流不受影响）；
3. 回调正在分发时移除回调（快照语义），并附带分发中嵌套重发的顺序证据。

## 运行

```sh
# 完整证据包（推荐，生成 incident-repro/evidence/REPORT.md）
ruby incident-repro/reproduce_subscription_routing.rb

# 两侧各跑一次同样的事件（各自独立证据目录）
ruby incident-repro/reproduce_subscription_routing.rb --side=global
ruby incident-repro/reproduce_subscription_routing.rb --side=client

# 或一键执行（含两个单侧运行 + 完整套件）
bash incident-repro/run.sh
```

脚本只依赖 Ruby 标准库与仓库内 `lib/` 的真实 SDK 代码；provider 为
`OpenFeature::SDK::Provider::InMemoryProvider`（本地 `EventEmitter`），
不访问网络、不读取或修改任何真实发布配置。所有断言通过时退出码为 0，
任一路由不变量失败时退出码为 1。

## 产物（`incident-repro/evidence/`）

- `REPORT.md` — 可在故障分析中引用的证据报告（仅含订阅身份、范围、域与顺序）。
- `subscription-map.json` — 订阅时映射：每条订阅的 `SUB-*` 身份、监听器身份、
  范围/域、桶内顺序、注册时刻桶顺序、provider 身份。
- `receipts.json` — 实际收件记录：收件序号、阶段、投递序、订阅/监听器身份、发射关联。
- `emissions.json` — 每次事件发射及发射前后各桶实时顺序快照。
- `mutations.json` — 移除/重发等分发期变更记录。
- `checks.json` — 全部不变量断言及通过状态。
- `evidence-bundle.json` — 以上内容的合并机器可读包。
- `run.log` / `console-all.log` — 控制台追踪。
- `side-global/`、`side-client/` — 两侧单独运行的同构证据包。

## 路由结论速查

- 全局处理器：`Configuration#run_handlers_for_provider` 先触发全局 `EventDispatcher`
  桶，全部事件类型匹配的回调按注册顺序执行，不做 provider/域过滤
  （`lib/open_feature/sdk/configuration.rb:406`、`lib/open_feature/sdk/event_dispatcher.rb:47`）。
- 客户端处理器：按 `client.metadata.domain` 解析 provider，仅当与发事件 provider
  `equal?` 同一对象时投递（`lib/open_feature/sdk/configuration.rb:411`）。
- 同一非 domain-scoped provider 可绑定多个域；一次发射命中所有匹配域的客户端桶。
- 分发遍历的是快照：分发中移除不影响当前轮，下一轮生效
  （`lib/open_feature/sdk/event_dispatcher.rb:50`、`lib/open_feature/sdk/configuration.rb:411`）。
- 同 provider 分发中的嵌套事件按线程内队列延后到当前分发之后按序投递
  （`lib/open_feature/sdk/configuration.rb:294`）。
