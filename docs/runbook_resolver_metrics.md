# 运行手册：DNS 查询失败率与传输尝试失败率

本手册说明后端如何用 `Dnsruby::ResolverMetrics` 把两类失败率放进**不同的指标**，
以及如何用离线验证确认当前 resolver 能为指标代码提供足够的关联。

## 1. 两个不同的指标

两套指标作用在两个不同的层级，不能合并成一个数字。

| 指标 | 计量对象 | 分子 | 分母 | 读取方法 |
| --- | --- | --- | --- | --- |
| DNS 查询失败率（logical query） | 一次完整的逻辑 DNS 请求（`Resolver#send_async` 准入到最终答复/错误） | 最终以错误收口的逻辑查询数 `queries_failed` | 准入的逻辑查询数 `queries_started` | `ResolverMetrics#query_failure_rate` |
| 传输尝试失败率（transport attempt） | 为一次逻辑查询实际派发的每个报文尝试，含重试和 UDP→TCP 回退 | 以错误收口的报文数 `attempts_failed` | 已派发的报文数 `attempts_started` | `ResolverMetrics#transport_attempt_failure_rate` |

一次逻辑查询可能产生多个传输尝试。因此“第一个报文超时、重试成功”会让
传输尝试失败率上升，却**不**让 DNS 查询失败率上升。两者必须分别上报，例如：

- `dns_query_failure_rate = queries_failed / queries_started`
- `dns_transport_attempt_failure_rate = attempts_failed / attempts_started`

报文尝试还有第三种终态 `:superseded`：逻辑查询已被另一个报文满足或被取消，
该报文永远不会产生自己的终态。它计入 `attempts_started`（留在失败率分母），
但既不是成功也不是失败，不会进入失败率分子。缓存命中的逻辑查询不派发任何报文，
因此贡献零个传输尝试。

NXDOMAIN 属于“收到了 DNS 答复”，记为逻辑查询**成功**（同时保留 rcode），
只有完全没有响应消息的收口才记为逻辑查询失败。注意 resolver 的公开 API 仍会随
NXDOMAIN 消息返回一个 `Dnsruby::NXDomain` 异常（见 `handle_validation_response`），
指标依据“消息是否存在”判定成败，因此该异常不把它计入查询失败率。

## 2. 关联模型：resolver 能否提供足够的关联

结论：**可以**。当前 resolver 在不改动任何公开返回值的前提下，已经携带了
指标所需的稳定关联键，离线验证（见第 5 节）对此做了自动核对。

- 逻辑请求身份：`ResolverRuby#send_async` 为每次准入分配唯一的
  `client_query_id`，并在整个生命周期内保持不变。
- 尝试身份：每次派发的报文元组是 `[sender, message, client_query_id, retry_count]`
  （见 `ResolverRuby#tick`）。selector 的 `QuerySettings` 也按同一个
  `client_query_id` 注册。
- 采集器在派发时用该报文元组的**对象身份**建立“报文 → 尝试序号”的映射
  （`ResolverMetrics` 内部的 `@attempt_index`，按 identity 比较），因此关联
  不依赖 `retry_count` 的值，也不会把并发的另一个请求误认成本请求的结果。
- 每个尝试的终态（`record_attempt_response` / `record_attempt_failure`）和
  逻辑查询的终态（`record_query_response` / `record_query_failure`）都带
  `client_query_id`，可在 `snapshot[:logical_queries]` 中按请求回放完整时间线，
  并在 `snapshot[:events]` 中得到有序事件流。

## 3. 接入方式（不影响成功路径的 API）

指标是**可选的旁路**。默认 `Resolver#metrics` 为 `nil`，此时不执行任何指标工作，
解析行为与返回值与之前完全一致。

```ruby
require 'dnsruby'

metrics = Dnsruby::ResolverMetrics.new
resolver = Dnsruby::Resolver.new(metrics: metrics)
# 也可以在构造后挂载：resolver.metrics = metrics

response = resolver.query('example.com') # 成功时仍按原 API 返回 Message
snapshot = metrics.snapshot
puts snapshot[:counters]
puts metrics.query_failure_rate
puts metrics.transport_attempt_failure_rate
```

采集器只观察，不修改消息、队列三元组、异常或 `send_message`/`query` 的返回值。
异常照常原样抛给调用方；指标代码在异常路径之外另行记录。

## 4. 自动核对的指标样例

下列样例与 `test/tc_resolver_metrics.rb` 中的断言一一对应，可作为对账基准。

### 样例 A：两项并发查询，其中一项重试一次后成功

- `alpha`：第一次报文超时，第二次（重试）成功。
- `beta`：第一次报文即成功。

期望计数器：

```text
queries_started: 2, queries_succeeded: 2, queries_failed: 0
attempts_started: 3, attempts_succeeded: 2, attempts_failed: 1, attempts_superseded: 0
query_failure_rate:            0.0   # 两个逻辑查询都成功
transport_attempt_failure_rate: 1/3  # 三个报文里有一个超时
```

`alpha` 的逐尝试动作与其逻辑身份对应：

```text
alpha -> [:failed(ResolvTimeout, retry 0), :succeeded(retry 1)]，最终 outcome=:succeeded
beta  -> [:succeeded(retry 0)]，最终 outcome=:succeeded
```

异常与返回值对应的动作：alpha 的失败动作是第 0 次尝试的报文超时，
最终返回值来自第 1 次尝试的成功答复；beta 的返回值就是它自己第 0 次尝试的答复。
beta 的记录中不出现任何来自 alpha 的失败。

### 样例 B：慢查询被总截止时间收口，并发快查询照常成功

- `slow`：首个报文超时，仍有一次重试未派发，逻辑查询的总 deadline 到期。
- `fast`：立即成功。

期望计数器：

```text
queries_started: 2, queries_succeeded: 1, queries_failed: 1
attempts_started: 2, attempts_succeeded: 1, attempts_failed: 1, attempts_superseded: 0
query_failure_rate:             1/2
transport_attempt_failure_rate: 1/2
query_failures_by_class:       { "Dnsruby::ResolvTimeout" => 1 }
transport_failures_by_class:   { "Dnsruby::ResolvTimeout" => 1 }
```

慢查询以 `Dnsruby::ResolvTimeout` 在逻辑层失败；快查询的成功答复不会被记成
慢查询的结果。两个失败率分属不同分母，失败类别也分别归集。

### 样例 C：竞争报文被取代（superseded）

两个服务器中一个不应答、另一个立即应答时，逻辑查询由应答服务器满足：

```text
attempts 终态：一个 :succeeded，一个 :superseded
attempts_failed: 0，transport_attempt_failure_rate: 0.0
```

被取代的报文没有在线路上失败，因此不抬高失败率。

## 5. 离线验证

验证完全离线、不绑定任何端口：测试用脚本化的 `PacketSender#send_async` 替换
真实网络，selector 注册、observer 回调和 `ResolverRuby` 编排仍走真实代码，
并用可控的单调时钟（`TransportClock` 桩）确定性地触发重试和总超时。

运行：

```sh
.feedback/bundle-env exec ruby -Ilib -Itest test/tc_resolver_metrics.rb
```

覆盖的核对点：

1. 并发两项查询 + 一项重试：每个尝试与最终答复都归属正确的 `client_query_id`，
   两个失败率分别正确（样例 A）。
2. 超时时序隔离：慢查询的超时/总截止不会把并发快查询的答复记成自己的结果，
   失败类别按指标族分开（样例 B）。
3. 成功路径 API 不变：无采集器时 `metrics.nil?`，有采集器时成功仍返回原
   `Message`，元组内容不被改写。
4. superseded 与 failed 严格区分，不混入传输失败率（样例 C）。
5. 缓存收口的逻辑查询不产生任何传输尝试，不影响传输尝试失败率。
6. NXDOMAIN 作为已送达答复，报文与逻辑查询都记成功，rcode 保留且两个失败率均为 0。

该文件已登记在 `test/ts_offline.rb`，随离线套件一起运行。
