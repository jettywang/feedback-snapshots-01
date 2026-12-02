# RequestStore × Rails 中间件登记部署诊断报告

- 生成时间：2026-12-02T17:42:44Z
- 运行环境：Ruby 4.0.7（arm64-darwin25）、Rails 8.1.4.1、Rack 3.2.9、RequestStore 1.7.0（直接加载仓库 `lib/` 检出）
- 复跑命令：`diagnostic/run.sh`（离线，使用 `diagnostic/vendor/cache` 与 `diagnostic/bundle-env`）
- 证据文件：`diagnostic/reports/<scenario>.json`（机读）、`diagnostic/reports/<scenario>.log`（逐方案控制台）

## 一、切换依据速览

| 启动方案 | RS 条目数 | 各次登记来源 | 失败请求运行时进入顺序（栈位置:来源） | 宿主错误页实际读取 | 核对 |
|---|---|---|---|---|---|
| 方案一 · 默认自动登记 | 1 | railtie | pos6:railtie | marker=failure-dcf1f8, active=true（读得到） | 全部 PASS |
| 方案二 · 宿主显式调整 | 2 | railtie、host g1 | pos6:railtie → pos21:host/g1 | marker=nil, active=false（读不到） | 全部 PASS |
| 方案三 · 重载后重复登记 | 3 | railtie、host g1、host g2 | pos6:railtie → pos22:host/g1 → pos23:host/g2 | marker=nil, active=false（读不到） | 全部 PASS |

三个方案每个都只发两个请求：`GET /diag/ok`（正常）与 `GET /diag/fail`（控制器写标记后抛 `Host::DeliberateFailure`，由 `config.exceptions_app = routes` 的宿主错误页 `Host::ErrorsController#internal_error` 处理为 500）。

## 二、核对到的 Rails / RequestStore 机制

1. **Railtie 插入条件**：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261203-0000/jobs/58330/workspace/lib/request_store/railtie.rb` 的 initializer `request_store.insert_middleware` 中，条件为 `ActionDispatch.const_defined?(:RequestId)`；本环境 `=true`，故执行 **insert_after ActionDispatch::RequestId**（否则回退 `insert_after Rack::MethodOverride`）。Railtie 已注册进 `Rails::Railtie.subclasses`：true；并注册了 `ActiveSupport::Reloader.to_complete { RequestStore.clear! }`（`respond_to?(:to_complete)=true`）。
2. **Rails 构造 Rack 栈的过程**（Rails 8.1.4.1 源码核对）：`config.middleware` 是 `Rails::Configuration::MiddlewareStackProxy` 命令记录器——宿主 `config` 块与 Railtie initializer 对 `use/insert_before/insert_after/...` 的调用只记录为操作；Finisher 的 `:build_middleware_stack` initializer 在 `initialize!` 末尾调用 `app`，`Rails::Engine#app` 用 `Rails::Application::DefaultMiddlewareStack` 先建默认栈（含 `ActionDispatch::RequestId`、`ActionDispatch::ShowExceptions` 等固定顺序），再把 proxy 操作按记录顺序 `merge_into` 回放为真实 `ActionDispatch::MiddlewareStack` 条目，最后 `build(endpoint)` 反向 inject 成 Rack 链。
3. **顺序语义**：`MiddlewareStack` 数组下标 0 是最外层；`insert_after(target)` 在回放时按类名解析目标当前下标并插入其后；`build` 以 `middlewares.freeze.reverse.inject(app) { |a,e| e.build(a) }` 构造，故**数组顺序就是运行时进入顺序**。Rails 不对同名中间件去重（`delete` 才按类名 `reject!` 全部删除），所以同一类名可在一份栈中出现多条、各自是独立实例。
4. **来源区分方法**：诊断在 proxy 方法上装只记录的回溯钩子（捕获真实调用方文件:行），在 `MiddlewareStack#build_middleware`/`Middleware#build` 上建立“登记记录 ↔ 栈条目 ↔ 运行时实例 object_id”的台账连接；再对仓库真实的 `RequestStore::Middleware#call` 做别名观测（原样委托、不改返回值）。栈中除宿主自己的 `Host::RequestStateReader` 外没有任何诊断探针成员（自动核对 `observation_probes_not_in_stack`），业务栈不被改动。
5. **状态生命周期**：`RequestStore::Middleware#call` 先 `begin!`，内层正常返回时把 `clear!` 放进 `Rack::BodyProxy` 收尾；若 `@app.call` 抛错，其 `ensure` 立即 `end!; clear!`（`clear!` 把 `Thread.current[:request_store]` 替换为空哈希）。`ActionDispatch::ShowExceptions` 捕获异常后把 `PATH_INFO` 改写为 `/500` 并调用 `config.exceptions_app`（本诊断=宿主路由→`ErrorsController`），该调用发生在 ShowExceptions 自身的栈层位置。

## 三、分方案证据

### 方案一 · 默认自动登记

> 启动配置：宿主不登记 RequestStore；RequestStore::Railtie 的 initializer `request_store.insert_middleware` 按插入条件自动插入。

#### 登记台账（不同阶段的登记均可区分）

| 台账 | 阶段/来源 | 登记调用 | 调用点（客观回溯） |
|---|---|---|---|
| REG-001 | `host/host_boot gen=1` | `insert_before(AD::ShowExceptions, Host::RequestStateReader)` | `register.rb:24` |
| REG-002 | `railtie/railtie_initializer` | `insert_after(AD::RequestId, RequestStore::Middleware)` | `railtie.rb:5` |

#### 最终生效的登记位置（外层 → 内层）

| # | 中间件（栈中类名） | 登记来源（同名条目归因） |
|---|---|---|
| 1 | `Rack::Sendfile` | Rails 默认栈 |
| 2 | `ActionDispatch::Executor` | Rails 默认栈 |
| 3 | `Rack::Runtime` | Rails 默认栈 |
| 4 | `Rack::MethodOverride` | Rails 默认栈 |
| 5 | `ActionDispatch::RequestId` | Rails 默认栈 |
| 6 | **`RequestStore::Middleware`** | `railtie/railtie_initializer` (REG-002, insert_after RequestId) |
| 7 | `ActionDispatch::RemoteIp` | Rails 默认栈 |
| 8 | `Rails::Rack::Logger` | Rails 默认栈 |
| 9 | `Host::RequestStateReader` | 宿主定制中间件（固定层：`insert_before ActionDispatch::ShowExceptions`） |
| 10 | `ActionDispatch::ShowExceptions` | Rails 默认栈 |
| 11 | `ActionDispatch::DebugExceptions` | Rails 默认栈 |
| 12 | `ActionDispatch::Callbacks` | Rails 默认栈 |
| 13 | `ActionDispatch::Cookies` | Rails 默认栈 |
| 14 | `ActionDispatch::Session::CookieStore` | Rails 默认栈 |
| 15 | `ActionDispatch::Flash` | Rails 默认栈 |
| 16 | `ActionDispatch::ContentSecurityPolicy::Middleware` | Rails 默认栈 |
| 17 | `Rack::Head` | Rails 默认栈 |
| 18 | `Rack::ConditionalGet` | Rails 默认栈 |
| 19 | `Rack::ETag` | Rails 默认栈 |
| 20 | `Rack::TempfileReaper` | Rails 默认栈 |

##### 请求：normal `/diag/ok` → HTTP 200（656.26ms）

响应体（节选）：
```text
DIAG normal request handled by Host::DiagController#ok
marker=normal-b26b81
request_store_active=true
store_keys=[:diag_kind, :diag_marker]
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2448` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=true，marker="normal-b26b81" |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=true`，`RequestStore[:diag_marker]="normal-b26b81"`

##### 请求：failure `/diag/fail` → HTTP 500（0.97ms）

响应体（节选）：
```text
HOST ERROR PAGE handled by Host::ErrorsController#internal_error
status=500
exception=Host::DeliberateFailure: diagnostic deliberate failure from DiagController#fail (marker=failure-dcf1f8)
original_path=/diag/fail
request_store_active=true
request_store[:diag_marker]="failure-dcf1f8"
request_store_source=1.7.0
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2448` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=true，marker="failure-dcf1f8" |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=true`，`RequestStore[:diag_marker]="failure-dcf1f8"`

**宿主错误页 `Host::ErrorsController#internal_error` 实际读取结果：**
- 异常：`Host::DeliberateFailure`（原始路径 `/diag/fail`）
- `RequestStore.active? = true`
- `RequestStore[:diag_marker] = "failure-dcf1f8"`
- 判定：错误页位于仍包裹本次分发的 RequestStore 帧内，**可以读到**控制器写入的请求状态 ✅

#### 自动核对

| 自动核对项 | 结果 | 细节 |
|---|---|---|
| `railtie_insertion_condition_matches` | PASS |  |
| `railtie_entry_present_once` | PASS | railtie RS entries=1 |
| `rs_entry_count_matches_scenario` | PASS | entries=1 expected=1 |
| `host_registration_count_matches` | PASS | host RS entries=0 expected=0 |
| `every_rs_call_maps_to_source` | PASS |  |
| `runtime_entry_order_follows_stack_positions` | PASS |  |
| `observation_probes_not_in_stack` | PASS | diag-named stack members=[]; host reader count=1 |
| `normal_request_served_200` | PASS | status=200 |
| `failure_request_served_by_host_error_page_500` | PASS | status=500 error_page=true |
| `error_page_read_matches_scenario_expectation` | PASS | marker="failure-dcf1f8" active=true |

**切换依据**：栈中只有 Railtie 在 ActionDispatch::RequestId 之后插入的一条 RequestStore::Middleware，且它位于 ActionDispatch::ShowExceptions 外侧；失败时 ShowExceptions 调用宿主错误页仍处于该 RS 帧内，控制器写入的标记可读。

### 方案二 · 宿主显式调整

> 启动配置：宿主按 README 的手动方式 `config.middleware.use RequestStore::Middleware` 把自己的登记放在栈尾（紧贴 Routes 端点）；Railtie 仍在 RequestId 之后自动插入一条。同类名两条、来源不同、位置不同。

#### 登记台账（不同阶段的登记均可区分）

| 台账 | 阶段/来源 | 登记调用 | 调用点（客观回溯） |
|---|---|---|---|
| REG-001 | `host/host_boot gen=1` | `insert_before(AD::ShowExceptions, Host::RequestStateReader)` | `register.rb:24` |
| REG-002 | `host/host_boot gen=1` | `use(RequestStore::Middleware)` | `register.rb:18` |
| REG-003 | `railtie/railtie_initializer` | `insert_after(AD::RequestId, RequestStore::Middleware)` | `railtie.rb:5` |

#### 最终生效的登记位置（外层 → 内层）

| # | 中间件（栈中类名） | 登记来源（同名条目归因） |
|---|---|---|
| 1 | `Rack::Sendfile` | Rails 默认栈 |
| 2 | `ActionDispatch::Executor` | Rails 默认栈 |
| 3 | `Rack::Runtime` | Rails 默认栈 |
| 4 | `Rack::MethodOverride` | Rails 默认栈 |
| 5 | `ActionDispatch::RequestId` | Rails 默认栈 |
| 6 | **`RequestStore::Middleware`** | `railtie/railtie_initializer` (REG-003, insert_after RequestId) |
| 7 | `ActionDispatch::RemoteIp` | Rails 默认栈 |
| 8 | `Rails::Rack::Logger` | Rails 默认栈 |
| 9 | `Host::RequestStateReader` | 宿主定制中间件（固定层：`insert_before ActionDispatch::ShowExceptions`） |
| 10 | `ActionDispatch::ShowExceptions` | Rails 默认栈 |
| 11 | `ActionDispatch::DebugExceptions` | Rails 默认栈 |
| 12 | `ActionDispatch::Callbacks` | Rails 默认栈 |
| 13 | `ActionDispatch::Cookies` | Rails 默认栈 |
| 14 | `ActionDispatch::Session::CookieStore` | Rails 默认栈 |
| 15 | `ActionDispatch::Flash` | Rails 默认栈 |
| 16 | `ActionDispatch::ContentSecurityPolicy::Middleware` | Rails 默认栈 |
| 17 | `Rack::Head` | Rails 默认栈 |
| 18 | `Rack::ConditionalGet` | Rails 默认栈 |
| 19 | `Rack::ETag` | Rails 默认栈 |
| 20 | `Rack::TempfileReaper` | Rails 默认栈 |
| 21 | **`RequestStore::Middleware`** | `host/host_boot/g1` (REG-002, use Middleware) |

##### 请求：normal `/diag/ok` → HTTP 200（69.35ms）

响应体（节选）：
```text
DIAG normal request handled by Host::DiagController#ok
marker=normal-010763
request_store_active=true
store_keys=[:diag_kind, :diag_marker]
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2464` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=false，marker=nil |
| #2 | 21 | `2352` | `host/host_boot/g1` | returned | active=true，marker=nil | call 返回（BodyProxy 关闭前）：active=true，marker="normal-010763" |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=false`，`RequestStore[:diag_marker]=nil`

##### 请求：failure `/diag/fail` → HTTP 500（0.9ms）

响应体（节选）：
```text
HOST ERROR PAGE handled by Host::ErrorsController#internal_error
status=500
exception=Host::DeliberateFailure: diagnostic deliberate failure from DiagController#fail (marker=failure-459227)
original_path=/diag/fail
request_store_active=false
request_store[:diag_marker]=nil
request_store_source=1.7.0
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2464` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=false，marker=nil |
| #2 | 21 | `2352` | `host/host_boot/g1` | raised (Host::DeliberateFailure) | active=true，marker=nil | 原中间件 ensure 已 cleanup：active=false，marker=nil |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=false`，`RequestStore[:diag_marker]=nil`

**宿主错误页 `Host::ErrorsController#internal_error` 实际读取结果：**
- 异常：`Host::DeliberateFailure`（原始路径 `/diag/fail`）
- `RequestStore.active? = false`
- `RequestStore[:diag_marker] = nil`
- 判定：错误页进入前，内侧 RequestStore 已在异常展开时 cleanup，**读不到**控制器状态（空哈希/active=false）❌

#### 自动核对

| 自动核对项 | 结果 | 细节 |
|---|---|---|
| `railtie_insertion_condition_matches` | PASS |  |
| `railtie_entry_present_once` | PASS | railtie RS entries=1 |
| `rs_entry_count_matches_scenario` | PASS | entries=2 expected=2 |
| `host_registration_count_matches` | PASS | host RS entries=1 expected=1 |
| `every_rs_call_maps_to_source` | PASS |  |
| `runtime_entry_order_follows_stack_positions` | PASS |  |
| `observation_probes_not_in_stack` | PASS | diag-named stack members=[]; host reader count=1 |
| `normal_request_served_200` | PASS | status=200 |
| `failure_request_served_by_host_error_page_500` | PASS | status=500 error_page=true |
| `error_page_read_matches_scenario_expectation` | PASS | marker=nil active=false |

**切换依据**：运行时先进入 Railtie 那条（RequestId 后、ShowExceptions 前），最后进入宿主 tail 那条（ShowExceptions 内侧、紧贴端点）。失败展开时，最内层宿主 RS 的 ensure 先执行 end!/clear!，把当前线程 store 换成空哈希；随后 ShowExceptions 才调用宿主错误页，因此错误页读到 marker=nil、active=false。决定失败请求状态可读性的是宿主这条最内层登记的位置，而不是 Railtie 的外层登记。

### 方案三 · 重载后重复登记

> 启动配置：复现“应用重载后宿主登记阶段被再次执行”的部署状态：栈计划中同时保留 boot 阶段的宿主 `config.middleware.use RequestStore::Middleware`（generation=1）与 reload 阶段重放的同名登记 （generation=2，回溯点同为宿主登记 helper 但阶段标签为 host_reload），Railtie 的自动插入照常发生；Rails 仍通过自己的 initialize!/Finisher 栈构造路径生成最终栈。启动后额外执行一次真实 `app.reloader.reload!` 周期以核对重载回调（含 RequestStore Railtie 注册的 to_complete 清理）。
>
> 重载阶段执行了真实 `ActiveSupport::Reloader.reload!` 周期；重载期间观测到 RequestStore `clear!` 回调 1 次（即 Railtie 注册的 `to_complete` 清理钩子）。

#### 登记台账（不同阶段的登记均可区分）

| 台账 | 阶段/来源 | 登记调用 | 调用点（客观回溯） |
|---|---|---|---|
| REG-001 | `host/host_boot gen=1` | `insert_before(AD::ShowExceptions, Host::RequestStateReader)` | `register.rb:24` |
| REG-002 | `host/host_boot gen=1` | `use(RequestStore::Middleware)` | `register.rb:18` |
| REG-003 | `host/host_reload gen=2` | `use(RequestStore::Middleware)` | `register.rb:18` |
| REG-004 | `railtie/railtie_initializer` | `insert_after(AD::RequestId, RequestStore::Middleware)` | `railtie.rb:5` |

#### 最终生效的登记位置（外层 → 内层）

| # | 中间件（栈中类名） | 登记来源（同名条目归因） |
|---|---|---|
| 1 | `Rack::Sendfile` | Rails 默认栈 |
| 2 | `ActionDispatch::Executor` | Rails 默认栈 |
| 3 | `Rack::Runtime` | Rails 默认栈 |
| 4 | `Rack::MethodOverride` | Rails 默认栈 |
| 5 | `ActionDispatch::RequestId` | Rails 默认栈 |
| 6 | **`RequestStore::Middleware`** | `railtie/railtie_initializer` (REG-004, insert_after RequestId) |
| 7 | `ActionDispatch::RemoteIp` | Rails 默认栈 |
| 8 | `Rails::Rack::Logger` | Rails 默认栈 |
| 9 | `Host::RequestStateReader` | 宿主定制中间件（固定层：`insert_before ActionDispatch::ShowExceptions`） |
| 10 | `ActionDispatch::ShowExceptions` | Rails 默认栈 |
| 11 | `ActionDispatch::DebugExceptions` | Rails 默认栈 |
| 12 | `ActionDispatch::Reloader` | Rails 默认栈 |
| 13 | `ActionDispatch::Callbacks` | Rails 默认栈 |
| 14 | `ActionDispatch::Cookies` | Rails 默认栈 |
| 15 | `ActionDispatch::Session::CookieStore` | Rails 默认栈 |
| 16 | `ActionDispatch::Flash` | Rails 默认栈 |
| 17 | `ActionDispatch::ContentSecurityPolicy::Middleware` | Rails 默认栈 |
| 18 | `Rack::Head` | Rails 默认栈 |
| 19 | `Rack::ConditionalGet` | Rails 默认栈 |
| 20 | `Rack::ETag` | Rails 默认栈 |
| 21 | `Rack::TempfileReaper` | Rails 默认栈 |
| 22 | **`RequestStore::Middleware`** | `host/host_boot/g1` (REG-002, use Middleware) |
| 23 | **`RequestStore::Middleware`** | `host/host_reload/g2` (REG-003, use Middleware) |

##### 请求：normal `/diag/ok` → HTTP 200（80.5ms）

响应体（节选）：
```text
DIAG normal request handled by Host::DiagController#ok
marker=normal-397ea5
request_store_active=true
store_keys=[:diag_kind, :diag_marker]
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2496` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=false，marker=nil |
| #2 | 22 | `2376` | `host/host_boot/g1` | returned | active=true，marker=nil | call 返回（BodyProxy 关闭前）：active=true，marker="normal-397ea5" |
| #3 | 23 | `2368` | `host/host_reload/g2` | returned | active=true，marker=nil | call 返回（BodyProxy 关闭前）：active=true，marker="normal-397ea5" |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=false`，`RequestStore[:diag_marker]=nil`

##### 请求：failure `/diag/fail` → HTTP 500（1.13ms）

响应体（节选）：
```text
HOST ERROR PAGE handled by Host::ErrorsController#internal_error
status=500
exception=Host::DeliberateFailure: diagnostic deliberate failure from DiagController#fail (marker=failure-0fa475)
original_path=/diag/fail
request_store_active=false
request_store[:diag_marker]=nil
request_store_source=1.7.0
```

RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）：

| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |
|---|---|---|---|---|---|---|
| #1 | 6 | `2496` | `railtie/railtie_initializer` | returned | active=false，marker=nil | call 返回（BodyProxy 关闭前）：active=false，marker=nil |
| #2 | 22 | `2376` | `host/host_boot/g1` | raised (Host::DeliberateFailure) | active=true，marker=nil | 原中间件 ensure 已 cleanup：active=false，marker=nil |
| #3 | 23 | `2368` | `host/host_reload/g2` | raised (Host::DeliberateFailure) | active=true，marker=nil | 原中间件 ensure 已 cleanup：active=false，marker=nil |

定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到：
- `enter`：`RequestStore.active?=true`，`RequestStore[:diag_marker]=nil`
- `exit`：`RequestStore.active?=false`，`RequestStore[:diag_marker]=nil`

**宿主错误页 `Host::ErrorsController#internal_error` 实际读取结果：**
- 异常：`Host::DeliberateFailure`（原始路径 `/diag/fail`）
- `RequestStore.active? = false`
- `RequestStore[:diag_marker] = nil`
- 判定：错误页进入前，内侧 RequestStore 已在异常展开时 cleanup，**读不到**控制器状态（空哈希/active=false）❌

#### 自动核对

| 自动核对项 | 结果 | 细节 |
|---|---|---|
| `railtie_insertion_condition_matches` | PASS |  |
| `railtie_entry_present_once` | PASS | railtie RS entries=1 |
| `rs_entry_count_matches_scenario` | PASS | entries=3 expected=3 |
| `host_registration_count_matches` | PASS | host RS entries=2 expected=2 |
| `every_rs_call_maps_to_source` | PASS |  |
| `runtime_entry_order_follows_stack_positions` | PASS |  |
| `observation_probes_not_in_stack` | PASS | diag-named stack members=[]; host reader count=1 |
| `normal_request_served_200` | PASS | status=200 |
| `failure_request_served_by_host_error_page_500` | PASS | status=500 error_page=true |
| `error_page_read_matches_scenario_expectation` | PASS | marker=nil active=false |

**切换依据**：最终三条同名 RS：railtie@boot（RequestId 后）、host@boot（tail）、host@reload（tail 最末、最贴近端点）。每次请求三条都进入，来源可由 instance→entry→registration 台账逐一对应；失败时最内层 reload 登记最先 cleanup，错误页同样读到空状态。重载重放登记使同一类名在一份栈里出现多次，诊断按登记阶段与调用实例区分每次调用的来源。

## 四、结论：顺序由哪项登记决定、定制中间件在哪一层能读状态

- **调用顺序的实际决定者**：不是“类名”也不是登记的先后名义，而是“proxy 操作在默认栈上回放后形成的最终条目位置”。Railtie 的 `insert_after ActionDispatch::RequestId` 把它固定在 RequestId 之后（ShowExceptions 之外）；宿主的 `use` 把条目放到栈尾（ShowExceptions 之内、紧贴 Routes 端点）。当两项登记共存时，两条 `RequestStore::Middleware` 都会按各自位置进入——运行时台账用实例 object_id 把每次调用回溯到具体登记（`railtie@boot` / `host@boot` / `host@reload`），即使打印出的类名完全相同。
- **宿主登记保留其位置**：诊断不移动、不去重任何条目；宿主声明 `use`（栈尾）或 `insert_before ShowExceptions`（错误处理器外侧）都会在最终栈表与运行时顺序中原样呈现。
- **定制中间件可读状态的层**：任何位于某个 RequestStore 条目**内侧**的中间件，在该 RS `begin!` 之后即可看到 `active?=true`；控制器写入的 `RequestStore.store[:diag_marker]` 在调用返回路上对内层/同线程中间件可见。`Host::RequestStateReader` 固定在 ShowExceptions 外侧：正常请求的 exit 能读到控制器标记；失败请求时，若 ShowExceptions 内侧（栈尾）存在宿主自己的 RS，其异常展开 `ensure` 会先清空 store，reader 的 exit 与随后的宿主错误页都只能读到空状态。
- **错误页读取的切换条件**：方案一（仅 Railtie，RS 在 RequestId 后、ShowExceptions 外）错误页读到 `failure-*` 且 `active=true`；方案二（宿主栈尾 `use` 与 Railtie 共存）与方案三（重载再增一条栈尾登记）中，最内层宿主 RS 在异常展开时先 cleanup，错误页读到 `marker=nil, active=false`。因此部署切换时，若希望宿主错误页（以及 ShowExceptions 内侧各层）读到请求状态，RequestStore 登记必须位于 `ActionDispatch::ShowExceptions` 外侧（Railtie 默认位置即满足），或避免在 ShowExceptions 内侧再放会在异常路径 cleanup 的重复 RS。
- **重复登记的处置提示**：同一进程/栈内多条同名 RS 不会被 Rails 合并；每条都有独立 `begin!/clear!` 生命周期，内层条目的 cleanup 会替换共享线程哈希，影响外层帧与错误页。重载/重放登记后应通过本诊断的台账确认条目数与来源，必要时在宿主侧去掉重复的显式登记或改用单一登记来源。

## 五、复跑与产物

```sh
# 一键复跑三个方案（离线；首次会用 diagnostic/vendor/cache 安装到 diagnostic/vendor/bundle）
./diagnostic/run.sh

# 只跑单个方案并查看控制台证据
./diagnostic/bundle-env exec ruby diagnostic/lib/diag/run_scenario.rb --scenario=host_adjust
```

- `diagnostic/run.sh`：依次运行 `auto` / `host_adjust` / `reload_duplicate`，生成 JSON、日志与本报告。
- `diagnostic/lib/diag/`：台账与探针（`trace.rb`、`instrument.rb`）、宿主应用（`lib/host/`）、运行器与报告渲染器。
- `diagnostic/config/routes.rb`：宿主路由与错误页入口；`diagnostic/config.ru`：可选 rackup 入口。
