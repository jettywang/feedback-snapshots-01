# RequestStore × Rails 中间件登记部署诊断

一套**可重跑、离线、只读观测**的部署诊断，用来回答两个问题：

1. 三种启动配置（默认自动登记 / 宿主显式调整 / 应用重载后重复登记）下，同一个
   `RequestStore::Middleware` 在 Rack 栈里出现零次、一次还是多次；**运行时调用顺序
   实际由哪一项登记的最终位置决定**。
2. 宿主的定制中间件（以及宿主错误页）**在哪一层可以读到当前请求的 RequestStore 状态**。

诊断直接加载仓库根目录检出的 `request_store` gem（`../lib`，与 gem 自带
`.feedback` 基线一样用 `-Ilib`），并使用**真实 Rails 8.1.4.1 + Rack 3.2.9**
构造栈、发请求（`Rack::Test`，进程内，不监听端口）。

## 一键复跑

```sh
./diagnostic/run.sh
```

- 离线：Rails 依赖的 gem 已复制到 `diagnostic/vendor/cache/`（来自本机 gem 缓存），
  由 `diagnostic/bundle-env` 安装到 `diagnostic/vendor/bundle/`；不需要网络。
- 依次运行 `auto`、`host_adjust`、`reload_duplicate` 三个方案；每个方案**恰好两个请求**：
  `GET /diag/ok`（正常）与 `GET /diag/fail`（控制器写标记后抛
  `Host::DeliberateFailure`，由 `config.exceptions_app = routes` 的宿主错误页
  `Host::ErrorsController#internal_error` 处理为 500）。
- 产物：
  - `reports/<scenario>.json`：机读证据（登记台账、最终栈、实例关联、运行时进入顺序、
    错误页读取、自动核对项）。
  - `reports/<scenario>.log`：人类可读的逐方案证据（即 `run_scenario.rb` 的控制台输出）。
  - `reports/DIAGNOSTIC_REPORT.md`：汇总的切换依据报告（每次运行重新生成）。
  - `reports/<scenario>.exit`：各方案退出码。

单方案运行：

```sh
./diagnostic/bundle-env exec ruby diagnostic/lib/diag/run_scenario.rb --scenario=auto
# 可选：auto | host_adjust | reload_duplicate
```

可选的 rackup 入口（需要本地端口绑定权限；沙箱可能禁止绑定）：

```sh
DIAG_SCENARIO=host_adjust ./diagnostic/bundle-env exec rackup -p 9292 diagnostic/config.ru
```

## 三个方案与预期证据

| 方案 | 登记构成 | 最终栈中 RS 位置（外层→内层） | 失败请求宿主错误页读到 |
|---|---|---|---|
| `auto` 默认自动登记 | 仅 `RequestStore::Railtie` 的 initializer 在 `ActionDispatch::RequestId` 后插入 1 条 | `RequestId`(5) → **RS(6, railtie)** → … → `ShowExceptions`(10) | `marker=failure-*`、`active=true`（读得到） |
| `host_adjust` 宿主显式调整 | Railtie 1 条（RequestId 后）+ 宿主 `config.middleware.use RequestStore::Middleware` 1 条（栈尾） | **RS(6, railtie)** → … → `ShowExceptions`(10) → … → **RS(21, host/boot)**（紧贴 Routes） | `marker=nil`、`active=false`（读不到） |
| `reload_duplicate` 重载后重复登记 | Railtie 1 条 + 宿主 boot 登记 1 条 + 重载阶段重放的宿主登记 1 条 | **RS(6, railtie)** → … → `ShowExceptions` → … → **RS(22, host/boot)** → **RS(23, host/reload)** | `marker=nil`、`active=false`（读不到；最内层 reload 条目最先 cleanup） |

关键机制（报告第二节有源码级核对）：

- `RequestStore::Railtie` 的插入条件是 `ActionDispatch.const_defined?(:RequestId)`；
  Rails 8.1 中为真，走 `insert_after ActionDispatch::RequestId`（`lib/request_store/railtie.rb:5`）。
- `config.middleware` 是 `MiddlewareStackProxy` 命令记录器；Rails Finisher 的
  `:build_middleware_stack` 在 `initialize!` 末尾把默认栈与 proxy 操作回放成真实
  `ActionDispatch::MiddlewareStack`。栈数组下标 0 是最外层，**数组顺序即运行时进入顺序**；
  Rails 不对同名中间件去重，同名类的多条目是独立实例。
- `RequestStore::Middleware` 在异常路径的 `ensure` 中立即 `end!; clear!`（把
  `Thread.current[:request_store]` 换成空哈希）。栈尾（`ShowExceptions` 内侧）的宿主
  RS 会在异常展开时先清理，随后 `ShowExceptions` 才调用宿主错误页 → 错误页读不到状态；
  Railtie 的 RS 在 `ShowExceptions` 外侧，错误页仍在其帧内 → 读得到。

## 来源归因与“探针不改业务栈”

- `lib/diag/trace.rb`：全局台账。记录每次 `config.middleware.*` 登记的方法、参数与
  **真实调用方回溯**（区分 `railtie/railtie_initializer`（`lib/request_store/railtie.rb`）、
  `host/host_boot`、`host/host_reload`），并把“登记记录 ↔ 栈条目（`ENTRY-n`）↔
  运行时 RS 实例 `object_id`”join 起来。因此即使两份栈打印同一个类名
  `RequestStore::Middleware`，报告也能说明每一次运行时调用来自哪项登记、处于哪个位置。
- `lib/diag/instrument.rb`：只做别名/包装观测——proxy 登记方法记录后原样 `super`；
  `MiddlewareStack#build_middleware`/`Middleware#build` 只建立关联；
  `RequestStore::Middleware#call` 与 `begin!/end!/clear!` 只记录后委托原实现。
  不新增、不删除、不重排任何栈条目。自动核对 `observation_probes_not_in_stack`
  断言栈中除宿主自己的 `Host::RequestStateReader`（被诊断对象之一的定制中间件）外
  没有任何 Diag/Instrument/Trace 成员。
- 每个方案在**独立子进程**中运行（`run.sh` 逐个调用 `run_scenario.rb`），台账与
  插桩互不污染；JSON 中的 `checks` 是机器可判定的断言，任一失败时 `run.sh` 退出码非 0。

## 目录

- `lib/diag/`：`trace.rb`（台账/归因）、`instrument.rb`（观测钩子）、`register.rb`
  （宿主登记 helper，走真实 proxy API）、`scenarios.rb`（三方案定义与预期）、
  `runner.rb`（启动真实 Rails、两请求取证、断言）、`printer.rb`（控制台证据）、
  `render_report.rb`（汇总 Markdown）、`run_scenario.rb`（单方案 CLI）、`boot_app.rb`。
- `lib/host/`：`diagnostic_app.rb`（真实 `Rails::Application` 子类）、
  `request_state_reader.rb`（定制中间件，固定在 `ShowExceptions` 外侧）、
  `controllers.rb`（正常端点、失败端点、宿主错误页 `ErrorsController`）。
- `config/routes.rb`：宿主路由与 `/500` 错误页入口（由 Rails RoutesReloader 正常加载）。
- `Gemfile` / `bundle-env`：离线 Bundler 环境（gem 缓存位于 `vendor/cache`）。
