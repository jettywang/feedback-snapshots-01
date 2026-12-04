# 隔离 SDK 实例安全控制 · 核对入口与演练交接

面向维护者的小型核对工具，用于确认新一组安全控制确实运行在**独立的 OpenFeature 实例**上，
而不是接到后台早已存在的全局 `OpenFeature::SDK` 单例。

- 核对内核：`lib/open_feature/sdk/instance_audit.rb`（零运行时依赖，仅用 SDK 自身 API + stdlib）
- 可执行入口：`examples/isolated_instance_audit.rb`
- 自动化测试：`spec/open_feature/sdk/instance_audit_spec.rb`
- 本次演练生成的交接材料：`tmp/isolated-instance-audit/handover.md`（运行 `drill` 后重新生成）

## 为什么不能只看名字

全局实例与隔离实例允许使用**相同的 provider 名和配置名**（本演练两套对象都叫
`security-controls-provider` / `security-control-config`，钩子标签都叫
`security-release-hook`）。同名时，误连的客户端输出“看起来合理”：

- 全局实例的 `security_enforcement = false`（旧后台配置，安全控制未生效）；
- 隔离实例的 `security_enforcement = true`（新安全控制）；
- 误连客户端拿到的是全局 provider 的值，且它在全局实例上完全健康、钩子也正常运行。

因此核对以**对象身份**为准：`API` → `Configuration` → 实际解析到的 `Provider` → 实际运行的
`Hook` 的 `object_id` 令牌，外加每次演练生成并落盘的 `instance_uuid`。名称只用于碰撞对照，
不能作为接线正确的依据。

## 三个子命令

```sh
# 1) 完整演练：两套同名本地对象 → 正确接线核对 → 故意误连 → 关闭原隔离实例 →
#    磁盘证据复读 → 全局续跑 → 重建隔离实例 → 生成交接材料。
ruby examples/isolated_instance_audit.rb drill

# 自定义证据目录与探针 key（测试/多次演练时使用）
ruby examples/isolated_instance_audit.rb drill --dir tmp/my-audit --probe-key user-42

# 2) 只读查看历史证据。可在 drill 进程退出后、甚至另开终端运行；
#    它只读取磁盘上的 handover.json / ledger.jsonl，不依赖任何存活 SDK 实例。
ruby examples/isolated_instance_audit.rb report
ruby examples/isolated_instance_audit.rb report --dir tmp/isolated-instance-audit --json

# 3) 核对入口自检：在一个最小的正确接线隔离实例上跑三项核对并打印 JSON 判定。
ruby examples/isolated_instance_audit.rb check
```

`drill` 内置 13 条验收断言，全部通过时退出码为 `0` 并打印 `DRILL RESULT: PASS`；
任一断言失败退出码为 `1`，可直接接入 CI 或发布前检查。

## 核对的三个维度

`OpenFeature::SDK::InstanceAudit::Checker.verify` 对一个实际下发的 client 与接线时保存的
`InstanceIdentity` 做如下检查，返回 JSON 友好的判定哈希（`ok` / `checks` / `probes` /
`hook_trace`），不抛异常：

1. **指定实例的 provider**
   - `configuration_binding`：client 持有的 `Configuration` 与期望 `API#configuration` 是同一对象；
   - `provider_object_identity`：评估路径实际解析的 provider（`Client#resolve_provider`）与期望
     provider 是同一对象；
   - `provider_name_matches`：仅记录名称是否相同（同名碰撞时此项也会通过，不能单独作为证据）；
   - `provider_state_ready`：client 报告的 provider 状态为 `READY`。
2. **上下文传播**：用带 `targeting_key` 的调用上下文评估探针 flag
   `audit_identity_probe`（本地 provider 回显 `context.targeting_key`），并覆盖
   API 上下文、`ThreadLocalTransactionContextPropagator` 事务上下文与调用上下文三层合并；
   `RecordingHook` 在 `before` 中记录钩子内看到的最终 `targeting_key`，证明上下文也传播进了钩子。
3. **发布钩子**：
   - 评估钩子 `RecordingHook` 记录 `before/after/error/finally` 每个阶段、钩子对象令牌、
     所属实例 UUID、flag 与上下文中的 targeting key；核对期望钩子对象确实为本批评估运行；
   - `PublishRecorder` 注册 `PROVIDER_READY` 与 `PROVIDER_CONFIGURATION_CHANGED` 处理器，
     记录发布事件、变更的 flag 键与所属实例；演练中通过 `AuditProvider#publish!`
     （`InMemoryProvider#add_flag`）发出真实配置发布事件。

## 维护者在真实部署中的接入方式

接线时为隔离实例保存身份句柄（不要只保存名字）：

```ruby
require "open_feature/sdk/isolated"
require "open_feature/sdk/instance_audit"

security_api = OpenFeature::SDK::Isolated.create_api
security_provider = YourSecurityProvider.new # metadata.name 可以与全局 provider 相同
security_api.set_provider_and_wait(security_provider)

identity = OpenFeature::SDK::InstanceIdentity.new(
  role: "security-controls",
  config_name: "security-control-config", # 接线配置的逻辑名，可与全局同名
  api: security_api,
  provider: security_provider,
  scope_prefix: "security")

security_client = security_api.build_client(domain: "security-controls")
# 把 identity 与 security_client 一起交给启动核对/发布前检查
```

核对（可包成 rake 任务、健康检查或发布门禁）：

```ruby
report = OpenFeature::SDK::InstanceAudit::Checker.verify(
  client: security_client,
  expected: identity,
  hook: security_hook, # 可选：传入注册在该 API 上的 RecordingHook
  probes: [
    { flag: "security_enforcement", type: :boolean, default: false,
      context: OpenFeature::SDK::EvaluationContext.new(targeting_key: "audit-probe"),
      expect: true }
  ])

abort "security SDK wiring mismatch: #{report[:checks].reject { |c| c[:ok] }.inspect}" unless report[:ok]
```

注意：业务代码里创建安全客户端必须使用 `security_api.build_client`；一旦误用
`OpenFeature::SDK.build_client`（全局单例的委托），核对入口会在
`configuration_binding` / `provider_object_identity` 两项上明确失败——这正是演练中
`03-deliberate-wrong-client` 阶段复现的事故。

## 演练脚本的五个阶段与实测对照

| 阶段 | 做法 | 关键实测结果 |
| --- | --- | --- |
| `01-setup` | 全局单例与 `Isolated.create_api` 各建一套同名 provider/配置/钩子，注册并各发布一次 `security_rollout` | 名称全等；`api/cfg/prov/hook` 令牌与 UUID 全部不同 |
| `02-correct-wiring` | 两个 client 分别从各自 API 构建并核对 | 全局 `security_enforcement=false`、`scope=global:<key>`；隔离 v1 `=true`、`scope=isolated-v1:<key>`；两个钩子各跑 5 次评估的 `before/after/finally` |
| `03-deliberate-wrong-client` | 故意用 `OpenFeature::SDK.build_client` 构建“安全客户端” | 核对期望隔离实例时 `configuration_binding`（`cfg-70` vs `cfg-78`）与 `provider_object_identity`（`prov-88` vs `prov-98`）失败；实测开关取到全局值 `false`；期望的隔离钩子 0 条新记录；同一 client 对全局属主自检 PASS |
| `04-shutdown-isolated-v1` | `isolated_v1.api.shutdown` 后用旧 client 再评估，并从磁盘复读证据 | 旧 client 状态 `NOT_READY`，回落 `No-op Provider`，开关返回调用默认值 `false`（reason `DEFAULT`）；provider `shutdown` 计数 1；账本事件、v1 UUID、15 条钩子阶段记录均可从磁盘读出；全局实例核对仍 PASS，且收到关闭后的 `global_heartbeat` 发布事件 |
| `05-rebuild-isolated` | 新建第二个隔离 API + 同名 provider/钩子并重新核对 | v2 全部令牌/UUID 与 v1 不同；v2 钩子 15 条记录全部属于新钩子对象，继承 v1 条目 0；`security_enforcement=true`、`release_notes=security-control-live-v2-rebuilt` |

上表中的对象令牌为示例运行形态；每次 `drill` 运行都会生成新的 UUID 与 `object_id`
令牌，**当次运行的权威证据以 `tmp/isolated-instance-audit/handover.json` 为准**。

## 证据文件说明（`tmp/isolated-instance-audit/`）

- `ledger.jsonl`：追加式事件账本（drill 开始、每次核对结果、钩子每个阶段、发布事件、
  误连证据、关闭、复读、重建、13 条断言、交接写入）。立即 flush，关闭实例不影响已写内容。
- `handover.md` / `handover.json`：中文交接报告（断言清单、身份对照、开关比较、误连失配、
  钩子与发布记录、关闭后查看、重建对照）。
- `config-evidence.json`：两套（及重建第三套）同名 provider 的配置快照，含 flag 值、
  callable 的 `source_location`（配置来源凭证）、init/shutdown 计数与 init 上下文。
- `hook-evidence.json`：所有录制钩子的完整条目与所有发布记录器条目。
- `comparison.json`：实际开关矩阵、身份碰撞对照、失效后视图与代际比较。
- `phase-02..05-*.json`：各阶段完整核对结果（含每条 check 的期望/实际）。

## 测试与校验

```sh
# 新增的核对套件（使用任务自带离线 rspec 环境）
BUNDLE_FROZEN=true .feedback/bundle-env exec rspec -Ilib -Ispec \
  --options /dev/null -r ./.feedback/offline-spec-test.rb \
  spec/open_feature/sdk/instance_audit_spec.rb

# 既有隔离实例规格（验证多实例语义未受影响）
BUNDLE_FROZEN=true .feedback/bundle-env exec rspec -Ilib -Ispec \
  --options /dev/null -r ./.feedback/offline-spec-test.rb \
  -r ./spec/support/recording_hook_helper.rb \
  spec/specification/isolated_api_spec.rb
```

`spec/open_feature/sdk/instance_audit_spec.rb` 覆盖：同名身份指纹、正确接线三维核对、
误连检出与属主诊断、发布事件隔离、Drill 全流程落盘证据，以及 CLI `drill`/`report`
在独立子进程中的端到端行为。
