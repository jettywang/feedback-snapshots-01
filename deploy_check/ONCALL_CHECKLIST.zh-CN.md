# 配置锁定值班检查单：`finalize!` 之后到底锁了什么

- 任务编号：FB-20261205-WORK-58444（批次 feedback-20261130-backend-security-280-jettywang）
- 被测组件：`dry-configurable` 快照 `1eef086`（工作区根目录即仓库）
- 参考接入：`deploy_check/lock_boundary.rb`（`DeploymentLockCheck::GatewayService`）
- 可复跑检查：`deploy_check/deployment_drill.rb`（20 个检查点，退出码 0/1）
- 最近一次实测证据：`deploy_check/drill-sample-output.txt`（20/20 PASS）

## 一句话结论

`finalize!` 锁定的是**配置声明面**：`Config` 对象及其每一层嵌套 `Config` 被 `freeze`，
所有“按 setting 名写入”的入口（writer、`[]=`、`update`、`configure` 块）都会抛
`Dry::Configurable::FrozenConfigError`。它**默认不冻结作为值持有的业务对象内部状态**——
获准的运行统计对象仍可通过自己的 API 原地更新，并被两个读取者实时读到；
启动时批准的安全设置（嵌套 `security`）则必须保持基线，任何赋值都应被拒绝。
**只看 `frozen?` 或“赋值报错”不能证明值没被改，必须用两个读取者做真实读值核对。**

## 1. 锁定操作覆盖矩阵

| 操作 | 启动前（未 finalize） | 启动锁定后 `finalize!`（本接入使用） | 启动锁定后 `finalize!(freeze_values: true)` | 值班判定 |
| --- | --- | --- | --- | --- |
| 调用 `service.finalize!` / `config.finalize!` | 可重复调用 | 幂等 no-op，返回自身 | 第二次起 no-op（不会补冻结值） | 锁定声明动作 |
| `service.frozen?`（`include` 风格宿主对象） | `false` | `true`（`InstanceMethods#finalize!` 顺带 freeze 宿主） | `true` | 声明已关闭的标志 |
| `config.frozen?` | `false` | `true` | `true` | 声明已关闭的标志 |
| `config.security.frozen?`（嵌套 setting 块） | `false` | `true`（递归 finalize） | `true` | 嵌套声明同样关闭 |
| `config.name = value`（method_missing writer） | 写入 | 抛 `FrozenConfigError` | 抛 `FrozenConfigError` | 直接赋值已关闭 |
| `config[:name] = value` | 写入（过 constructor） | 抛 `FrozenConfigError` | 抛 `FrozenConfigError` | 直接赋值已关闭 |
| `config.security.mode = value`（嵌套路径 writer） | 写入 | 抛 `FrozenConfigError` | 抛 `FrozenConfigError` | 嵌套直接赋值已关闭 |
| `config.update(security: { mode: ... })` | 递归写入 | 内层赋值抛 `FrozenConfigError` | 抛 `FrozenConfigError` | 批量入口已关闭 |
| `service.configure { |c| c.x = ... }` | 执行块 | 进块前即抛 `FrozenConfigError` | 同左 | 配置块入口已关闭 |
| 读取 `config.security.mode` 等真实值 | 默认/已配置值 | 正常返回，值不变 | 正常返回 | 读路径不受锁影响 |
| 替换 `config.runtime_stats = other`（换对象引用） | 允许 | 抛 `FrozenConfigError`（引用不能换） | 抛 `FrozenConfigError` | 统计对象**引用**锁定 |
| 对统计对象调自有 API（`stats.apply_probe` / `record_counter`） | 正常 | **正常，两读取者即时可见** | 对象自身被 freeze，直接写实例变量的更新抛 `FrozenError` | 获准的运行时可变边界 |
| 原地修改作为值的 `Array`/`Hash`/`Set` | 正常 | 正常（默认不 freeze 值） | 这些值对象本身被 `freeze`，自变异抛 `FrozenError`；但自定义对象内部引用的集合是**浅冻结**，见 §3 | 嵌套值处理的关键差异 |
| 修改 `setting` 定义、默认值、DSL 块、新增 setting | 改代码/重引导 | 运行中不可达（类定义在启动前完成） | 同左 | 必须改代码 + 重新部署 |
| 修改启动批准的安全基线（审批 ID / mode / TLS 版本 / 环境变量） | 重启时生效 | 运行期写入被拒 | 同左 | **必须重部署/重启 + 重新审批** |

> 关键边界：锁不阻止“拿到对象引用后调用对象自己的方法”。
> 因此运维手册里“配置启动后锁定”的准确含义是——**配置的声明与赋值面锁定**；
> 运行统计这类被明确批准为活状态的对象，其内部更新是设计内的可调边界，不是锁失效。

## 2. 三种“关闭”必须分开验证

### 2.1 声明已关闭（declaration closed）

- 证据：`GatewayService.new` 后调用一次 `finalize!`，`service.frozen? == true`、
  `service.config.frozen? == true`、`service.config.security.frozen? == true`；
  再调一次 `finalize!` 不报错（`Config#finalize!` 开头 `return self if frozen?`）。
- 对应检查点：`LOCK-01`、`LOCK-02`。
- 注意：`extend Dry::Configurable`（类级配置）风格下 `Class.frozen?` 为 `false`，
  被冻结的是 `Class#config` 返回的 `Config`；`include` 风格才会额外冻结实例宿主。
  本接入使用 `include`，两种标志都核对。

### 2.2 直接赋值已关闭（direct assignment closed）

- 以下五个入口在锁定后必须全部抛 `Dry::Configurable::FrozenConfigError`
  （消息为 `Cannot modify frozen config`）：
  1. 嵌套 writer：`config.security.mode = :permissive`（`LOCK-03`）
  2. 顶层对象替换：`config.runtime_stats = RuntimeStatistics.new`（`LOCK-04`）
  3. 方括号赋值：`config[:node_name] = "changed"`（`LOCK-05`）
  4. 配置块：`service.configure { |c| c.node_name = "changed" }`（`LOCK-06`）
  5. 批量更新：`config.update(security: { mode: :open })`（`LOCK-07`）
- 每次被拒后都要**回读真实值**确认未被部分写入：`DRILL-06` 复核安全快照仍等于批准基线，
  `LOCK-10` 复核统计对象引用未被替换。
- 负面对照（删除 `finalize!` 调用的副本）会让 20 项中 16 项 FAIL、脚本退出码 1，
  证明这些检查不是“永远通过”的摆设。

### 2.3 嵌套对象的处理（nested objects）

仓库里有两类“嵌套”，语义完全不同，检查分别覆盖：

1. **嵌套 Setting（DSL 块 `setting :security do ... end`）→ 嵌套 `Config`**：
   `Setting#to_value` 为有 children 的 setting 新建一个 `Config`；
   `Config#finalize!` 递归对嵌套 Config 调 `finalize!` 并 `freeze`。
   所以安全设置的每一层赋值面都闭合（`LOCK-02/03`）。
2. **作为 setting 值的业务对象 / 集合**（统计采集器、Array、Hash、Set）：
   默认 `finalize!` **不调用 `value.freeze`**，对象内部仍可变（`LOCK-08`）。
   - 可变默认值的复制规则（`Setting#to_value`）：默认值是 `Array/Hash/Set/Config`
     或显式 `mutable:`/`cloneable:` 时，每个 Config 首次读取得到 `default.dup`
     （**浅拷贝**）；自定义对象默认值若未声明 `mutable:`，则**不 dup，所有实例共享同一引用**。
   - 本接入的 `runtime_stats` 正是利用第 2 种语义：`default: RuntimeStatistics.new`
     且不声明 `mutable:`，于是主实例与两个“既有实例”首次读取拿到同一个统计对象
     （`DEFAULT-01` 用 `object_id` 三方相等固化该行为）。
   - `LOCK-09` 是对照实验：独立类以 `finalize!(freeze_values: true)` 启动，
     统计对象 `frozen? == true`，其直接写实例变量的更新抛 `FrozenError`。
     注意 Ruby 的 `freeze` 是浅冻结：若统计对象把状态放在内部 Hash/Array 里并变异
     那些集合，`freeze_values: true` 也拦不住集合内容变更。因此本接入**不使用**
     `freeze_values: true`，而是把“可写边界”显式收敛到 `RuntimeStatistics` 的受控 API，
     并用本演练持续核对。

## 3. 部署演练：两个读取者 + 一次临时对象更新

拓扑（全部在一个可复跑进程内，不依赖网络/端口）：

- 读取者一 `DeploymentLockCheck::StatsReader`：读正在使用的统计值
  （`marker`、`temporary_probe_counter`、`snapshot`）。
- 读取者二 `DeploymentLockCheck::SecurityReader`：读启动批准的固定安全配置
  （`security_snapshot`），并经同一配置源独立重读统计标记做交叉验证。
- 一次临时对象更新：构造 `TemporaryProbe(run_id, marker, sequence)`，
  调用唯一一次 `stats.apply_probe(probe)`（走获准的统计 API，不是配置赋值）。
- 另建 `legacy_a`、`legacy_b` 两个 `GatewayService` 实例模拟“使用相同默认的在跑实例”，
  各自 `finalize!` 后参与核对。

验收对应的真实读值（摘自 `deploy_check/drill-sample-output.txt`，每次运行 marker 带新 run_id）：

- 统计值更新前：`reader_1_stats.marker = nil`，`counter = 0`。
- 临时更新后：`counter 0 -> 1`（增量恰为 1，`DRILL-02`）。
- 读取者一真实读值：`reader_1_stats.marker = "DEPLOY-DRILL-58444-<run_id>"`、`counter = 1`（`DRILL-03`）。
- 读取者二独立真实读值：`reader_2_stats.marker` 与读取者一**完全一致**，
  且两个 reader 的 stats 对象 `object_id` 相同（`DRILL-01/04`）。
- 已批准固定配置真实读值：
  `reader_2_security.snapshot = {mode: :strict, approval_id: "SEC-APPROVED-20261205-0001", min_tls_version: "1.3"}`
  与 `APPROVED_SECURITY` 逐键相等，且在全部写入攻击尝试后不变（`DRILL-05/06`）。
- 既有实例：`legacy_a/legacy_b.security` 同为批准基线（`DEFAULT-02`），
  对其安全字段的赋值被拒（`DEFAULT-03`），并通过共享默认对象读到同一次演练更新
  （`DEFAULT-04`），三方统计对象 `object_id` 相同（`DEFAULT-01`）。

## 4. 复跑方法（部署后 / 巡检时执行）

在仓库根目录（本工作区根）执行任一方式：

```sh
# 方式 A：一键脚本（优先使用任务预置的固定依赖 bundle）
./deploy_check/run_drill.sh

# 方式 B：直接用预置 bundle 运行
.feedback/bundle-env exec ruby deploy_check/deployment_drill.rb

# 方式 C：RSpec 镜像（可并入 CI / 既有 rspec 流程）
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null \
  -r ./spec/spec_helper \
  spec/integration/dry/configurable/deployment_lock_drill_spec.rb

# 方式 D：整仓测试（含新增镜像 spec，随机顺序）
.feedback/bundle-env exec rspec
```

通过判据：输出末尾 `RESULT: ALL CHECKS PASSED (20/20)`，进程退出码 `0`；
RSpec 为 `2 examples, 0 failures`。任一 `[FAIL]` 或退出码非 0，按 §6 处理。
脚本只依赖 Ruby 与仓库内 `lib/` 快照 + `.feedback/vendor` 固定 gem，无需网络、无外部服务。

## 5. 值班检查单（可直接勾选）

### A. 可在线调整 —— 不需要重部署/重启（走获准对象的 API）

- [ ] 运行统计/计数/探针等**活状态**变更，只通过统计对象自己的方法
      （如 `config.runtime_stats.record_counter(...)` / `apply_probe(...)`），
      不通过 `config.xxx = ...` 或 `configure`。
- [ ] 变更后重跑 `./deploy_check/run_drill.sh`，`DRILL-03/04` 两个读取者读值一致、
      marker/计数符合本次变更。
- [ ] 确认 `LOCK-08` 仍 PASS：统计对象 `frozen? == false`（说明保留的是受控活边界，
      而不是误开了整个配置的写权限）。
- [ ] 确认没有任何代码尝试替换统计对象引用（`config.runtime_stats = ...` 会被锁拒绝，
      见 `LOCK-04`）；需要换实现时走发布流程。
- [ ] 在线调整仅限**对象内部状态**；若发现需要改 setting 名、默认值、构造器或嵌套结构，
      转入 B 类。

### B. 必须重部署 / 重启 —— 启动批准项（改完要重新审批并复跑检查）

- [ ] 安全策略任何字段：`security.mode`、`security.approval_id`、`security.min_tls_version`
      以及任何嵌套安全 setting 的值。
- [ ] 任何标量配置的默认值 / 启动环境变量 / 配置文件 / 审批基线（`APPROVED_SECURITY` 对应物）。
- [ ] `setting` DSL 结构变更：新增/删除 setting、嵌套块、`constructor`、`reader`、
      `mutable/cloneable` 声明、`finalize!` 的 `freeze_values` 策略。
- [ ] 变更流程：修改启动配置/审批记录 → 重新部署或滚动重启 → 启动时 `finalize!`
      （本接入保持默认 `finalize!`，不要对含活统计对象的配置开 `freeze_values: true`）
      → 立即复跑部署演练 → 20/20 PASS 且安全读值等于新批准基线后方可接流量。
- [ ] 部署后核对 `DRILL-05` 的安全快照与本次审批单逐键一致；不一致立即回滚。
- [ ] 对新上线的既有实例（多实例/多节点）逐个或抽样执行同一检查，
      确认 `DEFAULT-01/02/03/04` 描述的共享默认与锁定行为符合预期。

### C. 每次巡检固定动作

- [ ] 跑 `./deploy_check/run_drill.sh`，留存完整输出（对照 `deploy_check/drill-sample-output.txt`）。
- [ ] 看退出码：`0` 才说明锁定边界与读值全部符合；非 `0` 按 §6 升级。
- [ ] 手工或由第二个读取者交叉读一次安全配置真实值（不要只看启动日志里的配置回显）。
- [ ] 确认两个读取者看到的统计值同源一致；若不一致，优先排查是否有人绕过 API 替换了对象引用
      或在多实例间错误地使用了 `mutable: true` 造成浅拷贝分叉。

## 6. 异常判读表

| 现象 | 含义 | 值班动作 |
| --- | --- | --- |
| `config.security.mode = x` 抛 `FrozenConfigError` | **锁正常生效**，安全项只能走重部署 | 记录为预期；若业务要求改值，走 B 类流程 |
| 演练 `LOCK-01/02` FAIL（`frozen?` 为 false） | 进程未执行 `finalize!` 或在 finalize 前暴露了配置 | 检查启动引导是否调用锁定；修复后重新部署 |
| 演练 `LOCK-03..07` FAIL（写入未被拒绝） | 锁定缺失或有人在未冻结的 `Config` 上操作 | 立即按配置篡改/启动缺陷升级，冻结流量并回滚 |
| `DRILL-03/04` 统计读值与更新不一致 | 读取者拿到的不是同一对象引用（疑似引用被替换/默认复制语义用错） | 查 `object_id` 与 `mutable:` 声明；统一共享边界接线 |
| `DRILL-05/06` 安全快照 ≠ 批准基线 | 安全配置被运行期写入或启动基线错误 | 立即回滚到批准版本，重跑检查并审计写入来源 |
| `DEFAULT-01` FAIL（既有实例统计对象不共享） | 默认对象被标记 `mutable:` 或被显式 dup/赋值，形成多份统计 | 按设计统一为单一获准对象（显式注入或利用非 mutable 默认共享） |
| 统计 API 在生产抛 `FrozenError` | 启动使用了 `finalize!(freeze_values: true)`，值对象被冻结 | 改为默认 `finalize!`（或把统计状态移出被冻结的值），重新部署 |
| 只有 `frozen? == true` 但嵌套集合内容被改 | 误把“声明冻结”当成“值冻结”；浅冻结边界 | 以本检查的真实读值为准；需要深冻结时另行设计深冻结并评估统计边界 |

## 7. 套用到真实服务

`deploy_check/lock_boundary.rb` 是可直接照搬的接入模板：把 `GatewayService` 换成你们的
`include Dry::Configurable` 类，保留两类设置（一个获准活对象 + 一个嵌套批准安全配置），
把 `DeploymentLockCheck::Drill` 中的类名、批准基线常量、读取者方法替换为实际名称即可；
20 个检查点的编号语义（LOCK / DRILL / DEFAULT）与本检查单保持不变，
可作为部署流水线中“配置锁定验收”的固定门禁。
