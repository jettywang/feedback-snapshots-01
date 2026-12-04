# 值班诊断手册：同名白名单的真实构造定位（FB-20261205-WORK-58445）

适用现象：服务启动/更新时报出一个 Ruby 构造异常（例如 `ArgumentError` / 构造器自定义异常），
异常文本只显示构造失败和一个值；配置里有**两个嵌套小节**，各自都声明了同名叶子 `whitelist`
（本包复现中为 `ingress.whitelist` 与 `egress.whitelist`）。只看设置名或异常文本会改错小节。

本手册配套的可复跑诊断包在 `diagnosis/`，三条短记录在 `diagnosis/records/`，值班对照表在
`diagnosis/DUTY-ROSTER.md`（机读版 `diagnosis/duty_roster.json`）。

## 1. 结论先行：两个真实定位点

同名 `whitelist` 的值在 dry-configurable 中经过**两个不同生命周期的构造调用点**，
异常栈里第一个 `dry/configurable` 帧决定阶段和小节归属：

| 实际运行阶段 | 真实定位点 | 触发时机 | 库代码 |
|---|---|---|---|
| 默认（懒）构造 | `lib/dry/configurable/setting.rb:76` | 启动后**首次读取** `config.<小节>.whitelist`，`Setting#to_value` 对 `default` 执行 `constructor.(value)` | `value = constructor.(value) unless value.eql?(Undefined)` |
| 显式更新 | `lib/dry/configurable/config.rb:78` | 执行 `config.<小节>.whitelist = 值`、`configure { ... }` 或 `config.update(...)`，`Config#[]=` 对新值执行构造器 | `_values[name] = setting.constructor.(value)` |

补充事实（决定“哪个对象仍在服务”）：

- 嵌套小节本身在 `lib/dry/configurable/setting.rb:73` 由 `(options[:config_class] || Config).new(children)`
  建立；小节身份来自嵌套 Config 路径，即 `config.ingress.whitelist` 与 `config.egress.whitelist`
  是两个不同的 `Setting`、两个不同的在服对象，**不能用设置名 `whitelist` 互相替代**。
- 更新路径的赋值语句先求 RHS（构造器）再写 `_values[name]`。构造器抛错时赋值不发生，
  该键保留更新前已缓存的对象（见 R3 的 `identity_preserved=true`）。
- 默认路径在 `Config#[]`（`lib/dry/configurable/config.rb:52-59`）中用
  `_values.fetch(name) { setting.to_value.tap { ... } }` 惰性求值；`to_value` 抛错则没有任何值被缓存，
  下次读取会在同一位置再次失败（见 R2 的 `retry.same_localization_as_first=true`）。

## 2. 值班员标准动作（约 2 分钟）

在仓库根目录执行（依赖已由 `.feedback/` 捆绑安装，无需联网）：

```sh
# 方式一：一条命令跑完三个场景并刷新值班表
.feedback/bundle-env exec ruby diagnosis/bin/diagnose all

# 方式二：按三次独立运行分别留记录（推荐，与验收口径一致）
.feedback/bundle-env exec ruby diagnosis/bin/diagnose normal
.feedback/bundle-env exec ruby diagnosis/bin/diagnose default-failure
.feedback/bundle-env exec ruby diagnosis/bin/diagnose update-failure
.feedback/bundle-env exec ruby diagnosis/bin/diagnose roster
```

然后按顺序核对：

1. 打开 `diagnosis/records/RECORDS.md`（工单可贴的三条短记录）。每条先看三个字段：
   - `观测阶段`：`default_construction`（默认/懒构造）还是 `explicit_update`（显式更新）；
   - `所在小节`：`ingress` 还是 `egress`（来自实际访问路径与构造轨迹，不是设置名）；
   - `真实定位点`：`setting.rb:76` 或 `config.rb:78`，且 `与参照行一致=true`。
2. 打开 `diagnosis/DUTY-ROSTER.md` 对照表：
   - **读值**：第 2 节用 `fingerprint`（条目内容 SHA-256 前 12 位）跨记录核对同一个白名单内容；
     `object_id` 只在单条记录内证明对象身份（R3 中失败更新前后同一 id）。
   - **构造顺序**：第 3 节是实际运行的构造事件序列（含 `raised` 事件），证明故障发生在第几次构造、哪个小节。
   - **真实路径**：第 4 节直接取自异常栈首个 dry-configurable 帧；JSON 记录的
     `error.backtrace_real_paths` 保留前 8 帧的文件:行:方法，可回到源码核对。
3. 回答“哪个对象仍在服务”：
   - R2（默认构造失败）：故障只在 `ingress`；`egress.whitelist` 在故障后被成功读取，
     记录 `serving_objects.egress` 含对象 id、指纹、条目数与 `live_check`（已知条目放行、未知条目拒绝），
     证明 **egress 对象仍在服务**。
   - R3（显式更新失败）：故障只在 `egress` 的更新构造；`before_update.egress.object_id`
     与 `serving_objects.egress.object_id` 相同、`identity_preserved=true`，证明
     **更新前的 egress 对象仍在服务**；`ingress` 前后 id 不变，全程正常。

## 3. 两种故障的处置方向

- **R2 型（`setting.rb:76` / `default_construction` / ingress）**：
  问题在该小节 DSL 声明的默认名单或其默认构造器输入（复现源码中是
  `diagnosis/lib/edge_service.rb` 的 `EdgeService.ingress_default_raw` 与
  `Feedback58445::WhitelistBuilder`）。核对部署配置里 `ingress` 小节的默认/种子白名单是否混入非法条目；
  修正后重启（或重新触发首次读取），用 `diagnose normal` 确认两个小节都 `healthy`。
  **不要去改 egress 的更新配置**——它的对象正在服务。
- **R3 型（`config.rb:78` / `explicit_update` / egress）**：
  问题在本次更新载荷或更新构造器。失败的赋值没有生效，线上继续用旧对象；
  应驳回该更新、让上游按构造器契约修正载荷后重发，并用 `diagnose update-failure` 的同构复现确认。
  通常不需要重启；若进程内还有其他待提交更新，按变更流程逐项重放。

## 4. 工单与脱敏纪律

- 共享工单只粘贴 `diagnosis/records/RECORDS.md` 中对应记录的“工单短记录”，或 JSON 里的
  `ticket.short_record` / `error.message_ticket`；这些字段已经过 `Feedback58445::TicketRedactor`
  脱敏，故障值替换为 `[REDACTED:fault-value:<sha256:8>]`（可凭指纹与内部密钥库核对，不含原值）。
- **禁止**把 Ruby 原始异常的 `message`、终端未脱敏堆栈全文、或包含故障条目的配置片段贴进共享工单；
  本包三条 JSON 记录本身已不含合成故障常量原值（验收 spec 会断言）。
- 如需在本地保留完整原始异常用于排查，只在本机终端查看，或把堆栈中的**路径/行号/方法**
  摘入工单（路径不含敏感值）；故障值用上述指纹代替。
- 值班表 `diagnosis/DUTY-ROSTER.md` 与 `duty_roster.json` 可随工单附上，它们只含小节路径、
  代码定位点、对象 id/内容指纹和条目数量。

## 5. 在真实服务上套用同一判定法

本包是用仓库内 dry-configurable 1.4.0 真实代码跑出来的可复现样板；真实事故按同样规则定位：

1. 拿到启动/更新异常后，先取 `e.backtrace_locations` 中第一个匹配
   `/dry/configurable/(setting|config)\.rb/` 的帧：`setting.rb#to_value` → 默认构造阶段；
   `config.rb#[]=` → 更新阶段。
2. 用触发调用的嵌套路径确定小节：启动读路径或更新写路径的第一段（如 `config.<section>.whitelist`）。
   若业务代码通过 `configure`/`update` 间接调用，堆栈仍会经过 `Config#[]=`，判定不变。
3. 在故障处理前先读同名的另一个小节并记录对象证据（`object_id`、`to_h`/指纹、一次真实放行检查），
   保留“正常生效对象”的来源；更新失败场景还要在失败后重读被更新小节，对比对象身份。
4. 把阶段、小节、定位点、脱敏错误、在服对象证据写成三条短记录（正常启动 / 默认失败 / 更新失败），
   用值班表式对照表复核后再对外通报。

## 6. 自检

```sh
# 诊断包自带验收 spec（与仓库现有 rspec 同一加载方式）
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./spec/spec_helper \
  spec/integration/dry/configurable/nested_whitelist_diagnosis_spec.rb

# 仓库基线不受影响
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./spec/spec_helper \
  spec/integration/dry/configurable/config_spec.rb spec/integration/dry/configurable/configure_spec.rb
```
