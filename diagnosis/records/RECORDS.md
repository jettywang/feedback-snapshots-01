# 三次短记录（工单可用，已脱敏）

> 事件：FB-20261205-WORK-58445 嵌套配置同名白名单定位。
> 所有错误消息均经 `Feedback58445::TicketRedactor` 脱敏；`[REDACTED:fault-value:xxxxxxxx]` 只保留故障值的 SHA-256 前 8 位用于相关性核对，**不含原值**。

## FB-20261205-WORK-58445-R1 — 正常启动

- 生成时间(UTC)：2026-12-04T19:30:33Z
- 结果：`healthy`
- 观测阶段：`healthy_default_read`
- 所在小节：`ingress + egress`
- 构造顺序：
  1. `ingress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`constructed`
  2. `egress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`constructed`
- 在服对象证据：
  - ingress: `Feedback58445::ServingWhitelist` object_id=480 fingerprint=e032e9997173 entries=2 source=default
  - egress: `Feedback58445::ServingWhitelist` object_id=488 fingerprint=dedde032de4b entries=1 source=default

> 工单短记录：R1 正常启动：ingress 与 egress 两个嵌套小节的同名 whitelist 均在默认构造阶段（lib/dry/configurable/setting.rb:76，Setting#to_value 调用 constructor）成功生成并被 Config 缓存；构造顺序 ingress→egress，两个在服对象为不同实例（指纹见 serving_objects），各自正常服务。

## FB-20261205-WORK-58445-R2 — 构造默认失败

- 生成时间(UTC)：2026-12-04T19:30:33Z
- 结果：`constructor_raised`
- 观测阶段：`default_construction`
- 所在小节：`ingress`
- 真实定位点：`lib/dry/configurable/setting.rb:76` (Dry::Configurable::Setting#to_value，观测行与参照行一致：true)
- 异常类别：`Feedback58445::WhitelistBuilder::ConstructionError`（Ruby 构造异常）
- 脱敏后错误：`whitelist constructor rejected ingress entry: "[REDACTED:fault-value:7128ca62]" (WhitelistBuilder.normalize_entry)`
- 构造顺序：
  1. `ingress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`raised`
  2. `ingress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`raised`
  3. `egress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`constructed`
- 在服对象证据：
  - ingress: 本记录中构造失败，无对象
  - egress: `Feedback58445::ServingWhitelist` object_id=480 fingerprint=dedde032de4b entries=1 source=default
- 结论：按 setting.rb:76 回到 ingress 小节的默认名单/默认构造器；同名 egress 不是故障点，不要改它的配置

> 工单短记录：R2 默认构造失败：启动读取 ingress.whitelist 时构造器抛出 Ruby 构造异常（Feedback58445::WhitelistBuilder::ConstructionError），真实定位点 lib/dry/configurable/setting.rb:76 （Setting#to_value 的 constructor.(default)，阶段=默认/懒构造），所在小节=ingress。异常消息携带的故障值已脱敏为 whitelist constructor rejected ingress entry: "[REDACTED:fault-value:7128ca62]" (WhitelistBuilder.normalize_entry)，禁止转发原始异常文本。故障后读取同名 egress.whitelist 成功，其在服对象证据见 serving_objects.egress，确认 egress 仍在服务。

## FB-20261205-WORK-58445-R3 — 显式更新失败

- 生成时间(UTC)：2026-12-04T19:30:33Z
- 结果：`constructor_raised_during_update`
- 观测阶段：`explicit_update`
- 所在小节：`egress`
- 真实定位点：`lib/dry/configurable/config.rb:78` (Dry::Configurable::Config#[]=，观测行与参照行一致：true)
- 异常类别：`Feedback58445::WhitelistBuilder::ConstructionError`（Ruby 构造异常）
- 脱敏后错误：`whitelist constructor rejected egress entry: "[REDACTED:fault-value:308c6796]" (WhitelistBuilder.normalize_entry)`
- 构造顺序：
  1. `ingress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`constructed`
  2. `egress.whitelist` phase=`default_construction` site=`lib/dry/configurable/setting.rb:76` outcome=`constructed`
  3. `egress.whitelist` phase=`explicit_update` site=`lib/dry/configurable/config.rb:78` outcome=`raised`
- 在服对象证据：
  - ingress: `Feedback58445::ServingWhitelist` object_id=480 fingerprint=e032e9997173 entries=2 source=default identity_preserved=true
  - egress: `Feedback58445::ServingWhitelist` object_id=488 fingerprint=dedde032de4b entries=1 source=default(cached) identity_preserved=true
- 结论：按 config.rb:78 回到 egress 小节的更新载荷/更新构造器；构造成功前赋值不生效，驳回载荷并让上游修正重发即可，无需重启

> 工单短记录：R3 显式更新失败：对 egress.whitelist 的更新在 lib/dry/configurable/config.rb:78（Config#[]= 的 setting.constructor.(value)，阶段=显式更新）抛出构造异常，所在小节=egress；载荷中的故障值已脱敏为 whitelist constructor rejected egress entry: "[REDACTED:fault-value:308c6796]" (WhitelistBuilder.normalize_entry)。失败赋值未写入，更新前 egress 在服对象 object_id/指纹保持不变（identity_preserved=true），ingress 全程正常、对象身份不变。

