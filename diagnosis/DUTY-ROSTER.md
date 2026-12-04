# 值班表：同名白名单 × 两个嵌套小节（FB-20261205-WORK-58445）

用本表对照**读值、构造顺序、报告中的真实路径**，重新确认哪个对象仍在服务。数据由 `diagnosis/bin/diagnose roster` 从三条记录与库内声明内省生成；复跑会刷新时间戳与进程内 object_id，fingerprint 由白名单条目内容决定，跨运行保持稳定。

## 1. 小节与真实代码点

| 小节 | 同名设置 | 构造器声明位置 | 读值路径 | 默认构造点 | 更新构造点 | 角色 |
|---|---|---|---|---|---|---|
| `ingress` | `whitelist` | `diagnosis/lib/edge_service.rb:300` | `EdgeService.config.ingress.whitelist` | `lib/dry/configurable/setting.rb:76` | `lib/dry/configurable/config.rb:78` | 小节 A：值由默认名单经默认构造器生成（R2 故障阶段） |
| `egress` | `whitelist` | `diagnosis/lib/edge_service.rb:310` | `EdgeService.config.egress.whitelist` | `lib/dry/configurable/setting.rb:76` | `lib/dry/configurable/config.rb:78` | 小节 B：值在更新时由构造器显式生成（R3 故障阶段） |

## 2. 三次记录对照读值与对象身份

> 三次记录对应三个场景运行（推荐用三个 CLI 子命令分进程留证；`all` 为单进程连跑）。跨记录对照读值以 **fingerprint**（条目内容指纹）为准；**object_id** 只在同一记录内证明失败前后对象身份未变（重点看 R3 单元格 before→after 为同一 id；`all` 模式下 id 数值会整体后移，不影响同一性结论）。

| 小节 | R1 正常启动 | R2 默认构造失败 | R3 显式更新失败 |
|---|---|---|---|
| `ingress` | 在服 fp=e032e9997173 条目=2（进程内 object_id=480） | 故障 lib/dry/configurable/setting.rb:76（default_construction） | 未受影响 unaffected_peer id=480 身份保持=true |
| `egress` | 在服 fp=dedde032de4b 条目=1（进程内 object_id=488） | 健康对端 fp=dedde032de4b 条目=1 故障后已读=true（object_id=480） | 更新失败；旧对象 488→488 同一 id=true fp=dedde032de4b |

## 3. 构造顺序（实际运行轨迹）

- **FB-20261205-WORK-58445-R1**：#1 ingress.whitelist@default_construction→constructed；#2 egress.whitelist@default_construction→constructed
- **FB-20261205-WORK-58445-R2**：#1 ingress.whitelist@default_construction→raised；#2 ingress.whitelist@default_construction→raised；#3 egress.whitelist@default_construction→constructed
- **FB-20261205-WORK-58445-R3**：#1 ingress.whitelist@default_construction→constructed；#2 egress.whitelist@default_construction→constructed；#3 egress.whitelist@explicit_update→raised

## 4. 报告中的真实路径（异常栈内首个 dry-configurable 帧）

| 记录 | 阶段 | 定位文件:行 | 与参照行一致 |
|---|---|---|---|
| FB-20261205-WORK-58445-R1 | healthy | — | — |
| FB-20261205-WORK-58445-R2 | `default_construction` | `lib/dry/configurable/setting.rb:76` | true |
| FB-20261205-WORK-58445-R3 | `explicit_update` | `lib/dry/configurable/config.rb:78` | true |

## 5. 值班核对结论

- **after_R2**：ingress 默认构造失败（setting.rb:76）；egress 的 whitelist 在故障后读取成功，指纹=dedde032de4b（跨运行稳定读值键），本进程 object_id=480（进程内证据），仍在服务
- **after_R3**：egress 更新构造失败（config.rb:78）且赋值未生效；同一进程内 egress 更新前 object_id=488 失败后仍为 488（identity_preserved=true，指纹=dedde032de4b）；ingress 对象身份不变
- **identity_semantics**：object_id 仅在单次进程内用于证明“失败前后是同一个在服对象”（R3 的 before/after 同 id）；三次记录来自独立进程，跨记录对照读值一律以 fingerprint（条目内容 SHA-256 前 12 位）为准
- **overall**：同名 whitelist 靠嵌套小节路径区分；三次记录共同证明：失败只影响被定位的那一阶段/小节，另一小节与失败更新前的已采纳对象继续服务

## 6. 值班核对动作（按序执行）

1. 复跑三条短记录：`.feedback/bundle-env exec ruby diagnosis/bin/diagnose all`（或依次跑 `normal`、`default-failure`、`update-failure`、`roster` 四个子命令）。
2. 打开 `diagnosis/records/RECORDS.md`，先看每条的“观测阶段/所在小节/真实定位点”，不要按设置名 `whitelist` 猜小节。
3. 在上表第 2 节核对 object_id 与指纹：失败记录里健康小节的对象、R3 失败更新前后的同一 object_id 就是仍在服务的对象。
4. 对照第 3 节构造顺序与第 4 节真实路径：默认阶段故障必落在 `setting.rb:76`；更新阶段故障必落在 `config.rb:78`。
5. 贴共享工单只使用 `diagnosis/records/RECORDS.md` 中已脱敏的短记录；原始异常 message 含故障值，禁止外发。

完整处置步骤见 `diagnosis/RUNBOOK.md`。
