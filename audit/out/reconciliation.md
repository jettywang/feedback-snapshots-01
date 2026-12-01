# PaperTrail 审批状态改动 · 归因核对报告

- 生成时间（真实时钟）: 2026-12-01T17:57:49Z
- 虚构业务时钟: 2026-11-20T09:00:00Z（脚本内冻结，仅用于时间戳可复跑）
- 运行环境: Ruby 4.0.7 (arm64-darwin25) / ActiveRecord 8.1.4.1 / PaperTrail 17.0.0 / sqlite3 gem 2.10.2（驱动 SQLite 3.54.1）
- 数据库: `audit/data/approval_attribution.sqlite3`
- 复跑命令: `bash audit/run.sh`（幂等：每次删除并重建 SQLite 库与 out/ 产物）
- 库行为: 直接加载仓库 `lib/` 真实源码；未修改 PaperTrail；仅在审计进程内对 `PaperTrail::Version#save!` 加只读观测。

## 一、结论速览

题目现场被还原为四条相互独立的虚构审批记录（每条记录一个场景，来源台账与版本行逐一对照）：

| 场景 | 审批单 | 覆盖形态 | 版本表 whodunnit（实际） | actor_label（实际） | 归因判定 |
| --- | --- | --- | --- | --- | --- |
| S1 | `APV-20261120-1001` | 普通更新（HTTP 请求） | 林岚 | 林岚 | 可确认执行上下文，也可确认责任方（请求操作者 林岚） |
| S2 | `APV-20261120-1002` | 嵌套请求作用域内更新 | 沈策 | 林岚 | 可确认嵌套作用域语义；跨列名称不一致揭示“同名”假象 |
| S3 | `APV-20261120-1003` | 会回滚的更新 | —（无版本行） | — | 回滚更新：版本行不存在，不能归因 |
| S4 | `APV-20261120-1004` | 后台任务（模型 meta） | NULL | 林岚 | 只能确认执行上下文（后台任务）与字段的模型来源；自然人责任人资料不足，不能确定 |

关键对照：S1 与 S4 的 `actor_label` 都显示『林岚』——S1 的 `whodunnit` 也是『林岚』（请求作用域权威操作者）；S4 的 `whodunnit` 为 NULL，『林岚』只是模型 meta 从审批单 `approver_name` 回显的标签。这就是“两个版本显示同一个操作者名称”的完整成因。

## 二、三层证据与实际写入版本表的值

### 层3：SQLite `versions` 表直读（独立 sqlite3 连接，不经 ORM）

| id | item_id | event | whodunnit | actor_label | model_meta_tag | request_id | request_channel | client_ip |
| -- | ------- | ----- | --------- | ----------- | -------------- | ---------- | --------------- | --------- |
| 1 | 1 | update | 林岚 | 林岚 | Approval#has_paper_trail(meta).actor_label<-approver_name | req-20261120-1001 | http-request | 10.20.3.11 |
| 2 | 2 | update | 沈策 | 林岚 | Approval#has_paper_trail(meta).actor_label<-approver_name | req-20261120-1002 | http-outer | 10.20.3.12 |
| 3 | 4 | update | NULL | 林岚 | Approval#has_paper_trail(meta).actor_label<-approver_name | NULL | NULL | NULL |

`object_changes`（库默认 YAML 序列化）前 300 字符与 `object` 长度见 `audit/out/db_dump.json`。

### 审批表 `approvals` 直读

| id | code | status | approver_id | approver_name | decision_note |
| -- | ---- | ------ | ----------- | ------------- | ------------- |
| 1 | `APV-20261120-1001` | approved | u-linlan | 林岚 | 审批专员林岚在请求 req-20261120-1001 中核准季度采购预算 |
| 2 | `APV-20261120-1002` | approved | u-linlan | 林岚 | 嵌套服务上下文：主管沈策代审；外层请求的 controller_info 仍在作用域内 |
| 3 | `APV-20261120-1003` | submitted | u-linlan | 林岚 |  |
| 4 | `APV-20261120-1004` | approved | u-linlan | 林岚 | 后台自动核准（批次 JOB-BATCH-20261120-7781）：满足小额免审策略 |

### 层2：save! 边界观测（PT 组装 data 后、INSERT 前的只读快照）

| 尝试 | item_id | save 后 id/persisted | 快照 whodunnit | 实时 request.whodunnit | 实时 controller_info |
| ---- | ------- | -------------------- | -------------- | ---------------------- | -------------------- |
| T1 | 1 | 1/true | 林岚 | 林岚 | request_id=req-20261120-1001, actor_label=林岚 |
| T2 | 2 | 2/true | 沈策 | 沈策 | request_id=req-20261120-1002, actor_label=林岚 |
| T3 | 3 | 3/true | 林岚 | 林岚 | request_id=req-20261120-1003, actor_label=林岚 |
| T4 | 4 | 3/true | NULL | NULL | nil |

其中 T3（S3）在回调瞬间 `save!` 已成功并拿到版本 id=3（persisted=true），但外层事务 ROLLBACK 后表中无 A-1003 的版本行；该 rowid 随后被 S4 版本复用（最终表 id 1/2/3 对应 S1/S2/S4）。因此跨层关联必须用 `item_id`+场景编码，不能用版本自增 id 去配对回滚尝试。

### 层1：各来源提供的值（来源台账摘要）

#### S1 · 普通更新：HTTP 请求作用域内核准审批

- 覆盖形态: `normal_update`；审批单: `APV-20261120-1001`（id=1）；执行上下文: `http_request`；线程=416
- 来源 `request_whodunnit`（PaperTrail.request.whodunnit）提供值: `"林岚"` — 控制器 user_for_paper_trail 的虚构结果（直接以姓名作为 whodunnit）
- 来源 `controller_info`（PaperTrail.request.controller_info）提供值: `{"actor_label":"林岚","request_channel":"http-request","request_id":"req-20261120-1001","client_ip":"10.20.3.11"}`
- 模型 meta `actor_label`: model_meta_proc；解析值=`"林岚"`（has_paper_trail(meta: actor_label: ->(approval) { approval.approver_name })）
- 模型 meta `model_meta_tag`: model_meta_scalar；解析值=`"Approval#has_paper_trail(meta).actor_label<-approver_name"`（has_paper_trail(meta: model_meta_tag: "Approval#has_paper_trail(meta).actor_label<-approver_name")）
- 作用域观测 `inside_request_block`: whodunnit="林岚"；controller_info={"actor_label":"林岚","request_channel":"http-request","request_id":"req-20261120-1001","client_ip":"10.20.3.11"}

#### S2 · 嵌套请求作用域：内层代审服务切换 whodunnit，外层控制器元数据保留

- 覆盖形态: `nested_request_scope`；审批单: `APV-20261120-1002`（id=2）；执行上下文: `nested_request_scope`；线程=416
- 来源 `outer_request_whodunnit`（PaperTrail.request.whodunnit (outer)）提供值: `"林岚"`
- 来源 `outer_controller_info`（PaperTrail.request.controller_info (outer)）提供值: `{"actor_label":"林岚","request_channel":"http-outer","request_id":"req-20261120-1002","client_ip":"10.20.3.12"}`
- 来源 `inner_request_whodunnit`（PaperTrail.request.whodunnit (inner)）提供值: `"沈策"` — 内层仅传 whodunnit，未传 controller_info
- 来源 `inner_controller_info`（PaperTrail.request.controller_info (inner)）提供值: `null` — 内层未设置该键；Request.with 按选项键 merge，store 中其余键保留
- 模型 meta `actor_label`: model_meta_proc；解析值=`"林岚"`（has_paper_trail(meta: actor_label: ->(approval) { approval.approver_name })）
- 模型 meta `model_meta_tag`: model_meta_scalar；解析值=`"Approval#has_paper_trail(meta).actor_label<-approver_name"`（has_paper_trail(meta: model_meta_tag: "Approval#has_paper_trail(meta).actor_label<-approver_name")）
- 作用域观测 `outer_block_inside`: whodunnit="林岚"；controller_info={"actor_label":"林岚","request_channel":"http-outer","request_id":"req-20261120-1002","client_ip":"10.20.3.12"}
- 作用域观测 `inner_block_inside`: whodunnit="沈策"；controller_info={"actor_label":"林岚","request_channel":"http-outer","request_id":"req-20261120-1002","client_ip":"10.20.3.12"}（outer_store_key_preserved_by_key_level_merge）
- 作用域观测 `after_inner_block_outer_restored`: whodunnit="林岚"；controller_info={"actor_label":"林岚","request_channel":"http-outer","request_id":"req-20261120-1002","client_ip":"10.20.3.12"}
- 作用域观测 `after_outer_block_baseline`: whodunnit=nil；controller_info=nil

#### S3 · 回滚更新：事务内更新审批后模拟网关失败

- 覆盖形态: `rolled_back_update`；审批单: `APV-20261120-1003`（id=3）；执行上下文: `rolled_back_transaction`；线程=416
- 来源 `request_whodunnit`（PaperTrail.request.whodunnit）提供值: `"林岚"`
- 来源 `controller_info`（PaperTrail.request.controller_info）提供值: `{"actor_label":"林岚","request_channel":"http-request","request_id":"req-20261120-1003","client_ip":"10.20.3.13"}`
- 模型 meta `actor_label`: model_meta_proc；解析值=`"林岚"`（has_paper_trail(meta: actor_label: ->(approval) { approval.approver_name })）
- 模型 meta `model_meta_tag`: model_meta_scalar；解析值=`"Approval#has_paper_trail(meta).actor_label<-approver_name"`（has_paper_trail(meta: model_meta_tag: "Approval#has_paper_trail(meta).actor_label<-approver_name")）

#### S4 · 后台任务更新：无请求作用域，操作者名称由模型 meta 回显

- 覆盖形态: `background_job_model_meta`；审批单: `APV-20261120-1004`（id=4）；执行上下文: `background_job_thread`；作业=ApprovalAutoTransitionJob 批次=JOB-BATCH-20261120-7781；线程=664
- 来源 `request_whodunnit`（PaperTrail.request.whodunnit）提供值: `null` — 后台任务未设置；RequestStore 在新线程中为空
- 来源 `controller_info`（PaperTrail.request.controller_info）提供值: `null` — 后台任务无控制器元数据
- 模型 meta `actor_label`: model_meta_proc；解析值=`"林岚"`（has_paper_trail(meta: actor_label: ->(approval) { approval.approver_name })）
- 模型 meta `model_meta_tag`: model_meta_scalar；解析值=`"Approval#has_paper_trail(meta).actor_label<-approver_name"`（has_paper_trail(meta: model_meta_tag: "Approval#has_paper_trail(meta).actor_label<-approver_name")）
- 作用域观测 `job_thread_before_perform`: whodunnit=nil；controller_info=nil

## 三、元数据合并顺序探针（真实 `PaperTrail::Events::Update#data`，只组装不落库）

库路径: `lib/paper_trail/events/base.rb:189` `merge_metadata_into` 先调 `merge_metadata_from_model_into`（`data[k] = model_metadatum(...)`，base.rb:206-209），再调 `merge_metadata_from_controller_into`（`data.merge(metadata)`，base.rb:197-200）——**控制器元数据后合并，同名键覆盖模型值**。

| 探针 | 输入 | 组装出的 data[:actor_label] | 说明 |
| --- | --- | --- | --- |
| P1 | 仅模型 meta（无 controller_info） | `林岚` | actor_label 由模型 proc 解析 approver_name 得到『林岚』 |
| P2 | 模型 + 控制器同值碰撞 | `林岚` | 两路均为『林岚』；merge 后值相同，版本列本身无法区分提供者 |
| P3 | 模型与控制器异值（控制器后合并） | `周砚-控制器异值覆盖` | 最终 actor_label 为控制器值，实证 Events::Base#merge_metadata_from_controller_into 的 data.merge 覆盖模型值 |

P2 与 S1/S2 的碰撞情形一致：两路同值时，持久化列无法自证来源，必须结合作用域快照与来源台账；P3 用异值证明覆盖顺序真实存在（探针值 `周砚-控制器异值覆盖` 从不写入数据库）。

## 四、逐场景归因核对结论

### S1 · 普通更新：HTTP 请求作用域内核准审批

- **判定**: 可确认执行上下文，也可确认责任方（请求操作者 林岚）
- 执行上下文: HTTP 请求 req-20261120-1001；request_channel/client_ip 等控制器列与来源台账一致落库。
- 操作者通道（whodunnit）: versions.whodunnit 实际值=『林岚』。该列在库代码中唯一来源是 Events::Update#data 里的 PaperTrail.request.whodunnit（lib/paper_trail/events/update.rb:30），与台账输入、save! 边界快照三方一致。
- 碰撞字段提供方: 碰撞列 actor_label 由模型 meta（proc 读 approver_name）与 controller_info 同时提供且同值；表内值本身不能区分来源。按 merge 顺序（先模型赋值 base.rb:206-209，后控制器 data.merge 覆盖 base.rb:197-200），回调瞬间的有效最终提供方是请求控制器；模型独立产出同值。
- 资料边界: 无关键缺口：在本核对的来源台账+边界快照证据下，责任人为虚构审批专员 林岚（u-linlan）。

### S2 · 嵌套请求作用域：内层代审服务切换 whodunnit，外层控制器元数据保留

- **判定**: 可确认嵌套作用域语义；跨列名称不一致揭示“同名”假象
- 执行上下文: 外层 HTTP 请求 req-20261120-1002 内开启内层服务作用域；作用域进出的 whodunnit/controller_info 恢复均有观测断言。
- 操作者通道（whodunnit）: versions.whodunnit 实际值=『沈策』，即最内层 PaperTrail.request(whodunnit:) 的值（Request.with 键级 merge，lib/paper_trail/request.rb:80-88、115-119）。
- 碰撞字段提供方: actor_label=『林岚』与 request_id=req-...1002 来自外层 controller_info：内层只覆盖 :whodunnit，未覆盖 :controller_info，store 中外层哈希在回调时仍生效；模型 meta 同值碰撞。
- 资料边界: 该行证明 meta 显示名（林岚）与 PT 官方操作者（沈策）可以不同；排查时若只看名称类列会把代审动作错误归给外层的林岚。

### S3 · 回滚更新：事务内更新审批后模拟网关失败

- **判定**: 回滚更新：版本行不存在，不能归因
- 执行上下文: 事务内 update 成功并在 after_update 中组装/插入版本（trace 有 save! 记录），随后显式 raise。
- 操作者通道（whodunnit）: 审批 UPDATE 与 Version INSERT 处于同一 SQLite 事务；异常导致 ROLLBACK，approvals.status 回到 submitted，versions 无 A-1003 行。PT 的 after_rollback 仅 versions.reset（lib/paper_trail/model_config.rb:114 → lib/paper_trail/record_trail.rb:18）。
- 碰撞字段提供方: 来源台账记录了该次尝试设置的 whodunnit=林岚 与控制器元数据，但它们没有进入版本表；台账是操作意图证据，不是版本证据。
- 资料边界: 对一次已回滚的改动，不存在 PaperTrail 版本，任何“操作者”归因都不成立；不得用日志/台账中的尝试冒充版本记录。

### S4 · 后台任务更新：无请求作用域，操作者名称由模型 meta 回显

- **判定**: 只能确认执行上下文（后台任务）与字段的模型来源；自然人责任人资料不足，不能确定
- 执行上下文: 独立线程运行 ApprovalAutoTransitionJob（批次 JOB-BATCH-20261120-7781，pid=67056，thread=664）；线程内 RequestStore 为空，回调边界快照 live whodunnit=nil、controller_info=nil。
- 操作者通道（whodunnit）: versions.whodunnit 实际为 NULL——PaperTrail 没有为这次写入记录官方操作者。版本行里的『林岚』位于 actor_label 元数据列，语义是审批单 approvals.approver_name 的回显（模型 meta proc），不是执行时认证的身份。
- 碰撞字段提供方: actor_label 的唯一实际来源是模型声明的 meta（resolve_model_meta 与合并探针 P1 一致；控制器侧为空）。即“提供字段的一方”是模型/记录映射规则，而非某个在执行上下文中自证身份的人。
- 资料边界: 真实事故中若缺少作业调度日志、任务运行身份或队列消息元数据，无法从 versions 表确定后台任务代表哪个自然人运行；把 actor_label 的同名『林岚』当作操作者，正是题目所述“两个版本显示同一操作者名称”的误判来源。本虚构核对借助独立台账只能确认执行上下文是该后台任务批次。

## 五、自动化断言结果

| 结果 | 断言 | 细节 |
| --- | --- | --- |
| ✅ PASS | SQLite 库文件已生成且含 4 条虚构审批 | approvals=4 |
| ✅ PASS | versions 表实际只有 3 条版本（S1/S2/S4；S3 已回滚；播种 create 已关闭） | versions=3 ids=[1, 2, 3] |
| ✅ PASS | S1 版本存在且 event=update | {"id" => 1, "event" => "update"} |
| ✅ PASS | S1 实际 whodunnit=林岚（请求作用域唯一来源） | whodunnit="林岚" |
| ✅ PASS | S1 碰撞列 actor_label 实际=林岚 | actor_label="林岚" |
| ✅ PASS | S1 控制器专属列 request_id/channel/ip 均落库 | {"request_id" => "req-20261120-1001", "request_channel" => "http-request", "client_ip" => "10.20.3.11"} |
| ✅ PASS | S1 模型专属标记 model_meta_tag 落库 | model_meta_tag="Approval#has_paper_trail(meta).actor_label<-approver_name" |
| ✅ PASS | S2 版本存在 | {"id" => 2} |
| ✅ PASS | S2 实际 whodunnit=沈策（最内层嵌套作用域生效） | whodunnit="沈策" |
| ✅ PASS | S2 碰撞列 actor_label=林岚（外层 controller_info/模型同值） | actor_label="林岚" |
| ✅ PASS | S2 外层控制器元数据键保留并落库（request_id 仍为外层 req-1002） | {"request_id" => "req-20261120-1002", "request_channel" => "http-outer"} |
| ✅ PASS | S2 内层回调瞬间 controller_info 仍是外层哈希内容 | "req-20261120-1002" |
| ✅ PASS | S2 内层块退出后外层 whodunnit 恢复为林岚 | "林岚" |
| ✅ PASS | S2 外层块退出后请求作用域回到基线（whodunnit=nil） | {whodunnit: nil, ci: nil} |
| ✅ PASS | S3 回滚后审批状态仍为 submitted | status="submitted" |
| ✅ PASS | S3 versions 表无该审批的任何版本行（同事务回滚） | versions_for_APV-20261120-1003=nil |
| ✅ PASS | S3 边界观测到一次 save! 尝试且当时已持久化（随后随事务回滚；rowid 可被后续版本复用） | trace_save={id: 3, persisted: true}; 回滚后同 id 被其他记录复用=true |
| ✅ PASS | S4 后台任务版本存在 | {"id" => 3} |
| ✅ PASS | S4 实际 whodunnit 为 NULL（后台任务无请求操作者） | whodunnit=nil |
| ✅ PASS | S4 actor_label=林岚 且仅由模型 meta 提供（控制器列全空） | {"whodunnit" => nil, "actor_label" => "林岚", "model_meta_tag" => "Approval#has_paper_trail(meta).actor_label<-approver_name", "request_id" => nil, "request_channel" => nil, "client_ip" => nil} |
| ✅ PASS | S4 save! 边界快照记录 live whodunnit=nil 且 controller_info=nil | {whodunnit: nil, controller_info: nil, request_store_paper_trail_keys: ["enabled"]} |
| ✅ PASS | 层2 save! 边界快照与层3 表内实际值逐列一致（3 条存活版本） | traces=3 mismatches=0 |
| ✅ PASS | 合并探针 P1 模型单独产出 actor_label=林岚 | {"whodunnit" => nil, "actor_label" => "林岚", "model_meta_tag" => "Approval#has_paper_trail(meta).actor_label<-approver_name"} |
| ✅ PASS | 合并探针 P2 同值碰撞后仍为林岚 | {"whodunnit" => nil, "actor_label" => "林岚", "model_meta_tag" => "Approval#has_paper_trail(meta).actor_label<-approver_name"} |
| ✅ PASS | 合并探针 P3 控制器异值覆盖模型值 | {"whodunnit" => nil, "actor_label" => "周砚-控制器异值覆盖", "model_meta_tag" => "Approval#has_paper_trail(meta).actor_label<-approver_name"} |

合计 25 项，通过 25 项，失败 0 项。

## 六、沿调用链的库代码索引（当前工作区源码，未改动）

1. 回调挂载: `lib/paper_trail/model_config.rb:68` `after_update` → `RecordTrail#record_update`；`lib/paper_trail/model_config.rb:114` `after_rollback { paper_trail.clear_rolled_back_versions }`。
2. 版本编排与持久化: `lib/paper_trail/record_trail.rb:104` `record_update` → `:222` `build_version_on_update`（`:247` `version_class.new(data)`）→ `:115` `version.save!`。
3. whodunnit 唯一来源: `lib/paper_trail/events/update.rb:30` `whodunnit: PaperTrail.request.whodunnit`；访问器见 `lib/paper_trail/request.rb:107`（Proc 延迟求值）；存储为 RequestStore 线程局部 `lib/paper_trail/request.rb:129`。
4. 请求作用域保存/恢复: `lib/paper_trail/request.rb:80` `with`（`before = to_h` → `merge` → `ensure set(before)`）；键级合并 `:115` `merge`。
5. 元数据合并顺序: `lib/paper_trail/events/base.rb:189` → 模型 `:206`（`:209` 赋值，支持标量/符号方法/Proc，`:218`）→ 控制器 `:197`（`:200` `data.merge(metadata)` 覆盖）；保留键校验 `:181` 附近 `assert_metadatum_key_is_permitted`。
6. 控制器来源（Rails 集成，本次以等价的 `PaperTrail.request` 直接设置模拟）: `lib/paper_trail/frameworks/rails/controller.rb:51` `info_for_paper_trail`、`:96` `set_paper_trail_controller_info`、`:86` `set_paper_trail_whodunnit`。
7. 回滚清理: `lib/paper_trail/record_trail.rb:18` `clear_rolled_back_versions` → `versions.reset`（仅清关联缓存；行由事务回滚撤销）。
8. Version 模型: `lib/paper_trail/frameworks/active_record/models/paper_trail/version.rb:13`（默认表名 `versions`）；默认序列化器 YAML（`lib/paper_trail/config.rb:24`）；默认版本错误行为 `:legacy`（`lib/paper_trail/config.rb:33`，本次无版本写入错误）。

## 七、产物与独立复核

- 本报告: `audit/out/reconciliation.md`；机器可读: `audit/out/reconciliation.json`
- 层1 来源台账: `audit/out/source_ledger.json`
- 层2 边界 trace: `audit/out/persistence_trace.json`
- 层3 表直读: `audit/out/db_dump.json`
- SQLite 数据库: `audit/data/approval_attribution.sqlite3`
- 不经 Ruby 的 CLI 复核: `bash audit/recheck_sqlite_cli.sh`（使用 `/usr/bin/sqlite3 -json`）

## 八、归因口径（排查时的判定规则）

- **可确认责任方** 的最低证据: `versions.whodunnit` 非空，且其值与请求作用域来源（控制器/服务设置点）一致——因为该列在库中只来自 `PaperTrail.request.whodunnit`。
- **元数据名称列（如 actor_label）只是额外数据**: 模型 meta 与 controller_info 可同名碰撞、可被后合并覆盖、可回显业务表字段；它能证明“某个来源提供过这个字符串”，不能单独证明自然人操作者。
- **后台/作业上下文**: 若无请求作用域，`whodunnit` 为 NULL；需结合作业日志/调度台账确认执行上下文；任务以何身份运行若资料不足，责任人标记为**不能确定**，不得用 meta 回显名替代。
- **回滚/失败事务**: 同事务内的版本插入会随回滚消失；表中无行即无版本证据，台账尝试不得当作已记录行为。
