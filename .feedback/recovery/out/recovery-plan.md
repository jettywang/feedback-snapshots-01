# PaperTrail 只读恢复计划（本地测试表验证）

- 申请编号：`REV-280-READONLY-001`
- 审阅方：`security-review`
- 目的：安全审阅先核对 PaperTrail 可恢复的历史字段与精确差异，批准绑定计划指纹；本阶段不更新真实数据。
- 生成时间：2026-12-01T16:36:44.580855Z
- 运行版本：Ruby 4.0.7 / PaperTrail 17.0.0 / ActiveRecord 8.1.4.1 / serializer PaperTrail::Serializers::JSON
- 模式：**只读计划**。计划构建与闸门复核不写入业务表；`Version#reify(dup: true)` 仅在内存重建历史字段。

## 批准如何绑定实际变化

每个条目计算 `plan_fingerprint = sha256(canonical({目标版本, 批准字段集合, 基线指纹, 拟恢复值}))`。
批准必须引用该指纹；目标版本变化、字段范围变化、计划后当前记录更新或拟恢复值变化都会使指纹/闸门失效，必须重新出计划并重新批准。

## 闸门规则

- `READY`：当前行与计划基线指纹一致，全部批准字段在目标版本快照中可由 `reify` 恢复，可进入批准后的执行阶段。
- `BLOCKED_DRIFT`：计划快照后当前记录又有更新；报告列出发生变化的列与受影响的批准字段，须重审并重新生成计划。
- `BLOCKED_MISSING_MATERIAL`：批准字段在目标版本及全部同族版本中均无捕获（资料缺项）；须补材料或收窄批准字段。
- `BLOCKED_TARGET_VERSION` / `BLOCKED_RECORD_MISSING`：目标版本或当前记录缺失/摘要不一致，须人工处置。

## 汇总结论

| 条目 | 场景 | 计划时闸门 | 复核时闸门 | 可否进入下一阶段 |
| --- | --- | --- | --- | --- |
| `SEC-280-A` | 正常计划（基线未变） | `READY`（可下一阶段） | `READY`（可下一阶段） | ✅ 可进入批准/执行（指纹绑定后） |
| `SEC-280-B` | 当前记录计划后又更新（漂移） | `READY`（可下一阶段） | `BLOCKED_DRIFT`（漂移，需重审） | ⛔ 暂缓：重新出计划并重审受影响字段 |
| `SEC-280-C` | 资料缺项（历史未捕获字段） | `BLOCKED_MISSING_MATERIAL`（资料缺项） | `BLOCKED_MISSING_MATERIAL`（资料缺项） | ⛔ 暂缓：补材料或收窄批准字段 |

## 条目 `SEC-280-A`（正常计划（基线未变））

- 记录：`CaseRecord#2`（表 `case_records`，业务键 `SEC-280-A`）
- 目标历史版本：`versions.id=7`，event=`update`，whodunnit=`batch-svc-280`，created_at=`2026-12-01T16:36:44.566496Z`
- 目标版本 `object` SHA256：`d484657716efb55eb748ad2e0dca63c59c452180bfc561e61434c7ca58a9925f`
- 计划指纹（批准绑定值）：`sha256:33b8681621813a4b3403e3dfc639518346c3af9051178896b6c0b9ee50459461`

### 当前状态（计划快照 T0，只读读取）

| 列 | 当前值（T0） |
| --- | --- |
| `case_no` | SEC-280-A |
| `created_at` | 2026-12-01 16:36:44.564455 |
| `id` | 2 |
| `lock_version` | 3 |
| `material_ref` | MAT-280-A1 |
| `owner` | unassigned |
| `severity` | low |
| `status` | closed |
| `summary` | 反馈-280：验证码校验可通过重放绕过；已复现。 |
| `title` | 登录页验证码可被绕过 |
| `updated_at` | 2026-12-01 16:36:44.566496 |

- 基线指纹：`sha256:587813c85d40f0dc3f1ee469a17252a525ef3f32311b631f0db68fab75fe8c88`
- 快照时最新版本 id：`7`

### 批准字段与 PaperTrail 可恢复的实际变化（reify 预览）

| 批准字段 | 当前值(T0) | 历史值(reify) | 可恢复 | 证据 / 交叉校验 |
| --- | --- | --- | --- | --- |
| `status` | closed | confirmed | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[confirmed → closed]`；reify 值与 changeset before 一致 ✅ |
| `severity` | low | high | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[high → low]`；reify 值与 changeset before 一致 ✅ |
| `owner` | unassigned | lin | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[lin → unassigned]`；reify 值与 changeset before 一致 ✅ |

### 缺失材料

- 无：全部批准字段均在目标版本快照中找到历史值，并通过与 `object_changes` 的交叉校验。

### 闸门结论

- 计划生成时：`READY`（可下一阶段） — 当前状态与计划基线指纹一致；全部批准字段均可由目标版本 reify 恢复且交叉校验通过；计划指纹仍有效，可进入批准后的执行阶段。
- 复核时：`READY`（可下一阶段） — 当前状态与计划基线指纹一致；全部批准字段均可由目标版本 reify 恢复且交叉校验通过；计划指纹仍有效，可进入批准后的执行阶段。
- 执行器演练：成功写入并逐字段校验通过（本地库）。

**处置建议**：批准人核对本指纹与字段差异后，可用 Applier 在执行阶段写入；执行前会再次跑闸门并校验批准指纹。

---

## 条目 `SEC-280-B`（当前记录计划后又更新（漂移））

- 记录：`CaseRecord#3`（表 `case_records`，业务键 `SEC-280-B`）
- 目标历史版本：`versions.id=11`，event=`update`，whodunnit=`batch-svc-280`，created_at=`2026-12-01T16:36:44.569192Z`
- 目标版本 `object` SHA256：`cab4bedc289b6e7dc97ec4b4389356ea2de1cfba5865ecad01f02da4d8ad395c`
- 计划指纹（批准绑定值）：`sha256:1fd0bdfe8c0aedf6197bda9cc3cf3a094730f869f067c76ad47b313764e64fb1`

### 当前状态（计划快照 T0，只读读取）

| 列 | 当前值（T0） |
| --- | --- |
| `case_no` | SEC-280-B |
| `created_at` | 2026-12-01 16:36:44.567223 |
| `id` | 3 |
| `lock_version` | 3 |
| `material_ref` | MAT-280-B1 |
| `owner` | unassigned |
| `severity` | low |
| `status` | closed |
| `summary` | 反馈-280：批量导出可指定他人任务。 |
| `title` | 批量导出任务越权 |
| `updated_at` | 2026-12-01 16:36:44.569192 |

- 基线指纹：`sha256:db4c212c079c408e6439cbb746f6bb1e850ec55eec05b1a44ab5c55388ce0c47`
- 快照时最新版本 id：`11`

### 批准字段与 PaperTrail 可恢复的实际变化（reify 预览）

| 批准字段 | 当前值(T0) | 历史值(reify) | 可恢复 | 证据 / 交叉校验 |
| --- | --- | --- | --- | --- |
| `status` | closed | confirmed | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[confirmed → closed]`；reify 值与 changeset before 一致 ✅ |
| `severity` | low | high | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[high → low]`；reify 值与 changeset before 一致 ✅ |
| `owner` | unassigned | chen | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[chen → unassigned]`；reify 值与 changeset before 一致 ✅ |

### 缺失材料

- 无：全部批准字段均在目标版本快照中找到历史值，并通过与 `object_changes` 的交叉校验。

### 闸门结论

- 计划生成时：`READY`（可下一阶段） — 当前状态与计划基线指纹一致；全部批准字段均可由目标版本 reify 恢复且交叉校验通过；计划指纹仍有效，可进入批准后的执行阶段。
- 复核时：`BLOCKED_DRIFT`（漂移，需重审） — 计划快照后当前记录的批准字段已变化（status: "closed" → "reopened"; owner: "unassigned" → "chen"）。原批准绑定的差异与指纹失效，必须重审受影响变更并重新生成计划、重新批准。
- 漂移列：`status` closed→reopened；`owner` unassigned→chen；`summary` 反馈-280：批量导出可指定他人任务。→反馈-280：批量导出越权；值班官 chen 重新打开并补充处置记录（计划后变更）。；`lock_version` 3→4；`updated_at` 2026-12-01 16:36:44.569192→2026-12-01 16:36:44.581857
- 受影响的批准字段：`status`, `owner`
- 执行器演练：被拒绝（/BLOCKED_DRIFT）。

**处置建议**：不要批准旧指纹。拉取计划后的新版本，针对发生变化的批准字段做合并/取舍，生成新 plan_fingerprint 后重新审批。

---

## 条目 `SEC-280-C`（资料缺项（历史未捕获字段））

- 记录：`CaseRecord#1`（表 `case_records`，业务键 `SEC-280-C`）
- 目标历史版本：`versions.id=3`，event=`update`，whodunnit=`batch-svc-280`，created_at=`2026-12-01T16:36:44.562021Z`
- 目标版本 `object` SHA256：`bd77ea6831e795674972f169b0010b4d2ac08c3892a26e58582e99cd9dc0a6fc`
- 计划指纹（批准绑定值）：`sha256:5efec6b3cd36853ac76f65502d46a938f268fb75fa17ed0f27ad912f965c7e7f`

### 当前状态（计划快照 T0，只读读取）

| 列 | 当前值（T0） |
| --- | --- |
| `case_no` | SEC-280-C |
| `created_at` | 2026-12-01 16:36:44.550248 |
| `id` | 1 |
| `lock_version` | 2 |
| `material_ref` | NULL |
| `owner` | wang |
| `severity` | low |
| `status` | closed |
| `summary` | 反馈-280：导出任务可越权读取其他租户材料。 |
| `title` | 导出接口存在未授权访问 |
| `updated_at` | 2026-12-01 16:36:44.562021 |

- 基线指纹：`sha256:12a1f43c5b5db7077d10fc625bfb3ff1001b0bcd343a315aa0499ca455c51443`
- 快照时最新版本 id：`3`

### 批准字段与 PaperTrail 可恢复的实际变化（reify 预览）

| 批准字段 | 当前值(T0) | 历史值(reify) | 可恢复 | 证据 / 交叉校验 |
| --- | --- | --- | --- | --- |
| `status` | closed | confirmed | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[confirmed → closed]`；reify 值与 changeset before 一致 ✅ |
| `severity` | low | critical | 是 | 来源：paper_trail:versions.object via Version#reify(dup: true)；changeset `[critical → low]`；reify 值与 changeset before 一致 ✅ |
| `material_ref` | NULL | NULL | **否** | 不可恢复：FIELD_ABSENT_FROM_VERSION_SNAPSHOT；目标版本未记录该字段变更 |

### 缺失材料（阻断项）

- 字段 `material_ref`：目标版本 object 快照不含该字段：该字段在版本写入时不存在、被 skip 排除或未纳入追踪；PaperTrail 没有其历史值。 排查：全部同族版本均未捕获该字段。

### 闸门结论

- 计划生成时：`BLOCKED_MISSING_MATERIAL`（资料缺项） — 批准字段 material_ref 在目标版本中仍无可恢复快照（资料缺项）：需补入材料来源，或把这些字段移出本次批准范围后重新出计划。
- 复核时：`BLOCKED_MISSING_MATERIAL`（资料缺项） — 批准字段 material_ref 在目标版本中仍无可恢复快照（资料缺项）：需补入材料来源，或把这些字段移出本次批准范围后重新出计划。

**处置建议**：先从 PaperTrail 之外补齐 `material_ref` 等缺失材料的来源，或将批准范围收窄到可恢复字段（本演练已验证收窄后可 READY），再重新出计划。

---

## 本地执行器演练（仅测试库，证明闸门与批准绑定）

| 条目 | 批准绑定 | 执行前闸门 | 结果 | 证据 |
| --- | --- | --- | --- | --- |
| `SEC-280-A（伪造批准）` | 指纹不符/未提供 | `APPROVAL_BINDING_REJECTED` | 拒绝写入 | 执行器在写入前比对 plan_fingerprint 失败；latest_version_id 保持 7 |
| `SEC-280-A` | 指纹匹配 | `READY`（可下一阶段） | 已执行（本地） | 写入 v13（whodunnit=recovery-apply:security-review@local-drill）；status=confirmed✓，severity=high✓，owner=lin✓ |
| `SEC-280-B` | 指纹匹配 | `BLOCKED_DRIFT`（漂移，需重审） | 拒绝写入 | Gate 拒绝：status,owner 已漂移；latest 仍为 v12 |
| `SEC-280-C（原批准范围）` | 指纹匹配 | `BLOCKED_MISSING_MATERIAL`（资料缺项） | 拒绝写入 | material_ref 无历史捕获；latest 仍为 v3 |
| `SEC-280-C（收窄字段）` | 指纹匹配 | `READY`（可下一阶段） | 已执行（本地） | 仅恢复 status/severity（v14）；material_ref 仍待外部材料补齐，未写入 |

## 自动化断言

- ✅ ALTER TABLE 后模型识别 material_ref 列
- ✅ A 计划时闸门为 READY
- ✅ B 计划时闸门为 READY（基线新鲜）
- ✅ C 计划时因资料缺项 BLOCKED_MISSING_MATERIAL
- ✅ A 字段 status 可恢复且 reify↔changeset 交叉一致
- ✅ A 字段 severity 可恢复且 reify↔changeset 交叉一致
- ✅ A 字段 owner 可恢复且 reify↔changeset 交叉一致
- ✅ C 可恢复字段 status 交叉一致
- ✅ C 可恢复字段 severity 交叉一致
- ✅ C material_ref 标记为快照缺项
- ✅ C 全同族版本均无 material_ref 捕获
- ✅ 条目 SEC-280-A 的 plan_fingerprint 可由绑定载荷重算
- ✅ 条目 SEC-280-B 的 plan_fingerprint 可由绑定载荷重算
- ✅ 条目 SEC-280-C 的 plan_fingerprint 可由绑定载荷重算
- ✅ A 复核仍为 READY（正常计划可进入下一阶段）
- ✅ B 复核变为 BLOCKED_DRIFT
- ✅ B 检测到最新版本移动
- ✅ B 受影响的批准字段为 status 与 owner
- ✅ B 漂移明细包含 status closed→reopened
- ✅ C 复核仍为 BLOCKED_MISSING_MATERIAL
- ✅ C 缺失字段明确为 material_ref
- ✅ 从磁盘重载 recovery-plan.json 后复核结论一致
- ✅ A 错误批准指纹被 approval_binding 层拒绝
- ✅ A 被拒后没有产生新版本（仍为事故版本 7）
- ✅ A 持匹配指纹的批准执行成功
- ✅ A 三个批准字段写入后逐字段校验通过
- ✅ A 当前行恢复为事故前好状态 confirmed/high/lin
- ✅ A 未批准字段 material_ref 未被触碰
- ✅ A 恢复新版本的差异与计划批准差异逐对一致
- ✅ A 恢复版本 whodunnit 记录批准人
- ✅ B 漂移闸门拒绝写入（即使指纹匹配）
- ✅ B 拒绝后最新版本仍是计划后的值班官版本 12
- ✅ C 缺项闸门拒绝整项写入
- ✅ C 拒绝后最新版本仍是事故版本 3
- ✅ C 收窄到可恢复字段后计划闸门 READY
- ✅ C 收窄范围执行成功且校验通过
- ✅ C 收窄恢复后 status=confirmed、severity=critical

> 每条断言的完整输入/输出证据保存在 `out/recovery-report.json` 的 `checks[].detail`。

## 可核对命令

```sh
# 重新运行三场景（重建本地 SQLite 测试表并产出本计划与 JSON 报告）
.feedback/recovery/run_local_check.sh

# 用保存的计划 JSON 对当前测试库重新做只读闸门复核
GEM_HOME=.feedback/vendor/ruby/4.0.0 ruby .feedback/recovery/recovery_plan.rb verify \
  --db .feedback/recovery/out/recovery_test.sqlite3 \
  --plan .feedback/recovery/out/recovery-plan.json

# 单独使用 reify 查看某历史版本可重建的字段（不写库）
GEM_HOME=.feedback/vendor/ruby/4.0.0 ruby .feedback/recovery/recovery_plan.rb reify \
  --db .feedback/recovery/out/recovery_test.sqlite3 --version-id <VERSION_ID>
```

也可直接用 `sqlite3 .feedback/recovery/out/recovery_test.sqlite3 'SELECT id,item_type,item_id,event,whodunnit,object,object_changes FROM versions ORDER BY id;'` 核对原始版本载荷。
