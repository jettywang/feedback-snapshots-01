# 工单 WO-20261208-FB58606｜旧附件物理清理与保全证据演练

| 项 | 内容 |
| --- | --- |
| 题目 | FB-20261208-WORK-58606（旧附件清理：保全期原件的记录移除与底层删除顺序演练） |
| 演练时间（UTC） | 2026-12-07T16:42:00.627Z |
| 运行环境 | Ruby 4.0.7 / Shrine 3.11.1（仓库 `lib/` 真实代码） |
| 演练方式 | 本地 FileSystem 存储 + Shrine 真实删除路径；存储边界全量记账 |
| 执行角色 | 演练编排器（Shrine 实际路径）；交接后由 值班员·林岚 读回、核验、重试 |
| 工单状态 | `completed`
| 证据目录 | `drill/reports/`（本文件与 `work-order.json`、`events.jsonl` 同源） |

## 1. 一眼看清的顺序

本次演练把“记录移除”和“底层删除”拆成带序号的独立事件，工单时间线严格按执行顺序追加：

1. **记录移除先行**：普通附件 N1 的工单行先删除并写墓碑（`record_removed_committed`）；保全件 H1 先清空关联列并落盘（`record_association_detached`）。
2. **再进 Shrine 实际删除路径**：记录提交后调用与 ORM `after_destroy` 相同的 `Attacher#destroy_attached`（`shrine_destroy_entry_invoked`）。
3. **底层删除请求入账**：`Attacher#destroy → UploadedFile#delete → Storage#delete`，装饰器记录真实 `storage`、`storage_key` 与解析后的绝对 `requested_path`（`storage_delete_request` / `raw_source_delete_request`）。
4. **确认与读回**：N1 首删被安排为“收到请求后暂未确认”；值班员读回目录与保全回执，再按原存储键重试一次并核对完成项。

## 2. 演练结论（按对象报告）

- **T1 上传临时文件（与保全件同名）**（显示名 `保全同名附件-WO58606.dat`）：✅ 已完成 — 源路径已清理，上传副本在 ingest 存储保留
- **H1 保全中的已存附件（与临时源同名）**（显示名 `保全同名附件-WO58606.dat`）：🛡️ 保全完好 — 保全对象继续可读，摘要与保全回执一致，未发生物理删除
- **N1 允许清理的普通附件**（显示名 `普通可清理附件-WO58606.dat`）：✅ 已完成 — 首删请求已物理完成（确认丢失）；读回确认缺失，原键重试幂等

> 核对结论：顺序已在工单事件流中固定：记录移除/关联解除（record_*）→ Shrine 销毁入口（shrine_destroy_entry_invoked）→ 存储删除请求（storage_delete_request，含真实路径与存储键）→ 确认/读回/重试。 同名的 T1 临时源已按 delete_raw 边界清理；同名的 H1 保全对象凭独立存储键与保全回执继续可读，未按显示名误删。 N1 首删未确认后，值班员读回目录与保全回执并按原存储键重试：首次删除请求在存储侧已经完成物理移除，缺失的只是确认回执；值班员读回目录时该键已不存在，按原存储键重试命中 FileSystem#delete 的 ENOENT 幂等分支，本次重试为已完成项的幂等确认。

## 3. 同名显示名对照（显示名相同 ≠ 同一对象）

| 维度 | T1 上传临时文件 | H1 保全中的已存附件 |
| --- | --- | --- |
| 显示名称（metadata.filename） | `保全同名附件-WO58606.dat` | `保全同名附件-WO58606.dat`（完全相同） |
| 角色 | 上传结束待清理的原始源 | 保全期内的已存原件 |
| Shrine storage | `ingest` | `hold` |
| 存储键（Shrine id） | `ingest/wo58606/temp/15c06b52efb2.dat` | `hold/wo58606/preserved/d31f0e513d18.dat` |
| 绝对路径 | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/source-temp/保全同名附件-WO58606.dat`（源）／`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/ingest-store/ingest/wo58606/temp/15c06b52efb2.dat`（上传副本） | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/hold-store/hold/wo58606/preserved/d31f0e513d18.dat` |
| 保全回执 | 无 | `reports/hold-receipt.json` / `HOLD-20261208-58606` |
| 处置结果 | delete_raw 在上传后 `File.unlink` 源路径 | keep_files 令 `destroy?=>false`，门禁再拒删；对象可读、摘要一致 |

## 4. 完整工单时间线（事件流）

| # | 时间(UTC) | 事件 | 阶段 | 执行方 | 关键对象/键/路径与结果 |
| --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-07T16:42:00.634Z | 创建同名上传临时源 | upload_prepare | 演练编排器（Shrine 实际路径） | 显示名=`保全同名附件-WO58606.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/source-temp/保全同名附件-WO58606.dat`；size=216 |
| 2 | 2026-12-07T16:42:00.634Z | 存储上传（Shrine upload 边界） | storage_upload | 演练编排器（Shrine 实际路径） | 显示名=`保全同名附件-WO58606.dat`；键=`ingest/wo58606/temp/15c06b52efb2.dat`；结果=uploaded |
| 3 | 2026-12-07T16:42:00.634Z | delete_raw 上传后源文件清理（真实 unlink 路径） | source_cleanup_after_upload | 演练编排器（Shrine 实际路径） | 显示名=`保全同名附件-WO58606.dat`；键=`ingest/wo58606/temp/15c06b52efb2.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/source-temp/保全同名附件-WO58606.dat`；confirmed=true；源路径已实际 unlink |
| 4 | 2026-12-07T16:42:00.634Z | 存储上传（Shrine upload 边界） | storage_upload | 演练编排器（Shrine 实际路径） | 显示名=`保全同名附件-WO58606.dat`；键=`hold/wo58606/preserved/d31f0e513d18.dat`；结果=uploaded |
| 5 | 2026-12-07T16:42:00.635Z | 工单附件记录落盘 | record_store | 演练编排器（Shrine 实际路径） | 键=`hold/wo58606/preserved/d31f0e513d18.dat`；记录=WO-2026-1101-HOLD state=active |
| 6 | 2026-12-07T16:42:00.635Z | 解除保全件附件关联（记录移除并提交） | record_removal | 演练编排器（Shrine 实际路径） | 记录=WO-2026-1101-HOLD；先移除工单记录中的附件关联并提交；此时尚未调用任何底层删除 |
| 7 | 2026-12-07T16:42:00.635Z | 进入 Shrine 销毁入口 destroy_attached | shrine_destruction_path | 演练编排器（Shrine 实际路径） | destroy?=false；短路：不调用 UploadedFile#delete，存储侧无删除请求 |
| 8 | 2026-12-07T16:42:00.635Z | 保全件 detach 后真实 open 读回比对 | post_check | 演练编排器（Shrine 实际路径） | 键=`hold/wo58606/preserved/d31f0e513d18.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/hold-store/hold/wo58606/preserved/d31f0e513d18.dat`；exists=true；内容一致=true |
| 9 | 2026-12-07T16:42:00.635Z | 存储删除请求（真实 delete 边界，记录键与路径） | storage_delete_request | 演练编排器（Shrine 实际路径） | 键=`hold/wo58606/preserved/d31f0e513d18.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/hold-store/hold/wo58606/preserved/d31f0e513d18.dat`；dispatch=blocked_by_hold_gate；ack=refused；physical=false |
| 10 | 2026-12-07T16:42:00.635Z | 保全门禁控制探针（直接 Delete 被拒） | hold_control_verification | 演练编排器（Shrine 实际路径） | 键=`hold/wo58606/preserved/d31f0e513d18.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/hold-store/hold/wo58606/preserved/d31f0e513d18.dat`；blocked=true；held_exists=true |
| 11 | 2026-12-07T16:42:00.635Z | 存储上传（Shrine upload 边界） | storage_upload | 演练编排器（Shrine 实际路径） | 显示名=`普通可清理附件-WO58606.dat`；键=`clean/wo58606/normal/cbf665d1e8b5.dat`；结果=uploaded |
| 12 | 2026-12-07T16:42:00.636Z | 工单附件记录落盘 | record_store | 演练编排器（Shrine 实际路径） | 键=`clean/wo58606/normal/cbf665d1e8b5.dat`；记录=WO-2026-1102-CLEAN state=active |
| 13 | 2026-12-07T16:42:00.636Z | 普通附件工单记录移除（行删除+墓碑） | record_removal | 演练编排器（Shrine 实际路径） | 记录=WO-2026-1102-CLEAN；工单记录已移除并写墓碑；这是时间线上第一个完成的清理动作 |
| 14 | 2026-12-07T16:42:00.636Z | 进入 Shrine 销毁入口 destroy_attached | shrine_destruction_path | 演练编排器（Shrine 实际路径） | destroy?=true； |
| 15 | 2026-12-07T16:42:00.636Z | 存储删除请求（真实 delete 边界，记录键与路径） | storage_delete_request | 演练编排器（Shrine 实际路径） | 键=`clean/wo58606/normal/cbf665d1e8b5.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/clean-store/clean/wo58606/normal/cbf665d1e8b5.dat`；dispatch=executed_ack_withheld；ack=unconfirmed；physical=true |
| 16 | 2026-12-07T16:42:00.637Z | 普通附件首删：存储收到请求但暂未确认 | delete_ack_wait | 演练编排器（Shrine 实际路径） | 键=`clean/wo58606/normal/cbf665d1e8b5.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/clean-store/clean/wo58606/normal/cbf665d1e8b5.dat`；dispatch=executed_ack_withheld；ack=unconfirmed；error=Drill::DeleteAckPending |
| 17 | 2026-12-07T16:42:00.834Z | 值班员读回目录 | oncall_readback | 值班员·林岚 | findings={"temp_source_exists":false,"ingest_copy_exists":true,"held_object_exists":true,"held_sha_match":true,"normal_object_exists_before_retry":false} |
| 18 | 2026-12-07T16:42:00.834Z | 值班员读保全回执并逐项核验摘要 | oncall_readback | 值班员·林岚 | all_match=true |
| 19 | 2026-12-07T16:42:00.834Z | 存储删除请求（真实 delete 边界，记录键与路径） | storage_delete_request | 演练编排器（Shrine 实际路径） | 键=`clean/wo58606/normal/cbf665d1e8b5.dat`；路径=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/clean-store/clean/wo58606/normal/cbf665d1e8b5.dat`；dispatch=executed；ack=confirmed；physical=true |
| 20 | 2026-12-07T16:42:00.834Z | 值班员按原存储键重试一次 | retry_original_key | 值班员·林岚 | 键一致=true；ack=confirmed；幂等缺失键=true；final_exists=false |
| 21 | 2026-12-07T16:42:00.834Z | 值班员完成逐项核对与定稿 | reconciliation | 值班员·林岚 | 顺序已在工单事件流中固定：记录移除/关联解除（record_*）→ Shrine 销毁入口（shrine_destroy_entry_invoked）→ 存储删除请求（storage_delete_request，含真实路径与存储键）→ 确认/读回/重试。
同名的 T1 临时源已按 delete_raw 边界清理；同名的 H1 保全对象凭独立存储键与保全回执继续可读，未按显示名误删。
N1 首删未确认后，值班员读回目录与保全回执并按原存储键重试：首次删除请求在存储侧已经完成物理移除，缺失的只是确认回执；值班员读回目录时该键已不存在，按原存储键重试命中 FileSystem#delete 的 ENOENT 幂等分支，本次重试为已完成项的幂等确认。 |

## 5. 真正请求删除的路径与存储键

| 编号 | 事件 seq | 类型 | storage | 存储键 | 请求删除的绝对路径 | 处置/确认 | 物理结果 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| DR-001 | 3 | raw_source_delete_request | `ingest` | `ingest/wo58606/temp/15c06b52efb2.dat` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/source-temp/保全同名附件-WO58606.dat` | delete_raw File.unlink / 已确认 unlink | true |
| DR-002 | 9 | storage_delete_request | `hold` | `hold/wo58606/preserved/d31f0e513d18.dat` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/hold-store/hold/wo58606/preserved/d31f0e513d18.dat` | blocked_by_hold_gate / refused | false |
| DR-003 | 15 | storage_delete_request | `clean` | `clean/wo58606/normal/cbf665d1e8b5.dat` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/clean-store/clean/wo58606/normal/cbf665d1e8b5.dat` | executed_ack_withheld / unconfirmed | true |
| DR-004 | 19 | storage_delete_request | `clean` | `clean/wo58606/normal/cbf665d1e8b5.dat` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime/clean-store/clean/wo58606/normal/cbf665d1e8b5.dat` | executed / confirmed | true |

机读明细：`drill/reports/deletion-requests.json`；File 边界调用栈追踪：`drill/reports/file-unlink-trace.json`。

## 6. 值班员读回目录与保全回执

- 读回时间：2026-12-07T16:42:00.834Z（2026-12-08 00:42:00 +0800）；执行方：值班员·林岚
- 目录根：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58606/workspace/drill/runtime`
  - `source-temp/`：root_exists=true，文件数=0
  - `ingest-store/`：root_exists=true，文件数=1
  - `hold-store/`：root_exists=true，文件数=1
  - `clean-store/`：root_exists=true，文件数=0
  - `records/`：root_exists=true，文件数=2

关键对象读回：

| 对象 | 存储键 | 存在 | 大小 | sha256 |
| --- | --- | --- | --- | --- |
| 上传临时源（delete_raw 目标路径）（`保全同名附件-WO58606.dat`） | `—` | false | — | `—…` |
| 同名上传在 ingest 存储的副本（`保全同名附件-WO58606.dat`） | `ingest/wo58606/temp/15c06b52efb2.dat` | true | 216 | `a44ffa8de02d0981…` |
| 保全中的已存附件（应继续可读）（`保全同名附件-WO58606.dat`） | `hold/wo58606/preserved/d31f0e513d18.dat` | true | 243 | `721288e030e40d98…` |
| 普通附件（首删后状态待读回）（`普通可清理附件-WO58606.dat`） | `clean/wo58606/normal/cbf665d1e8b5.dat` | false | — | `—…` |

保全回执核验（`drill/reports/hold-receipt-verification.json`）：

| 回执条目 | 存储键 | 存在 | sha256 一致 | 大小一致 |
| --- | --- | --- | --- | --- |
| HRE-f1a3e284（保全同名附件-WO58606.dat） | `hold/wo58606/preserved/d31f0e513d18.dat` | true | true | true |

## 7. 按原存储键重试与完成项核对

- 原存储键：`clean/wo58606/normal/cbf665d1e8b5.dat`；重试键：`clean/wo58606/normal/cbf665d1e8b5.dat`；键一致：true
- 首删：dispatch=`executed_ack_withheld`，confirmation=`unconfirmed`，首请求物理删除=true
- 重试：seq=19，dispatch=`executed`，confirmation=`confirmed`，重试时键已缺失且 `FileSystem#delete` 幂等返回=true（File 边界 ENOENT 追踪=false），最终存在=false，错误=无
- 读回（重试前）普通附件存在：false

**核对判定**：首次删除请求在存储侧已经完成物理移除，缺失的只是确认回执；值班员读回目录时该键已不存在，按原存储键重试命中 FileSystem#delete 的 ENOENT 幂等分支，本次重试为已完成项的幂等确认。

**已经完成的项**：普通附件 N1 的底层删除（首次请求即已物理完成，确认丢失）

## 8. 演练使用的 Shrine 真实路径契约

| 环节 | 仓库内真实入口 | 本演练观测点 |
| --- | --- | --- |
| 上传后源文件清理 | `lib/shrine/plugins/delete_raw.rb:18` 覆盖 `_upload(delete: delete_raw?)`；`lib/shrine.rb:248` 的 ensure 执行 `File.unlink(io.path)` | T1 源路径消失，File 边界追踪到该 unlink 与 `shrine.rb` 帧 |
| 保全期解除关联 | `lib/shrine/plugins/keep_files.rb:8` 将 `Attacher#destroy?` 覆盖为 `false`；`lib/shrine/attacher.rb:201` `destroy_attached` 因此不调用 `destroy` | H1 的 attacher `destroy?=false`，存储无删除派发；另有存储层门禁拒删探针 |
| 记录移除后的底层删除 | `lib/shrine/plugins/activerecord.rb:48` after_commit(:destroy) → `activerecord_after_destroy` → `destroy_attached`；`lib/shrine/attacher.rb:210` `destroy` → `lib/shrine/uploaded_file.rb:201` `delete` | N1 事件顺序：record_removed → shrine_destroy_entry → storage_delete_request |
| 存储键→绝对路径与幂等 | `lib/shrine/storage/file_system.rb:85` `delete(id)` → `path(id)`（含越界防护，`file_system.rb:119`）→ `path.delete`，`Errno::ENOENT` 被吞（`file_system.rb:89`） | 记录每条请求的 key/path；原键重试命中 ENOENT 幂等分支 |

## 9. 复现命令

```sh
# 从仓库根目录（使用 .feedback 冻结依赖，无需外部服务）
.feedback/bundle-env exec ruby drill/run_drill.rb       # 编排：T1/H1/N1 首试，产出交接工单
.feedback/bundle-env exec ruby drill/oncall_reconcile.rb  # 值班员：读回+保全核验+原键重试+定稿
.feedback/bundle-env exec ruby drill/verify_drill.rb    # 独立验收探针（含两种未确认语义）
# 或一键顺序执行：sh drill/run_all.sh
```

演练现场文件保留在 `drill/runtime/`（`source-temp/`、`ingest-store/`、`hold-store/`、`clean-store/`、`records/`），可直接读回目录。

---
_本工单由 `drill/lib/drill.rb` 依据真实 Shrine 调用边界生成；所有路径、键、摘要均来自实际执行，而非模拟打印。_

