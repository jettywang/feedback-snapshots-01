# 附件清理保全演练（FB-20261208-WORK-58606）

用仓库内 **Shrine 3.11.1 的真实删除路径**演练“清理旧附件时，部分原件处于保全期”的处置顺序，
产出值班人可直接阅读的**工单**（`reports/work-order.md`）与全套机读证据。全程使用本地
`Shrine::Storage::FileSystem`，不访问任何外部服务、不依赖数据库或额外 gem。

## 场景与对象

三个对象共用/对照同一个显示名 `保全同名附件-WO58606.dat`（Shrine metadata `filename`），
但存储身份（storage + 存储键 + 绝对路径）互不相同——显示名相同绝不合并：

| 对象 | 角色 | Shrine 路径 | 处置 |
| --- | --- | --- | --- |
| T1 | 上传临时文件（源路径在 `runtime/source-temp/`） | `IngestShrine` + `delete_raw`，上传到 `:ingest`（键 `ingest/wo58606/temp/<hex>.dat`） | 上传结束后由 `delete_raw` 的 `File.unlink(io.path)` 清理源文件，真实请求路径入账 |
| H1 | 保全中的已存附件（旧工单 `WO-2026-1101-HOLD`） | `HoldShrine` + `keep_files`，存储 `:hold`（键 `hold/wo58606/preserved/<hex>.dat`） | 解除关联时 `Attacher#destroy?` 被 `keep_files` 覆盖为 `false`，不派发存储删除；另有存储层保全门禁拒删探针；对象持续可读、sha256 与保全回执一致 |
| N1 | 允许清理的普通附件（旧工单 `WO-2026-1102-CLEAN`） | `CleanShrine`（默认销毁策略），存储 `:clean`（键 `clean/wo58606/normal/<hex>.dat`） | 记录移除先行 → `destroy_attached → UploadedFile#delete → FileSystem#delete`；首删被安排为“收到请求后暂未确认”；值班员读回后按**原存储键**重试一次并核对 |

## 运行方式

所有命令均从**仓库根目录**执行。冻结依赖入口见 `.feedback/bundle-env`（与题目 baseline 同一环境）：

```sh
# 方式一：两阶段角色演练（推荐，能看到“交接—值班员读回—重试”的分工）
.feedback/bundle-env exec ruby drill/run_drill.rb          # 阶段一：编排器执行 T1/H1/N1 首试，写交接文件
.feedback/bundle-env exec ruby drill/oncall_reconcile.rb   # 阶段二：值班员读回目录/保全回执 → 原键重试 → 定稿工单

# 方式二：一键顺序执行（阶段一 + 阶段二 + 验收探针）
sh drill/run_all.sh

# 独立验收探针：隔离临时目录跑两种“未确认”语义并断言全部不变量
.feedback/bundle-env exec ruby drill/verify_drill.rb       # 退出码 0 = 全部通过；回执 reports/acceptance-receipt.json
```

仅用系统 Ruby 也可运行（脚本会自行把仓库 `lib/` 加入 `$LOAD_PATH`，演练只用标准库 + Shrine）：

```sh
ruby drill/verify_drill.rb
```

重复运行会清空并重建 `drill/runtime/` 与 `drill/reports/` 中的工单产物，每次生成新的随机存储键，
因此报告中的键/路径与当次 `runtime/` 现场严格对应。

### “暂未确认”的两种语义

- 默认 `DRILL_PENDING_MODE=ack_loss`（主工单语义）：存储**已执行**底层删除，但扣下确认并抛
  `Drill::DeleteAckPending`（模拟删除应答丢失/超时）。值班员读回目录发现该键已不存在，
  按原键重试时 `FileSystem#delete` 对缺失键 `rescue Errno::ENOENT` 幂等返回——核对结论是
  **N1 的物理删除在首次请求时已经完成，缺失的只是确认**。
- `DRILL_PENDING_MODE=deferred`：存储只登记请求、不触达底层删除（请求排队未执行）。
  值班员读回时对象仍在，原键重试才真正删除。`verify_drill.rb` 会在隔离目录中把两种语义各跑一遍并断言各自的核对结论。

## 工单怎么读

- `reports/work-order.md`：值班员工单。第 1 节是顺序链；第 4 节是带序号的完整事件时间线
  （`record_removed_committed` / `record_association_detached` → `shrine_destroy_entry_invoked`
  → `storage_delete_request` → 读回/重试）；第 5 节是 `DR-001…` 删除请求明细表；
  第 6 节是目录读回与保全回执核验；第 7 节是原键重试与“哪一项已完成”的判定；第 8 节绑定 Shrine 源码契约。
- `reports/work-order.json` / `reports/events.jsonl`：同一事件账本的机器可读形式（跨两进程续跑）。
- `reports/deletion-requests.json`：所有真正到达删除边界的请求，含 `storage`、`storage_key`、
  解析后的绝对 `requested_path`、dispatch/confirmation/physical_deletion。
- `reports/file-unlink-trace.json`：`File.delete`/`File.unlink` 边界追踪与调用栈
  （可看到 delete_raw 的 unlink 归因到 `lib/shrine.rb:252` 的 `Shrine::InstanceMethods#_upload`）。
- `reports/directory-readback.json`：值班员对 `runtime/` 各存储根的枚举与四个关键对象的存在性/大小/sha256。
- `reports/hold-receipt.json`：保全回执（`HOLD-20261208-58606`，逐条键/路径/摘要 + `receipt_digest`）；
  `reports/hold-receipt-verification.json` 是值班员读回后的逐项重算比对。
- `reports/retry-verification.json`：重试请求、原键一致性、`FileSystem` 观测
  （`existed_before_delete` / `returned_normally` / `enoent_rescued_by_shrine`）与逐项结论。
- `reports/handoff.json`：阶段一交给值班员的结构化交接（原存储键、路径、首删确认状态、下一命令）。
- `reports/acceptance-receipt.json`：`verify_drill.rb` 的 48 项检查回执（两种语义 + 仓库契约 + 交付物一致性）。
- `runtime/`：演练实际文件现场（最终态：`hold-store/` 保全件在位、`ingest-store/` 上传副本在位、
  `clean-store/` 普通件已清空、`source-temp/` 临时源已清空、`records/` 留 H 关联解除行与 N 墓碑）。

值班员也可以用原生命令独立读回，例如：

```sh
shasum -a 256 drill/runtime/hold-store/hold/wo58606/preserved/*.dat   # 与 hold-receipt.json 的 sha256 比对
find drill/runtime/clean-store -type f                                  # 普通附件应为空
cat drill/runtime/records/WO-2026-1102-CLEAN.tombstone.json            # 记录移除墓碑
```

## 绑定的 Shrine 真实契约

- `lib/shrine/plugins/delete_raw.rb:18`：`_upload(io, delete: delete_raw?, **)` 向基类传 `delete`。
- `lib/shrine.rb:248`（`_upload` 的 ensure）：`File.unlink(io.path) if delete && io.respond_to?(:path) …`——上传结束后的源文件清理边界。
- `lib/shrine/plugins/keep_files.rb:8`：`AttacherMethods#destroy? => false`——保全期解除关联时的销毁入口短路。
- `lib/shrine/attacher.rb:201` `destroy_attached` → `lib/shrine/attacher.rb:210` `destroy` →
  `lib/shrine/uploaded_file.rb:201` `delete` → `lib/shrine/storage/file_system.rb:85` `delete(id)`：
  `path(id)` 解析绝对路径（`file_system.rb:119` 含越界防护）后 `path.delete`，并在 `file_system.rb:89` 吞掉 `Errno::ENOENT`。
- 记录先于物理删除的顺序对应 ORM 契约：`lib/shrine/plugins/activerecord.rb:48`
  `after_commit on: :destroy` → `activerecord_after_destroy` → `destroy_attached`。

## 代码结构

- `drill/lib/drill.rb`：全部演练机制（`Ledger` 工单账本、`DeletionTrace` File 边界追踪、
  `InstrumentedStorage` 记账/未确认故障注入/保全门禁、`ObservedFileSystem` ENOENT 幂等观测、
  `HoldRegistry` 回执、`Readback` 目录读回、`WorkOrderRenderer` 工单渲染、`Session` 两阶段编排、`Verifier` 验收）。
- `drill/run_drill.rb`、`drill/oncall_reconcile.rb`、`drill/verify_drill.rb`：三个可执行入口。
- 本演练不修改 Shrine 库代码与既有测试；`test/attacher_test.rb`、`test/plugin/add_metadata_test.rb` baseline 保持全绿。
