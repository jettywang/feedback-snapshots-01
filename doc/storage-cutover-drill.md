# 附件存储双实现切换：离线迁移演练与真实落点核验

任务编号：`FB-20261208-WORK-58607`（双存储切换查明真实读取落点）。

场景：附件存储要换一套实现。切换后 `:store` 默认键指向新一代存储；历史附件的 Shrine 记录里仍写着旧的 `storage: "store"` 与同一个键名，而新旧两套存储里恰好存在**键名相同、内容不同**的正常附件。要求：

- 历史记录只能在**明确获准的映射**下打开旧字节，不能按“找到一个同名候选”猜测回退；
- 切换后新写的附件必须落在**正式切换目标**（新实现）；
- 有一份可离线运行的迁移演练，在新旧共存时逐条记录 `open` / `url` / 写入到底走了哪里；
- 暂停切换后，把旧版本和刚保存的版本各重读一次，核对落点、内容，以及哪条映射仍待确认。

## 机制对照（落在仓库既有契约上）

- `lib/shrine/plugins/default_storage.rb`：`store` 是默认存储键；正式切换就是把 `Shrine.storages[:store]` 重绑到新存储实现，历史记录的序列化数据不变。
- `lib/shrine/uploaded_file.rb`：`UploadedFile#open` / `#url` / `#exists?` 都按 `storage_key` 经 `Shrine.find_storage` 解析。旧记录数据仍是 `{"storage"=>"store","id"=>KEY}`，重绑后朴素读取会落到新存储——这就是风险入口。
- `lib/shrine/plugins/fallback_storage.rb`：存在性优先回退（主存储 `exists?` 命中就不再看 fallback）。同键异内容时，它会把新字节交给旧记录。本演练把它作为**反例**原样复现。
- 新增 `lib/shrine/plugins/approved_mapping.rb`：只认离线台账中 `status: "approved"` 且坐标（`source_storage` + `key`）精确匹配的映射，把 `open`/`url`/`exists?` 显式重定向到 `target_storage`；`pending_confirmation` 候选永远不参与读取。
- 新增 `lib/shrine/storage/cutover_file_system.rb`：新一代正式目标 `Shrine::Storage::CutoverFileSystem`，与旧 `Shrine::Storage::FileSystem` 相比使用不同布局（`<root>/blobs/<key>`）、不同 URL 前缀（`/cutover-v2/...`）和追加式完整性审计（`<root>/_cutover/audit.jsonl`，记录 SHA-256/大小）。
- 迁移套件 `lib/shrine/cutover/`：`MappingLedger`（映射台账 + 摘要校验）、`CutoverSwitch`（`active`/`paused` 离线状态）、`RecordingStorage`（存储调用逐条 JSONL 记录）、`RecordLog`、`Drill`（编排 + 报告）。

## 交付文件

- 演练入口：`bin/storage_cutover_drill`
- 编排与报告：`lib/shrine/cutover/drill.rb`，套件入口 `lib/shrine/cutover.rb`
- 获准映射插件：`lib/shrine/plugins/approved_mapping.rb`
- 新存储实现：`lib/shrine/storage/cutover_file_system.rb`
- 测试：`test/storage/cutover_file_system_test.rb`、`test/plugin/approved_mapping_test.rb`、`test/cutover_drill_test.rb`、`test/cutover_switch_test.rb`
- 本次实跑原始产物快照：`doc/storage-cutover-evidence/`（`drill-report.md`、`actions.jsonl`、`mapping-ledger.json`、`switch-state.json`）

## 短演练步骤

```sh
# 0) 离线依赖（.feedback/vendor 已随仓库提供，通常无需安装）
env BUNDLE_FROZEN=true .feedback/bundle-env install --quiet

# 1) 运行离线演练（18 项断言式检查全过则退出码 0）
.feedback/bundle-env exec ruby -Ilib bin/storage_cutover_drill
#   系统 Ruby 亦可：ruby -Ilib bin/storage_cutover_drill
#   自定义工作目录：... bin/storage_cutover_drill --workdir=$TMPDIR/cutover

# 2) 看报告与原始逐条记录
#    tmp/storage-cutover-drill/drill-report.md
#    tmp/storage-cutover-drill/actions.jsonl
#    tmp/storage-cutover-drill/mapping-ledger.json
#    tmp/storage-cutover-drill/switch-state.json

# 3) 跑自动化不变量测试
.feedback/bundle-env exec ruby -Ilib -Itest -e 'ARGV.each { |path| require_relative path }' \
  test/storage/cutover_file_system_test.rb \
  test/plugin/approved_mapping_test.rb \
  test/cutover_drill_test.rb \
  test/cutover_switch_test.rb
```

演练自动按 7 步执行：装配双存储 → 同键异内容播种 → 旧记录走获准映射 → 新写走正式目标 → `fallback_storage` 反例 → 暂停切换并持久化 → 暂停后各重读一次并核对映射状态。

## 本次实跑记录

以下为 2026-12-08 在本仓库（Ruby 4.0.7，`.feedback` 离线 bundle）的真实运行结果；工作目录 `tmp/storage-cutover-drill/`（绝对路径见 `doc/storage-cutover-evidence/actions.jsonl`）。三个内容身份：

| 版本 | 键 | SHA-256 | 字节 |
| --- | --- | --- | --- |
| 旧存储旧字节（已批准） | `reports/normal-attachment.txt` | `56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56` | 250 |
| 新存储同名候选（待确认） | `reports/normal-attachment.txt` | `f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349` | 275 |
| 切换后刚保存版本 | `reports/post-cutover-note.txt` | `9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298` | 218 |

拓扑落点：旧实现 `Shrine::Storage::FileSystem`（prefix `legacy`）注册为 `:legacy`，物理根 `tmp/storage-cutover-drill/old-store/legacy`；新实现 `CutoverFileSystem`（`cutover_file_system_v2`）注册为正式键 `:store`，物理根 `tmp/storage-cutover-drill/new-store`，对象布局 `blobs/<key>`。

### 写入记录（`storage.upload`，摘自 `actions.jsonl`）

| seq | 存储/实现 | 键 | 实际落点（仓库相对路径） | SHA-256 |
| --- | --- | --- | --- | --- |
| 4 | `legacy` / `FileSystem` | `reports/normal-attachment.txt` | `tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` | `56b250a1…19b56` |
| 5 | `new` / `cutover_file_system_v2` | `reports/normal-attachment.txt` | `tmp/storage-cutover-drill/new-store/blobs/reports/normal-attachment.txt` | `f5f122fd…66d349` |
| 19 | `new` / `cutover_file_system_v2` | `reports/post-cutover-note.txt` | `tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt` | `9226f507…f00298` |

seq 19 的原始写入记录（含 Shrine 上传元数据）：

```json
{"seq":19,"kind":"storage.upload","storage":"new","storage_impl":"cutover_file_system_v2",
 "key":"reports/post-cutover-note.txt",
 "landing_path":"…/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt",
 "sha256":"9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298","size":218,
 "options":{"shrine_metadata":{"filename":"post-cutover-note.txt","size":218,"mime_type":"text/plain"}}}
```

新存储自己的审计文件 `tmp/storage-cutover-drill/new-store/_cutover/audit.jsonl` 同步追加了两条写记录（含路径、摘要、大小、UTC 时间）。

### URL 记录（`storage.url`）

| seq | 触发动作 | 存储 | 键 | 实际生成 URL |
| --- | --- | --- | --- | --- |
| 12 | 旧记录活跃期经获准映射 | `legacy` | `reports/normal-attachment.txt` | `/legacy/reports/normal-attachment.txt` |
| 20 | 新写附件保存后 | `new`（`:store`） | `reports/post-cutover-note.txt` | `/cutover-v2/reports/post-cutover-note.txt` |
| 28 | 反例 `fallback_storage` | `new` | `reports/normal-attachment.txt` | `/cutover-v2/reports/normal-attachment.txt` |
| 36 | 暂停后重读旧版本 | `legacy` | `reports/normal-attachment.txt` | `/legacy/reports/normal-attachment.txt` |
| 41 | 暂停后重读刚保存版本 | `new`（`:store`） | `reports/post-cutover-note.txt` | `/cutover-v2/reports/post-cutover-note.txt` |

### open 记录（`storage.open`，实际打开的文件）

| seq | 动作 | 存储 | 实际打开路径（仓库相对） | 读到摘要 |
| --- | --- | --- | --- | --- |
| 13 | 旧记录·获准映射（活跃期） | `legacy` | `tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` | `56b250a1…19b56` |
| 30 | 反例·`fallback_storage` | `new` | `tmp/storage-cutover-drill/new-store/blobs/reports/normal-attachment.txt` | `f5f122fd…66d349`（错给旧记录） |
| 37 | 暂停后重读·旧版本 | `legacy` | `tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` | `56b250a1…19b56` |
| 42 | 暂停后重读·刚保存版本 | `new` | `tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt` | `9226f507…f00298` |

### 关键判定记录

旧记录 `feedback_attachments:att-1001` 的 Shrine 数据全程保持历史形态 `{"id":"reports/normal-attachment.txt","storage":"store"}`。活跃期读取事件（seq 17）：

```json
{"seq":17,"kind":"drill.read","actor":"feedback_attachments:att-1001",
 "route":"approved_mapping:map-old-record-approved","mapping_status":"approved",
 "shrine_storage_key":"store","served_storage":"legacy",
 "url":"/legacy/reports/normal-attachment.txt",
 "landing_path":"…/old-store/legacy/reports/normal-attachment.txt",
 "sha256":"56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56",
 "content_matches_approval":true}
```

存在性回退反例（seq 32，独立 Shrine 子类装载 `plugin :fallback_storage, store: :legacy`）：

```json
{"seq":32,"kind":"drill.negative_control",
 "mechanism":"fallback_storage, store: :legacy (primary :store checked first by existence)",
 "historical_coordinates":"store/reports/normal-attachment.txt",
 "url":"/cutover-v2/reports/normal-attachment.txt",
 "served_storage":"new","served_sha256":"f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349",
 "approved_old_sha256":"56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56",
 "misrouted":true}
```

这复现了题面反例：两处同名键内容不同，按存在性/优先级会把新候选（`f5f1…`）当成旧记录的回退结果；**只找到一个同名候选不能证明可以回退**。

### 暂停切换后的两次重读

`switch-state.json` 已落盘为 `{"mode":"paused", ...}` 并可重新加载。暂停后用全新 `UploadedFile` 各重读一次（全流程仅此两次暂停期字节读取）：

| 重读对象 | 路由 | 落点 | 内容核对 |
| --- | --- | --- | --- |
| 旧版本 `att-1001` / `KEY` | `approved_mapping:map-old-record-approved` → `:legacy`（seq 36 url / seq 37 open / seq 40 reread） | `old-store/legacy/reports/normal-attachment.txt` | SHA `56b250a1…19b56`，与批准映射一致 ✅ |
| 刚保存版本 `att-2002` / `post-cutover-note.txt` | 由写入回执 `@saved_file.data` 重建，`storage=store` → 正式新目标（seq 41 url / seq 42 open / seq 45 reread） | `new-store/blobs/reports/post-cutover-note.txt` | SHA `9226f507…f00298`，与写入回执一致 ✅ |

暂停只冻结切换决策；已批准映射和已写对象的持久化坐标不受开关影响，落点与内容均不变。

### 哪个映射仍待确认

`mapping-ledger.json` 共 3 行：

| 映射 ID | 坐标 | 目标 | 状态 | 说明 |
| --- | --- | --- | --- | --- |
| `map-old-record-approved` | `store` / `reports/normal-attachment.txt` | `legacy` | `approved` | 旧记录 att-1001 的原批准读法，含旧字节 SHA-256 |
| `map-same-key-new-candidate-pending` | `store` / `reports/normal-attachment.txt` | `store`（新实现） | `pending_confirmation` | **仍待确认**：离线盘点发现的新存储同名候选，摘要 `f5f122fd…` 与批准旧字节 `56b250a1…` 不同 |
| `map-new-write-receipt` | `store` / `reports/post-cutover-note.txt` | `store` | `write_confirmed` | 新写附件由真实 upload 记录生成的回执 |

待确认行 `map-same-key-new-candidate-pending` 在任何读取路径中都不会被采纳（插件只匹配 `approved`）；它需要存储负责人核对内容身份后才能审批或拒绝。演练检查 `pending-mapping-still-awaiting-confirmation` 验证：pending 恰有一条、其摘要等于新候选、而旧读取的权威映射仍是 `map-old-record-approved`。

## 自动化验证

- 新增测试 20 个（存储契约/linter、获准映射路由与 pending 隔离、fallback 反例对照、开关持久化、端到端演练产物与不变量）全部通过。
- 相邻既有测试与任务基线共 189 个运行 / 280 断言全部通过：`test/plugin/fallback_storage_test.rb`、`test/plugin/default_storage_test.rb`、`test/storage/file_system_test.rb`、`test/attacher_test.rb`、`test/plugin/add_metadata_test.rb`。
- 演练脚本自身 18 项检查全部 `PASS`，退出码 0；系统 Ruby 4.0.7 与 `.feedback/bundle-env` 两种方式均可离线运行。

## 接入真实应用的最小形态

```ruby
require "shrine/cutover"

ledger = Shrine::Cutover::MappingLedger.load("config/storage-mapping-ledger.json")

CutoverShrine = Class.new(Shrine)
CutoverShrine.storages[:legacy] = Shrine::Storage::FileSystem.new("storage/old", prefix: "legacy")
CutoverShrine.storages[:store]  = Shrine::Storage::CutoverFileSystem.new("storage/new")
CutoverShrine.plugin :approved_mapping, ledger: ledger
```

上线要点：

1. 切换前先跑离线盘点，把历史记录坐标与旧存储目标写成映射行；只有核对过内容身份（SHA-256）并由负责人批准的行才置 `approved`。
2. 切换时把 `:store` 重绑到新实现；新记录正常走 `:store`，其 Shrine JSON 自带 `storage:"store"` 与新键，按正常路径读取。
3. 暂停切换用 `CutoverSwitch#pause!` 持久化；写入入口调用 `CutoverSwitch#assert_writes_allowed!` 冻结新写入，读取侧继续按 approved 映射与写入回执解析。
4. 回滚不等于“按同名键再找一次”：回滚依赖台账中已批准/已确认的实际映射；未确认的同名候选始终保持 `pending_confirmation`。
