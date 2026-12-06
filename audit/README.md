# 媒体类型证据审计（FB-20261207-WORK-58603）

本目录是一道“问题排查与诊断”题的可复现取证产物。它用仓库里**真实的 Shrine 接入与恢复代码**
+ 本地 FileSystem 缓存，回答三个问题：

1. 旧记录里看到的 `mime_type` 出现在接入（intake）的哪一步；
2. 审阅人凭什么判断这个值“在当时”真的经过内容检测，而不是客户端自述；
3. 已验证原附件与同名替换件对账时，如何让检测替身出现一次无结果，同时仍能复查原证据，
   并把“新的自述类型”和“实际检测结论”分开。

## 结论速览

- 保存的媒体类型是在上传主流程 `Shrine#upload` 中由 `get_metadata` → `extract_metadata`
  生成并写入 `metadata["mime_type"]` 的（`lib/shrine.rb:211`、`lib/shrine.rb:232`）。
- 不加载 `determine_mime_type` 插件时，该字段直接取自上传 IO 的 `Content-Type`
  （`lib/shrine.rb:265`），Shrine 自己会告警“可能不是真实类型”；加载插件后，
  `extract_mime_type` 被替换为分析器调用，默认 `:file` 分析器把字节通过 stdin 交给
  `file --mime-type --brief -` 读魔数（`lib/shrine/plugins/determine_mime_type.rb:70`、
  `lib/shrine/plugins/determine_mime_type.rb:94`）。
- 序列化后它只是附件 JSON 里的一个字符串（`lib/shrine/uploaded_file.rb:222`），
  读取入口是 `UploadedFile#mime_type`（`lib/shrine/uploaded_file.rb:67`），
  `validate_mime_type_inclusion` 等校验消费的也正是这个字段
  （`lib/shrine/plugins/validation_helpers.rb:172`）。
- 字符串本身**不是检测证据**：它可能来自请求头自述、`add_metadata` 任意写入，
  或从旧记录合并而来。能证明“当时真的检测过”的是检测事件链：分析器被调用、
  读到的字节及其 SHA-256、返回值/完成状态、以及当时打开的存储文件版本。
- 恢复旧记录时，`restore_cached_data` 在 `Attacher#attach_cached` 的 `cached` 步骤挂钩
  （`lib/shrine/plugins/restore_cached_data.rb:14`），调用
  `UploadedFile#refresh_metadata!`（`lib/shrine/plugins/refresh_metadata.rb:15`）
  **重新打开当前缓存文件并重新检测**，再把刷新结果合并进旧 metadata。因此验证值必须
  绑定到具体附件版本 `(storage, id, sha256)`，而不能只绑定文件名或旧字符串。
- 实测还确认一个危险语义：当刷新检测返回 `nil`（无结果）时，合并会把恢复后的
  `mime_type` 覆盖成 `nil`（报告断言 `act3.no_result_refreshed_metadata_to_nil`）。
  所以“探测无结果”只能记为“未定”，绝不能借用同名旧版本的 `image/png` 充当结论。

## 运行方式

环境沿用仓库自带的 `.feedback` 冻结 bundle（仅 minitest/mocha/down 等，无需外部服务；
魔数检测调用系统 `/usr/bin/file`，macOS 自带 5.41）。

```sh
# 完整三幕审计：打印中文报告，21 项断言全过则退出码 0
.feedback/bundle-env exec ruby -Ilib audit/media_type_evidence_audit.rb

# 自定义本地证据库目录，并额外写出机器可读 JSON
.feedback/bundle-env exec ruby -Ilib audit/media_type_evidence_audit.rb \
  --root "$TMPDIR/mt-audit" --json "$TMPDIR/evidence.json"

# 可重复的 minitest 回归（5 个用例 / 54 个断言）
.feedback/bundle-env exec ruby -Ilib -Itest -e \
  'ARGV.each { |path| require_relative path }' \
  test/audit/media_type_evidence_audit_test.rb
```

最近一次完整运行的输出保存在 `audit/media-type-evidence-report.txt`（21/21 通过）。

## 场景设计（与题面逐条对应）

`audit/media_type_evidence_audit.rb` 是一个可 require 的库 + CLI，核心部件：

- `MediaTypeEvidenceAudit::Fixtures`：用 stdlib（`Zlib`）生成两个字节不同的合法
  1×1 PNG（红/蓝），以及一份冒充 `report.png` 的纯文本替换件。
- `EvidenceLedger`：记录四类可观测证据——探测器调用、存储 `open`、值读取顺序、
  版本绑定，以及断言结果；可序列化为 JSON 供事后复查。
- `RecordingDetector`：检测替身。它是配置给 `determine_mime_type` 的 callable 分析器，
  每次调用记录目标、IO 类、实际读取字节数、SHA-256、真实 `file` 魔数结论、脚本返回值
  与完成状态；可按目标脚本化返回队列（替换件的 `c-repl-restore` 被脚本设为 `[nil]`，
  即恰好一次无结果）。
- `AuditedFileSystem < Shrine::Storage::FileSystem`：记录每次 `open(id)` 的完整路径，
  对应“探测器是否真正打开当前文件”。
- `VersionBinding`：把每个展示类型值绑定到 `(act, tag, version, display_name, storage,
  id, disk_path, content_sha256)`，并保留接入值、旧记录 JSON、恢复值、报告复查值与
  读取序列。
- `Scenario` / `TextReport`：执行三幕并渲染报告。

### 第一幕：自述通道对照

用**不加载** `determine_mime_type` 的上传器处理一份纯文本 IO，其
`original_filename="declared.png"`、`content_type="image/png"`。结果保存的
`metadata["mime_type"] == "image/png"`，并捕获到 Shrine 关于 Content-Type 不可信的
告警。这证明：没有检测痕迹时，保存字段与“客户端自述”无法区分。

### 第二幕：两份同类型本地缓存附件 + 恢复观测

- `alpha.png`（红 PNG，sha `f2b834bc…`）与 `beta.png`（蓝 PNG，sha `864da1a4…`）
  分别经完整接入上传到本地 `cache`（FileSystem），接入探测器都完成并得到 `image/png`；
  各自的 `file.data.to_json` 作为“旧记录”落盘保留。
- 用全新的 `Attacher` 对旧 JSON 调 `assign`（即生产中从数据库列恢复缓存附件的路径），
  `restore_cached_data` 触发 `refresh_metadata!`。
- 观测断言（每一份）：
  - 恢复期间 `AuditedFileSystem#open` 打开的正是该版本当前 `id` 的文件；
  - 探测器调用读到的字节 SHA-256/大小与磁盘版本绑定值完全一致
    （`detector_read_current_bytes`）；
  - 检测完成、无异常、返回 `image/png`（`detection_completed`）；
  - 报告值读取序列中该版本**最后一次**读取是恢复后重新检测的 `image/png`
    （`last_read_value_is_redetected_type`）。
- 两份附件展示类型相同，但 `id` 与内容哈希不同，证明“同值类型”不能作为版本身份。

### 第三幕：已验证原附件 vs 同名替换件对账

- 原附件 `C1-original`：文件名 `report.png`，绿色合法 PNG（v1，sha `b0b7323c…`），
  接入检测 `image/png`，证据链完整，标记 `verified`。
- 替换件 `C2-replacement`：同名 `report.png`，内容是 97 字节纯文本，上传侧自述
  `Content-Type: image/png`（`declared_type="image/png"`）；接入探测器从字节得出
  `text/plain`。
- 恢复替换件旧元数据时，检测替身 `c-repl-restore` 按脚本返回 **一次 `nil`（无结果）**；
  该次调用仍记录了所读 97 字节的 sha 与真实魔数 `text/plain`；由于 refresh 合并语义，
  恢复后的 `mime_type` 为 `nil`。
- 随后报告**先复查原证据**：对原记录反序列化出的 `UploadedFile` 直接调用
  `AuditUploader.determine_mime_type`，重新打开 v1 缓存文件（open seq 18），
  得到 `image/png`，且复查 sha 与 v1 绑定/接入哈希一致；该调用序号晚于替换件的
  无结果调用（seq 16 → 原复查 seq 19），证明一次无结果不影响原证据复查。
- 报告再独立探测替换件当前字节，得到 `text/plain`（sha 与 v2 一致），与自述
  `image/png` 冲突，判定 `declared_type_contradicts_detection`。
- 对账断言确保报告没有把原附件的 `image/png` 借给替换件：两个版本同名但 `id`/sha 不同，
  替换件结论始终绑定自己的字节。

## 给审阅人的取证清单

在真实系统里复查同类问题时，建议要求每条附件记录至少能对齐以下证据（本审计的
ledger 即按此结构输出 JSON）：

1. 附件版本身份：`storage` + 存储 `id` + 内容 SHA-256（而不只是文件名）；
2. 接入时的检测事件：分析器名称、是否实际读取 IO、读取字节哈希、返回类型、
   是否完成/报错、`mime_type.shrine`  instrumentation 事件与耗时；
3. 自述类型单独字段：客户端 `Content-Type` / 扩展名声明，不与检测结论共用一个字段；
4. 恢复/刷新事件：恢复时是否重新 `open` 当前缓存文件、重新检测的结果与合并策略；
5. 无结果处理：探测返回 `nil`/异常时应标记“未定/需人工复查”，不得回退借用同名旧版本
   或请求头声明值。

## 变更文件

- 新增 `audit/media_type_evidence_audit.rb`：审计场景库 + CLI（不修改 `lib/` 任何
  Shrine 源码，所有观测都通过插件公开机制与存储/分析器接缝完成）。
- 新增 `test/audit/media_type_evidence_audit_test.rb`：上述不变量的 minitest 回归。
- 新增 `audit/media-type-evidence-report.txt`：一次完整运行的实测输出。
- 新增本说明 `audit/README.md`。
