# 元数据刷新 × 对外字段批准 验收套件

对应任务 `FB-20261208-WORK-58605`（原题 `FB-20261130-SEC-JW-227`）。
验收“处理服务定期补齐图像尺寸和其他属性”后三条生命周期边界：

- **内部值**：本次提取器实际算出的新属性（`MetadataApproval::ExtractionLog`）。
- **模型存储**：从模型记录读回的真实保存值（`PhotoRecord` 的 `file_data` JSON 列与
  `metadata_attributes` 映射列 `file_width/file_height/file_color_profile`）。
- **公开结果**：共享预览实际输出（`MetadataApproval::PublicPreview` 只读
  `MetadataApproval::ApprovalLedger` 中已批准的不可变快照）。

套件不修改 `lib/`，全部基于仓库内真实契约组合：
`Shrine::Plugins::AddMetadata`（有序自定义提取块、块间 rewind）、
`Shrine::Plugins::RefreshMetadata`（整批提取成功后 `set(file)` 写回）、
`Shrine::Plugins::Model`（`set` 时写模型列）、
`Shrine::Plugins::MetadataAttributes`（元数据映射到模型列）与
`Shrine::Storage::Memory`。图像尺寸由纯 Ruby JPEG SOF 解析器从
`test/fixtures/image.jpg`（真实 JPEG，100×67 YCbCr）读取，无额外 gem 依赖。

## 运行

从仓库根目录，使用 `.feedback` 锁定环境：

```sh
# 验收测试（4 个用例，63 个断言）
.feedback/bundle-env exec ruby -Ilib -Itest test/acceptance/metadata_approval_lifecycle_test.rb

# 带三层对照证据的验收报告（19 项判定，退出码非 0 表示验收失败）
.feedback/bundle-env exec ruby -Ilib bin/metadata_approval_acceptance

# 与既有基线一起跑
.feedback/bundle-env exec ruby -Ilib -Itest -e 'ARGV.each { |path| require_relative path }' \
  test/attacher_test.rb \
  test/plugin/add_metadata_test.rb \
  test/acceptance/metadata_approval_lifecycle_test.rb
```

## 验收场景与不变量

| 场景 | 操作 | 必须成立的结论 |
| --- | --- | --- |
| 完整刷新 | `Attacher#refresh_metadata!`，尺寸项与色彩项均成功 | 内部日志含 `width=100, height=67, color_profile=YCbCr`；模型列与 `file_data` 读回全部新值；公开预览仍输出旧批准 v1（仅 `filename/size/mime_type`） |
| 部分失败（原生原子路径） | 第二项 `color_profile` 提取抛 `ExtractionInterrupted` | 异常上抛；第一项虽已计算，但整批未成功，模型保持刷新前状态；公开端仍是 v1 |
| 部分失败（逐项落库服务） | `MetadataBackfillService` 第一项经 `Attacher#add_metadata` 落库后，第二项中断 | 模型读回只有真实持久化的 `width/height`，无 `color_profile`；公开端仍是 v1，不用中间结果拼交付 |
| 新批准与旧快照复查 | 完整刷新后显式 `ledger.approve!(version: 2, agreed_fields: 六项)` | 公开端才输出完整 v2；`render_version(key, 1)` 始终可单独复查旧 v1 且内容不变；快照为冻结副本；部分失败资产台账仍只有 v1 |

核心安全语义：**提取/模型写回属于内部生命周期，批准快照属于对外生命周期**。
刷新成功或部分持久化都不会自动改变共享预览；只有下一次显式新批准才发布完整新快照，
已核准的旧输出按版本永久保留、可单独复查。

## 文件

- `metadata_approval_scenario.rb`：验收世界、JPEG 读取器、提取日志、批准台账、公开投影、
  最小模型记录与逐项补齐服务（无 Minitest 依赖，可被报告脚本复用）。
- `metadata_approval_lifecycle_test.rb`：Minitest 验收用例（遵循仓库 `describe/it` 风格）。
- `../../bin/metadata_approval_acceptance`：可执行对照报告脚本。
