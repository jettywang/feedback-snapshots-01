# 双存储切换离线演练记录

- 任务：FB-20261208-WORK-58607（附件存储换实现，核验每个动作的真实落点）
- 生成时间（UTC）：2026-12-07T16:30:51.860Z
- 工作目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill`
- 结束时切换状态：`paused`（paused=已暂停切换）
- 总体结果：**PASS**（18/18 项检查通过）

## 短演练步骤

1. 准备离线环境 — 使用 .feedback/bundle-env 的 vendor gems，无需网络或外部服务。
2. 放置同键异内容 fixtures — 旧 FileSystem 与新 CutoverFileSystem 各写一个键为 reports/normal-attachment.txt、摘要不同的正常附件。
3. 旧记录走明确获准映射 — 历史 Shrine 数据仍是 storage=store + reports/normal-attachment.txt；approved_mapping 插件把 open/url 重定向到 :legacy 并校验摘要。
4. 新写附件走正式切换目标 — 通过 :store 上传器写入 reports/post-cutover-note.txt，落点为新 CutoverFileSystem，生成写入回执。
5. 运行存在性回退反例 — 用 fallback_storage 对同一历史数据读取，证明按同名候选/存在性会取到新字节。
6. 暂停切换并持久化状态 — CutoverSwitch 写入 switch-state.json mode=paused；读取路由不依赖切换开关。
7. 暂停后各重读一次 — 分别重读旧版本（获准映射→旧字节）与刚保存版本（持久化数据→新目标），核对落点、内容与待确认映射。

复现命令（离线，使用仓库自带 vendor）：

```sh
.feedback/bundle-env exec ruby -Ilib bin/storage_cutover_drill
```

## 拓扑：新旧两套存储

| 角色 | Shrine 键 | 实现 | 物理根/布局 | URL 前缀 |
| --- | --- | --- | --- | --- |
| 旧（历史已批准读法） | `legacy` | Shrine::Storage::FileSystem | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy` | `/legacy` |
| 新（正式切换目标） | `store` | cutover_file_system_v2 | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store`（布局 `blobs/<key>`） | `/cutover-v2` |

同键异内容 fixtures：键 `reports/normal-attachment.txt`

| 版本 | SHA-256 | 内容首行 |
| --- | --- | --- |
| 旧存储旧字节（批准） | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | `[legacy-fs-v1] historical attachment bytes` |
| 新存储同名候选（待确认） | f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 | `[cutover-fs-v2] same-key duplicate candidate` |
| 切换后新写入 | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | `[cutover-fs-v2] freshly written attachment` |

## 写入记录（storage.upload）

| seq | 存储 | 键 | 实际落点路径 | SHA-256 | 字节 |
| --- | --- | --- | --- | --- | --- |
| 4 | legacy | `reports/normal-attachment.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 250 |
| 5 | new | `reports/normal-attachment.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/normal-attachment.txt` | f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 | 275 |
| 19 | new | `reports/post-cutover-note.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt` | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | 218 |

## URL 记录（storage.url）

| seq | 存储 | 键 | 生成的 URL |
| --- | --- | --- | --- |
| 12 | legacy | `reports/normal-attachment.txt` | `/legacy/reports/normal-attachment.txt` |
| 20 | new | `reports/post-cutover-note.txt` | `/cutover-v2/reports/post-cutover-note.txt` |
| 28 | new | `reports/normal-attachment.txt` | `/cutover-v2/reports/normal-attachment.txt` |
| 36 | legacy | `reports/normal-attachment.txt` | `/legacy/reports/normal-attachment.txt` |
| 41 | new | `reports/post-cutover-note.txt` | `/cutover-v2/reports/post-cutover-note.txt` |

## open 记录（storage.open，实际打开路径）

| seq | 存储 | 键 | 实际打开的文件路径 |
| --- | --- | --- | --- |
| 13 | legacy | `reports/normal-attachment.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` |
| 30 | new | `reports/normal-attachment.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/normal-attachment.txt` |
| 37 | legacy | `reports/normal-attachment.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt` |
| 42 | new | `reports/post-cutover-note.txt` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt` |

## 关键读取核对

| 事件 | 对象/阶段 | 路由 | 存储 | URL / 落点 | SHA-256 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| 旧记录·活跃期读取 | feedback_attachments:att-1001 | approved_mapping:map-old-record-approved | legacy | `/legacy/reports/normal-attachment.txt` | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 内容=批准旧字节 |
| 新写回执 | feedback_attachments:att-2002 | store | store | `/cutover-v2/reports/post-cutover-note.txt` | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | 已落正式目标 |
| 反例·fallback 存在性 | feedback_attachments:att-1001 | fallback_storage, store: :legacy (primary :store checked first by existence) | new | `/cutover-v2/reports/normal-attachment.txt` | f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 | 取到新候选（风险复现） |
| 暂停后重读·old-version | feedback_attachments:att-1001 | approved_mapping:map-old-record-approved | legacy | `/legacy/reports/normal-attachment.txt` | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 内容=批准旧字节 |
| 暂停后重读·just-saved-version | feedback_attachments:att-2002 | persisted-shrine-data(storage=store) | new | `/cutover-v2/reports/post-cutover-note.txt` | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | 内容=写入版本 |

## 映射台账（3 条）

| 映射 ID | 记录 | 历史坐标 | 目标 | 状态 | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| map-old-record-approved | feedback_attachments:att-1001 | store/reports/normal-attachment.txt | legacy | approved | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 |
| map-same-key-new-candidate-pending | feedback_attachments:att-1001 | store/reports/normal-attachment.txt | store | pending_confirmation | f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 |
| map-new-write-receipt | feedback_attachments:att-2002 | store/reports/post-cutover-note.txt | store | write_confirmed | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 |

- **仍待确认**：`map-same-key-new-candidate-pending`（feedback_attachments:att-1001 → 新存储同名键 `reports/normal-attachment.txt`，候选摘要 `f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349`）。离线盘点在新存储发现同名键候选；其摘要与已批准旧字节不同。同名候选不能证明可回退，待存储负责人确认，确认前不得用于旧记录读取。

## 检查项

| ID | 检查 | 结果 | 期望 | 实际 |
| --- | --- | --- | --- | --- |
| seed-old-fixture | 旧存储存在键 reports/normal-attachment.txt 且为旧字节摘要 | ✅ PASS | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 |
| seed-new-duplicate-fixture | 新存储存在同名键 reports/normal-attachment.txt 且为不同内容摘要 | ✅ PASS | new=f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 distinct from old=56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 |
| ledger-approved-row | 台账包含一条 approved 映射指向 legacy | ✅ PASS | map-old-record-approved | map-old-record-approved |
| ledger-pending-row | 台账包含一条 pending_confirmation 同名候选 | ✅ PASS | map-same-key-new-candidate-pending | map-same-key-new-candidate-pending |
| active-old-url-routes-to-legacy | 旧记录 url 经获准映射生成 legacy URL | ✅ PASS | /legacy/reports/normal-attachment.txt | /legacy/reports/normal-attachment.txt |
| active-old-open-returns-approved-bytes | 旧记录 open 读到的是旧字节且摘要等于批准值 | ✅ PASS | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 |
| active-old-open-lands-on-old-store | 旧记录 open 的实际落点在 old-store 目录内 | ✅ PASS | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/... | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt |
| active-write-storage-key-is-official-target | 新写附件的 Shrine storage_key 为正式切换键 :store | ✅ PASS | store | store |
| active-write-lands-on-new-implementation | 新写附件落点在 new-store 的 CutoverFileSystem 布局内 | ✅ PASS | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt |
| active-write-url-uses-new-prefix | 新写附件 url 使用新一代 URL 前缀 | ✅ PASS | /cutover-v2/reports/post-cutover-note.txt | /cutover-v2/reports/post-cutover-note.txt |
| active-write-integrity-audit | 新写附件审计摘要与写入内容一致 | ✅ PASS | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 |
| negative-control-existence-picks-same-key-new-candidate | 反例：fallback_storage 按存在性把同名新候选给了旧记录（复现风险） | ✅ PASS | served new duplicate f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 | served f5f122fda3fd824bf0e7f6af952aad8b93cdbfa728b10e205cbf5c76ea66d349 via /cutover-v2/reports/normal-attachment.txt |
| switch-state-persisted-paused | 暂停状态已离线持久化且可重新加载 | ✅ PASS | paused | paused |
| paused-reread-old-content | 暂停后重读旧版本：内容仍为获准旧字节 | ✅ PASS | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 | 56b250a1dc31d587534c4cb013ae7c3ff87881d808b926816149454173e19b56 |
| paused-reread-old-landing | 暂停后重读旧版本：落点仍是 old-store 的 legacy 路径 | ✅ PASS | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/... | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/old-store/legacy/reports/normal-attachment.txt |
| paused-reread-saved-content | 暂停后重读刚保存版本：内容与写入一致 | ✅ PASS | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 | 9226f5071ab9eccb14f6d63e49c0c05660a0423c80777e1390154b8fa9f00298 |
| paused-reread-saved-landing | 暂停后重读刚保存版本：落点仍是 new-store 正式目标 | ✅ PASS | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt | /Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/new-store/blobs/reports/post-cutover-note.txt |
| pending-mapping-still-awaiting-confirmation | 仍有且仅有一条映射待确认（新存储同名候选），且它不参与旧读取 | ✅ PASS | map-same-key-new-candidate-pending pending; authoritative=map-old-record-approved | pending=map-same-key-new-candidate-pending; authoritative=map-old-record-approved |

## 产物

- `actions_jsonl`: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/actions.jsonl`
- `mapping_ledger_json`: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/mapping-ledger.json`
- `switch_state_json`: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/switch-state.json`
- `report_json`: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/drill-report.json`
- `report_markdown`: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58607/workspace/tmp/storage-cutover-drill/drill-report.md`

原始逐条动作记录见 `actions.jsonl`（含每次 `exists?` 探测）。
