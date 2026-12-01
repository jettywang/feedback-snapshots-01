# 离线版本调查工具

面向"两条 PaperTrail 版本时间戳完全相同"的离线、可核对查询。只依赖 Ruby
标准库（`json`/`digest`/`time`）和仓库已有的 minitest，不连接应用数据库。

## 文件

- `archive.rb` — 归档小表（JSON Lines，一行一条版本）与定序/证据引擎。
- `fixture.rb` — 固定场景：两位假操作者 `alice`、`bob`，含同秒版本、id 缺口、
  一次回滚、一个跨对象同秒版本。
- `report.rb` — 调查报告与 CLI 子命令。
- `cli.rb` — 命令行入口。
- `audit_test.rb` — 11 个离线测试。
- `data/versions_archive.jsonl` — 生成的归档（可重建，附 SHA-256 校验）。

## 使用

```sh
# 生成归档小表（内容由 fixture 固定，可重复构建并比对校验和）
.feedback/bundle-env exec ruby .feedback/audit/cli.rb build

# 完整调查报告：定序规则、同秒核对、逐对象历史、回滚核验、不作判断清单
.feedback/bundle-env exec ruby .feedback/audit/cli.rb report

# 回查具体对象：历史、缺口、每一步先后证据与保留意见
.feedback/bundle-env exec ruby .feedback/audit/cli.rb item Document 42

# 只看同时间戳的版本
.feedback/bundle-env exec ruby .feedback/audit/cli.rb ties

# 测试
.feedback/bundle-env exec ruby -I.feedback .feedback/audit/audit_test.rb
```

## 证据规则（结论只依据版本与事件归属）

排序与 PaperTrail 自身一致，参照
`lib/paper_trail/version_concern.rb` 的 `timestamp_sort_order`、`preceding`、
`subsequent`：同对象版本按 `(created_at, 整数 id)` 排序。

- `created_at` 不同：时间本身定序，状态 `ordered`。
- `created_at` 相同、且两条 id 都来自原始 `versions` 表的连续整数序列
  （`id_source=local-sequence`）：按 id 定序，状态 `tie_by_id`，并明确标注
  这是写入先后证据而非亚秒级时间证据；若 id 并非同一表连续分配则结论失效。
- `created_at` 相同、但 id 来源不同（如外部导入 `import`）或缺少可比整数 id：
  状态 `undetermined`，保留不确定次序，不强行排进一条历史。
- 不同对象的版本即使同秒也不排序、不合并为一条历史。
- 本地 id 链出现缺口（如 103 之后直接是 105）会被报告；缺口不影响尚存版本的
  相对次序，但缺口内部无法判断，状态重建不完整。
- `cause=rollback` 的行是回滚（reify 后保存）产生的新版本，单独列出，并通过
  比对其 `object` 与 `reified_from` 指向版本的 `object` 来核验；它记录的是
  恢复动作，不等同于该时刻的原创变更。

## 逐实体历史

应用内原有的逐实体历史（`record.versions`、`previous_version` 等）不受影响，
仍可直接查看。本工具只是把同样的排序逻辑搬到离线归档，供调查人在无数据库
环境下复核。
