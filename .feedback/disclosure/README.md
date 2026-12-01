# 版本查询的可披露谓词（Visibility policy）

本目录是可选可见性策略的离线验收材料。它针对两组对照历史：

- **A 组**：只修改受限字段 `secret_note`
- **B 组**：只修改公开字段（`name` / `color`）

同一批数据分别写入 JSON 列与序列化文本列，然后用同一组查询比较：

| 视图 | 受限输出 | 受限值谓词 | 受限 `from` / `to` | 受限存在性 |
| --- | --- | --- | --- | --- |
| `:internal`（默认） | 全部 | 允许 | 允许 | 允许 |
| `:partner` | 移除 | 0 条 | 0 条 | 0 条 |
| `:archivist`（授权 `initial-note`） | 移除 | 仅授权值 | 仅授权值 | 0 条 |

`from` / `to` 的授权值只影响这两类查询；`where_attribute_changes` 判断“该字段
是否变过”仍然保持抑制，因为单是“变过”本身已构成披露。公开字段的筛选、命中
计数和分页不受策略影响。

## 运行

```sh
sh .feedback/disclosure/run_local_check.sh
```

脚本会：

1. 在临时目录中重建 SQLite `versions` / `records` 表（不接触任何项目数据）；
2. 用 `has_paper_trail` 的真实记录流程产生两组历史；
3. 注册 `:partner`、`:archivist`、`:name_only` 三个策略；
4. 在 JSON 列与文本列上分别比较内部/公开输出、命中条数、`from`/`to` 和
   `pluck` / `inspect` / `as_json` 等出口；
5. 31 项断言全部通过才以 0 退出。

## 政策要点

- **输出**：策略把受限字段从 `object`、`object_changes`、`changeset`、
  `attributes`、`read_attribute`、`[]`、`pluck`、`inspect`、`as_json` /
  `to_json` 中移除。数据库原值保持不变，内部策略仍能读到完整值。
- **筛选**：受限字段的值谓词只在 `authorized_values` 列出的值上有效；其余值
  和未授权字段一律返回空结果，避免通过命中条数反推旧值。
- **存储无关**：JSON / JSONB 列与序列化文本列使用同一 `Visibility::Policy`，
  同一次查询在两种存储下得到一致的可披露结果。
- **默认不变**：未传 `visibility` 的既有查询仍是 `:internal`，行为与之前一致。

内部排障时可使用只读的 `version[:object]` 等原始入口，但这属于已明确授权的
内部路径；对外查询请使用带 `visibility:` 的入口。
