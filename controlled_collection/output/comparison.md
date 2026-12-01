# 两份合成案卷对照：实际被读取 / 解释 / 输出的材料

- 生成时间（UTC）：2026-12-01T17:49:09.768556+00:00
- 数据来源：`run_comparison.py` 对真实 Hindsight 解析与插件裁决的实测计数
- 两份案卷均为合成数据（example.invalid / example.test / case-beta.example 等保留域名），无真实用户数据

| 维度 | dossier-alpha | dossier-beta |
| --- | --- | --- |
| 批准资料类型 | history, downloads | history |
| 批准插件新项 kind | record_only.observation | （无） |
| 实际读取记录 · downloads | 2 | 0 |
| 实际读取记录 · history | 6 | 4 |
| 在场但被闸门拒绝的资料 | bookmarks, cookies, logins, preferences | bookmarks, cookies, downloads, logins, preferences |
| 插件观察项（解释阶段产生） | 8 | 4 |
| 观察项按来源资料 | {"history": 6, "downloads": 2} | {"history": 4} |
| 共享 JSONL 记录总数 | 16 | 4 |
| 获准输出的插件新项 | 8 | 0 |
| 被截留、未进共享结果的插件新项 | 0 | 4 |

## 结论

- 案卷 dossier-alpha 的 downloads 被读取 2 条；案卷 dossier-beta 虽含下载记录，但授权仅含 history，downloads 解析器未运行（0 条读取）。
- 记录插件在两案卷分别解释 8/4 条源记录；案卷 dossier-alpha 批准了 record_only.observation，8 条进入共享 JSONL；案卷 dossier-beta 未批准该 kind，4 条全部进入隔离台账，共享结果中为 0。
- 两案卷的 history 基础记录均按授权输出；对照差异完全由档案级授权矩阵解释，现有 --only/--skip 选择器未被改动，仍可用于一般分析。

## 复现

```sh
.venv/bin/python controlled_collection/build_dossiers.py
.venv/bin/python controlled_collection/run_comparison.py
```
