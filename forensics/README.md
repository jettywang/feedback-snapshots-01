# forensics/ — FB-20261130-SEC-JW-039 权限规则聚合诊断工件

本目录是对值班日志“访问拒绝”事件的可复算取证包。结论与完整证据说明见
[`REPORT.md`](REPORT.md)。

## 一键复现

```sh
cd <workspace 根目录>
.venv/bin/python forensics/run_diagnosis.py
```

脚本会重建 `data/duty.db`（两张本地表），加载 `config/datasette.yaml`，
注册 `plugins/duty_policy_plugin.py` 中的新插件，然后对两张表各执行一次
Datasette 真实授权聚合，并写入 `evidence/`。两个用例的 11 项核对全部通过时
进程退出码为 0。

## 目录

- `fixtures/duty_log_entry.json` — 值班日志“访问拒绝”记录（题面陈述的结构化留存）。
- `config/datasette.yaml` — 参与授权的配置：仅对 `duty/triage_overlap` 的
  `view-table` 要求 `id: duty-admin`（演员 `officer.lin` 不匹配 → 配置 child 拒绝）。
- `plugins/duty_policy_plugin.py` — 新插件 `duty-new-policy`：对同一重叠表返回
  与配置理由**逐字同名**的 child 级 ALLOW 行。
- `run_diagnosis.py` — 诊断运行器：生产裁决/诊断/聚合 SQL/真实 HTTP 四层取证，
  外加逐钩子独立 provenance 对账与同名理由完整性核对。
- `data/duty.db` — 生成的本地 SQLite 库，含 `triage_overlap`、`default_only` 两表。
- `evidence/run_manifest.json` — 运行元数据、钩子顺序、两案摘要与总核对结果。
- `evidence/case-1-overlap.json` — 重叠规则案：候选、筛中行、生产排序、
  解释标注、聚合返回行、HTTP 403、最终说明与逐项检查。
- `evidence/case-2-default.json` — 默认分支案：唯一命中内置默认 allow，
  HTTP 200 与实际返回的 3 行数据。
- `evidence/sql/*.sql` — 实际执行的聚合/胜出排序 SQL 文本（参数值在对应 JSON 中）。

## 两案结论速览

- `duty/triage_overlap`（重叠）：真正决定 403 的是**配置的 child-deny 行 P02-1**；
  新插件同名标签的 child-allow P08-1 被“同级 deny 优先”否决，未被引用为理由；
  默认 global-allow P03-1 被特异性压过。
- `duty/default_only`（仅默认）：唯一命中**内置默认 global-allow P03-1**
  `default allow for view-table`，HTTP 200 并返回表数据。

注意：本冻结环境（pluggy 1.7.0）下合并输出的 `source_plugin` 显示标签可能与
规则真实产出钩子错位（详见 REPORT 第五节）；所有结论均以规则行内容指纹与
逐钩子取证为准。
