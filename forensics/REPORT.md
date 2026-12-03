# 取证报告：值班日志“访问拒绝”与 Datasette 权限规则聚合

- 题目：FB-20261130-SEC-JW-039（run-control job 58417）
- 结论时间：2026-12-04 03:22 +08:00（UTC 2026-12-03 19:22）
- 被测代码：工作区 Datasette 快照 `bb5f37467925ad58ea13fba9b88b2b14ee639a8e`（Datasette 1.0a44，可编辑安装指向本仓库）
- 运行时：Python 3.12.11 / SQLite 3.50.4 / pluggy 1.7.0 / macOS
- 复现入口：`.venv/bin/python forensics/run_diagnosis.py`（退出码 0 = 全部核对通过）
- 机器证据：`forensics/evidence/run_manifest.json`、`forensics/evidence/case-1-overlap.json`、`forensics/evidence/case-2-default.json`、`forensics/evidence/sql/`

## 一、最终结论（先给答案）

值班日志记录的那条“访问拒绝”在本地等价复现成功：演员 `officer.lin`（林知岗，duty-officer）请求
`GET /duty/triage_overlap.json`，真实 ASGI 栈返回 **403**，错误体与日志原文一致：
`{"ok": false, "error": "You do not have permission to view this table", "status": 403}`。

沿 Datasette 的规则聚合（`permission_resources_sql` 钩子 → UNION ALL → 三级级联
child(resource) > parent > global，同级 DENY 先于 ALLOW）反查“目标资源实际筛到的那一行”，
两张表各执行一次的结果是：

| 用例 | 本地表 | 场景 | 实际选中的规则行（内容锚定） | 裁决 | HTTP |
|---|---|---|---|---|---|
| CASE-1 | `duty/triage_overlap` | 配置 + 新插件重叠、同名标签 | **P02-1：配置钩子 `config_permissions_sql` 产出的 resource/child 级 DENY**（参数前缀 `cfg_0_*`），理由标签 `config deny permissions for view-table on duty/triage_overlap`，指纹 `row:aeda023408cc27be` | `allowed=False`，`ensure_permission` 抛 `Forbidden: view-table` | **403**（复现日志） |
| CASE-2 | `duty/default_only` | 无配置/插件命中，只依赖默认 | **P03-1：内置 `default_action_permissions_sql` 的 global 级 ALLOW**，理由 `default allow for view-table`，指纹 `row:f2bac1d40ee58848` | `allowed=True` | **200**，返回 3 行表数据 |

因此，CASE-1 这条“访问拒绝”**确实使用的理由是配置侧那条 child 级拒绝行**，不是新插件的行。
新插件 `duty-new-policy` 确实参与了授权（它的候选行被收集、被目标资源筛中、进入同一排序），
但它给出的是**同作用域的 ALLOW**，且理由显示文本与配置拒绝行**逐字相同**；
按“同级 DENY 击败 ALLOW”，该行被诊断明确标记为
`decisive=false, ignored_because="A deny rule matched at the same scope"`（证据 ID P08-1），
**未被选中**。内置默认全局 ALLOW（P03-1）也参与了合并，但因作用域更浅
（global < resource）被标记 `A more specific rule matched`。

最终说明（`case-1-overlap.json -> final_explanation.statement_zh`）只引用被选中的 P02-1；
对同名未选中行 P08-1 仅在“同名但未选中”审计段中按候选 ID 列出，不作为结论理由。
脚本内置 11 项核对全部 PASS（见第四节），其中包括
`cited_ids_all_decisive`、`same_label_unselected_rows_marked_ignored`、
`no_unselected_same_label_cited`。

## 二、场景构件（全部在工作区内，可复算）

- 值班日志输入（题面日志的结构化留存）：`forensics/fixtures/duty_log_entry.json`
  （`DUTY-LOG-20261204-039`，2026-12-04T02:17:00+08:00，目标 `/duty/triage_overlap.json`，
  备注当日 01:50 上线 `duty-new-policy`、02:05 收窄配置）。
- 参与授权的配置：`forensics/config/datasette.yaml`
  仅对 `duty.tables.triage_overlap.permissions.view-table` 要求 `{id: duty-admin}`；
  演员 `officer.lin` 不匹配，`actor_matches_allow` 返回 False，
  `ConfigPermissionProcessor.add_permissions_rule` 因此生成一条 child 级
  `allow=0` 行，理由串由代码模板生成
  （`datasette/default_permissions/config.py:171` 与 `:302`，
  模板为 `config deny permissions for {action} on {db}/{table}`）。
  配置中没有任何针对 `default_only` 的规则，也没有根级/库级 `allow` 块。
- “新插件”：`forensics/plugins/duty_policy_plugin.py`，类 `DutyPolicyPlugin`
  经真实 pluggy 管理器 `ds.pm.register(..., name="duty-new-policy")` 注册，
  实现 `permission_resources_sql`；对 `officer.lin` 为 `duty/triage_overlap`
  返回一条 child 级 `allow=1` 行，`reason` 常量**逐字复制**配置理由串
  （题面所说“配置、默认项和插件可能给出相同的显示标签”的确定性复现）；
  对其他演员/其他表不产行。
- 两张本地表的 SQLite 库：`forensics/data/duty.db`（脚本每次重建）。
  - `triage_overlap`：3 行值班调查记录（含日志号 `DUTY-20261204-001/002/003`）。
  - `default_only`：3 行资产台账（`AST-1001..1003`），无任何专属规则。
- 运行器：`forensics/run_diagnosis.py`。它不修改 `datasette/` 源码，只调用
  仓库既有的授权 API 与 SQL 构造器，并额外做逐钩子独立取证与内容对账。

## 三、沿 Datasette 聚合的执行与保留的事实

### 3.1 真实代码路径（与生产请求同一条机制）

1. `Datasette(files=[duty.db], config=<datasette.yaml 解析结果>)` + 注册插件 +
   `await ds.invoke_startup()`（注册 actions、刷新 internal catalog）。
2. 裁决路径：`ds.allowed(action="view-table", resource=TableResource("duty", table), actor=ACTOR)`
   → `Datasette._allowed_many` → `check_permissions_for_actions`
   （`datasette/utils/actions_sql.py:533`；胜出排序在 `:633-650`：
   `depth DESC, CASE WHEN allow=0 THEN 0 ELSE 1 END, source_plugin LIMIT 1`）。
   另直接调用 `ds.ensure_permission`（`datasette/app.py:2306`）留存抛错结果。
3. 诊断路径：`explain_permission_for_resource`（`datasette/utils/actions_sql.py:713`），
   返回每条匹配规则的 `scope/effect/source/reason/decisive/ignored_because`
   （标注逻辑在 `:891-901`）与英文摘要（`:925-950`）。
4. 聚合返回行路径：`build_allowed_resources_sql`（`datasette/utils/actions_sql.py:57`，
   级联 CASE 在 `:351-368`）在 internal 库上实际执行；并调用
   `ds.allowed_resources(..., include_reasons=True)`。
5. HTTP 路径：`ds.client.get("/duty/<table>.json", actor=ACTOR)`
   经 `DatasetteClient` 把演员签名成 `ds_actor` cookie，走完整 ASGI 路由、
   鉴权与 `datasette/forbidden.py` 的 403 渲染。

### 3.2 CASE-1 候选、筛中、排序与实际返回行

合并钩子共收集到 4 个含规则行的 PermissionSQL（证据 `merged_candidates`）：

| 合并ID | 内容真实来源（逐钩子取证对账） | 合并输出里的 source 标签 | 原始规则行 | 对 `duty/triage_overlap` 筛中 |
|---|---|---|---|---|
| M01 | 新插件 `duty-new-policy`（P08-1，`rule_*` 参数，显式 source） | `duty-new-policy`（准确） | 1：child ALLOW，标签 L | 命中 1 行 |
| M02 | 内置 sqlite 统计拒绝钩子 `...sqlite_statistics`（P07-1，`sqlite_statistics_names`） | 错标为 `datasette.default_permissions` | 4：`(duty, sqlite_stat1..4, deny, 'SQLite statistics tables are denied by default')` | 0 行（子表名不符） |
| M03 | 内置默认 view-table 允许（P03-1，`reason_N`） | `datasette.default_permissions`（同名包，恰好正确） | 1：global ALLOW `default allow for view-table` | 命中 1 行（global 兜底） |
| M04 | **配置 `config_permissions_sql`（P02-1，`cfg_0_*` 参数）** | **错标为 `datasette.default_permissions.sqlite_statistics`** | 1：`(duty, triage_overlap, 0, L)` | **命中 1 行（决定行）** |

其中 `L = config deny permissions for view-table on duty/triage_overlap`。

生产胜出排序探针（SQL 存档 `forensics/evidence/sql/case-1-overlap_winner_ranking.sql`）
对目标资源的实际返回顺序为：

1. `(duty, triage_overlap, allow=0, L, source_plugin='datasette.default_permissions.sqlite_statistics', depth=2)` ← 第 1 行即生产 `LIMIT 1` 选中行；按行内容对账，它就是配置 P02-1。
2. `(duty, triage_overlap, allow=1, L, source_plugin='duty-new-policy', depth=2)` ← 插件 P08-1，同深度但 allow 排在 deny 之后。
3. `(NULL, NULL, allow=1, 'default allow for view-table', source_plugin='datasette.default_permissions', depth=0)` ← 默认 P03-1，深度不足。

`build_allowed_resources_sql(parent='duty')` 的实际返回行（只含 `is_allowed=1`）只有：

```
{'parent': 'duty', 'child': 'default_only',
 'reason': '["datasette.default_permissions: default allow for view-table"]'}
```

即被拒绝的 `triage_overlap` 不进入“可访问资源”返回集——这与 403 一致；
拒绝决定行本身由胜出排序探针和 `explain_permission_for_resource` 完整留证。
HTTP 实际返回 403 JSON（见上），响应体不含任何表数据行。

Datasette 自身诊断对三条命中规则的标注（`datasette_explanation.matched_rules`，
经内容键回填真实候选 ID）：

- P02-1 配置 deny / resource / `decisive=true`；
- P08-1 插件 allow / resource / `decisive=false`，`A deny rule matched at the same scope`；
- P03-1 默认 allow / global / `decisive=false`，`A more specific rule matched`；
- 摘要：`Denied by a resource-level rule. Deny rules take precedence over allow rules at the same scope.`

### 3.3 CASE-2 候选、筛中与实际返回行

对 `duty/default_only`：配置 P02-1 的行 child 是 `triage_overlap`、插件 P08-1 同理、
sqlite 统计行 child 是 `sqlite_stat*`，均不通过目标谓词；
唯一筛中的是 P03-1 默认 global ALLOW
（`explain` 中 `decisive=true`，摘要 `Allowed by the matching global-level rule.`）。

- `ds.allowed=True`；`ensure_permission` 正常通过。
- 聚合查询实际返回：`('duty','default_only','["datasette.default_permissions: default allow for view-table"]')`，
  `allowed_resources(include_reasons=True)` 的 `reasons` 同值。
- HTTP `GET /duty/default_only.json` → **200**，`json_body.rows` 实际返回 3 行：
  `AST-1001 值班交接班台账`、`AST-1002 应急联系人表`、`AST-1003 耗材登记`（完整行见
  `case-2-default.json -> http_replay.returned_table_rows`）。
- 该用例无同名标签碰撞，`same_label_collision_count=0`。

## 四、“说明不引用未选中同名理由”的机器核对

运行器对每个用例执行 11 项断言并写入 `final_explanation.integrity_checks`；
两次运行（含一次从零重建库的复跑）均 `integrity_ok=true`、进程退出码 0：

- `production_winner_resolved_to_provenance`：生产排序第 1 行能按行指纹回溯到逐钩子取证候选；
- `merged_and_provenance_winner_content_agree`：合并排序胜者与独立 provenance 排序胜者内容一致；
- `selected_origin_matches_case_expectation`：CASE-1 选中来源类别=config，CASE-2=default；
- `selected_is_decisive_in_datasette_explanation` / `cited_ids_all_decisive`：
  最终说明引用的候选 ID 在 Datasette 诊断中确为 `decisive=true`；
- `explanation_allowed_matches_verdict`、`http_status_and_verdict_agree`、
  `ensure_permission_outcome_matches`：裁决、异常、HTTP 三者一致（403↔False / 200↔True）；
- `same_label_unselected_rows_marked_ignored`：同名未选中行 P08-1 在诊断中确为非决定并带原因；
- `no_unselected_same_label_cited`：未选中同名 ID 不出现在 `cited_candidate_ids`；
- `source_label_shift_reconciled`：合并输出中错位的 source 标签全部能对账到真实来源。

## 五、必须保留的关联与一个环境层发现

证据 JSON 用稳定 ID 把整条链串起来：
`duty_log_ref.log_id` → `resource(parent,child)` →
`provenance_hook_inventory`（8 个钩子实现的前向顺序、函数名、是否 async、各自 PermissionSQL）→
`provenance_screened_rows`（带 `provenance_candidate_id`、`fingerprint`、depth/scope/effect）→
`merged_candidates`（M 编号、合并时的 source 标签、原始 SQL/参数/行）→
`production_winner_ranking`（生产排序全量行与 SQL 文本/参数）→
`datasette_explanation`（decisive 标注，已回填 provenance ID）→
`http_replay`（状态码、JSON 体、实际返回表行）→
`final_explanation`（中文结论、引用 ID、核对结果）。

环境层发现（已在证据中留存，供后续排查）：本冻结依赖里 pluggy 1.7.0 的
`_multicall` 按 `reversed(hook_impls)` 顺序收集结果，而
`datasette/utils/permissions.py:96-107` 的 `gather_permission_sql_from_hooks`
把 `hook_caller()` 的结果列表与 `hook_caller.get_hookimpls()`（前向顺序）按同一下标 zip，
并以对应 hookimpl 名作为无显式 `source` 的 PermissionSQL 的默认来源。
在多个内置钩子返回 `None`/混合 sync-async 时，合并 UNION 中个别规则的
`source_plugin` 显示标签会与规则内容的真实产出钩子错位
（本案 M04 配置行被显示为 sqlite-statistics 来源，M02 反之）。
规则自带的 SQL、绑定参数和返回行始终自洽，裁决由行内容与排序键决定，故本案结论不受影响；
但这正说明题面要求的“不能只看显示标签”是必要的——本报告所有结论均以
`(parent, child, allow, reason)` 内容指纹 + 逐钩子独立调用取证为准。
仓库自带的 `tests/test_allowed_resources.py`、`tests/test_actions_sql.py`
（基线 22 项）、`tests/test_table_resource_identity.py`、
`tests/test_permission_sql_params.py`（合计 48 项）、
`tests/test_config_permission_rules.py`、`tests/test_default_deny.py`（12 项）
在本环境全部通过；该 source 错位未被现有断言覆盖。

## 六、可保留事实与边界

可作为调查事实保留：

- 日志事件与本地复现的对应关系（同一演员、同一资源、同一 403 文案）。
- 两张表各一次执行的完整候选集、筛中规则行、生产排序、聚合返回行、HTTP 返回行。
- 真正决定 CASE-1 拒绝的是配置 child-deny 行 P02-1；插件同名 allow P08-1 未被选中；
  默认 global allow P03-1 被特异性压过。
- CASE-2 仅由内置默认 global allow P03-1 决定并返回数据。
- 全部机器核对结果与可复算脚本、SQL 文本、版本与 git sha。

边界（不做过度断言）：本任务是在给定冻结快照上构建的等价复现，
`duty_log_entry.json` 是题面日志陈述的结构化留存；这里的“配置/插件”是按题面机制
在本地真实 Datasette 进程中加载的同名构件，不代表对真实生产值班系统当时全部
插件与请求上下文的取证。source 标签错位是本仓库代码与锁版本 pluggy 组合下的实测现象。

## 七、复现方式

```sh
cd <workspace>
.venv/bin/python forensics/run_diagnosis.py
# 期望：两个用例 integrity_ok=True，末尾 all_integrity_checks_passed=true，退出码 0
# 产物：forensics/evidence/case-1-overlap.json
#       forensics/evidence/case-2-default.json
#       forensics/evidence/run_manifest.json
#       forensics/evidence/sql/*.sql
```

仅重跑仓库聚焦基线（任务 `.feedback/README.md` 指定）：

```sh
.venv/bin/python -m pytest -q -o addopts= \
  tests/test_allowed_resources.py tests/test_actions_sql.py --asyncio-mode=auto
```
