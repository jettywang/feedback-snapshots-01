# FB-20261204-WORK-58422 派生表关联回执 · 验收证据

本目录由 `scripts/derived_source_receipt_scenario.py` 生成，可用仓库虚拟环境重跑：

```sh
.venv/bin/python scripts/derived_source_receipt_scenario.py
```

## 场景

- 本地库 `data/lineage_demo.db`（SQLite 文件库）含源表 `src_orders`（值班角色
  `oncall` 有 `view-table` 许可）与 `src_restricted`（`oncall` 被显式拒绝）。
- 两个名称相近的本地派生项：
  - `lineage_demo/daily_revenue`：由 `src_orders` 每日聚合生成；登记来源
    v1 即 `src_orders`；**无直接许可**，靠当前登记源继承批准。
  - `lineage_demo/daily_revenue_rollup`：初版由受限源 `src_restricted` 月度
    聚合生成，登记关系 v1 指向 `src_restricted`（继承被拒），但该派生项**另有
    显式直接许可** `R-DIRECT-ROLLUP-ALLOW`。
- 另有两个分离状态样例：`ghost_metrics` 登记到不存在的源
  `src_ghost_missing`（来源不可核对）；`unregistered_metrics` 完全没有登记
  派生关系但有直接许可。

## 换源与旧决议失效

- 在 `2026-12-03T20:04:34.674848+00:00`，rollup 的 ETL 改为从 `daily_revenue`（源自 `src_orders`）
  重建，注册表把 `daily_revenue_rollup` 的真实登记来源从
  `src_restricted` 重指为 `src_orders`，生成关系 **v2**；v1 被标记
  `superseded`，`superseded_at=2026-12-03T20:04:34.674848+00:00`。
- `decisions/01-original/` 保存原关系下的决定（B 的 v1 回执 basis=`direct`，
  继承路径为 deny）；`decisions/02-current/` 保存现用语句在 v2 下的决定
  （basis=`direct+inherited`）。
- `decisions/03-verification/old-decisions-vs-current-registry.json` 把保存的
  旧回执重新对照当前注册表：B 的旧决定状态为 `superseded`，其继承结论自
  `2026-12-03T20:04:34.674848+00:00` 起失效，不能充作新血缘的权限依据；A 的未变更关系仍为
  `current`。B 的直接许可不绑定关系版本，换源后 live 复核仍为 allow。

## 产物索引

- `decisions-original-relation.json` / `decisions-current-statement.json`：
  题面要求的“原关系决定”与“现用语句决定”汇总。
- `decisions/01-original/*.json`、`decisions/02-current/*.json`：每份决定含
  完整回执（直接路径、继承路径、规则理由、语句 sha256、实际查询结果）。
- `http/*.json`：经过真实 ASGI 栈的 `?receipt=1` 表查询、`/-/derived-receipt`
  端点与 `/-/query.json?receipt=1` 回执响应。
- `lineage/derived_lineage.db`：版本化登记注册表；`lineage/registry-history.json`
  为其导出。
- `run-manifest.json`：检查清单、git 头、环境与全部产物路径。
- `FINDINGS.md`：直接许可仍可用的情形结论。

## 检查结果

- [x] A original: allow via inherited src_orders basis=inherited
- [x] B original v1: direct grant keeps access despite denied source basis=direct version=1
- [x] Ghost: source unverifiable (missing table) and denied DERIVED_SOURCE_TABLE_MISSING
- [x] Unregistered: distinct code, direct grant still allows DERIVED_RELATION_NOT_REGISTERED
- [x] All saved gates match receipt decisions 
- [x] HTTP A table JSON 200 with receipt + rows status=200
- [x] HTTP B v1 table JSON 200 basis=direct status=200
- [x] HTTP receipt endpoint B v1 200 
- [x] HTTP ghost table JSON 403 (fail closed) status=403
- [x] Registry: B relation version 2 supersedes v1 superseded_at=2026-12-03T20:04:34.674848+00:00
- [x] B current v2: inheritance now allows and direct grant still allows basis=direct+inherited
- [x] B rebuilt query returns orders-source aggregates [{'month': '2026-12', 'orders': 3, 'revenue': 350}]
- [x] A control: still inherited allow on unchanged v1 relation 
- [x] HTTP B v2 table JSON 200 basis=direct+inherited status=200
- [x] HTTP receipt endpoint B v2 200 
- [x] HTTP query endpoint returns one derived receipt status=200
- [x] Revalidate saved decision daily_revenue_rollup: superseded state=superseded
- [x] Revalidate saved decision daily_revenue: current state=current
- [x] Old B inheritance decision expired exactly at source-change stamp 
- [x] B direct grant still independently valid after re-point 
