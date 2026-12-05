# Hybrid 复核权限：Python / SQL 两路径可复跑核对记录

- 题目：`FB-20261205-WORK-58525`（混合属性的角色过滤在 Python 和 SQL 对齐）
- 运行记录 ID：`run-20261205T181521Z-6fce5591`
- 生成时间（UTC）：2026-12-05T18:15:21.485256+00:00
- 复跑命令：`python hybrid_review_contract/reproduce.py`
- 环境：Python 3.12.11 / Peewee 4.5.3 / SQLite 3.50.4
- 结论：**全部对齐 ✅**（Python 选中集合 ['WO-G1-GRANTED', 'WO-G4-LEAD', 'WO-G6-MULTI-GRANT']；SQL 选中集合 ['WO-G1-GRANTED', 'WO-G4-LEAD', 'WO-G6-MULTI-GRANT']；集合一致=True）

## 权限清单（两边唯一政策来源）

- 必需权限：`workorder.review`
- 角色权限映射：`{"reviewer": ["workorder.review"], "lead": ["workorder.approve", "workorder.review"], "intern": []}`
- 有效状态：`['active']`
- 获准角色（SQL `IN` 列表）：`['reviewer', 'lead']`
- 关联别名：`review_grant`；连接类型：`LEFT OUTER`
- Python 取值契约：any association row matches the checklist -> strict bool
- SQL 取值契约：CASE WHEN <checklist predicate over aliased join> THEN TRUE ELSE FALSE END

## 真实列表筛选 SQL（正版别名入口自动生成）

```sql
SELECT "t1"."id", "t1"."code", "t1"."title" FROM "workorder" AS "t1" LEFT OUTER JOIN "reviewgrant" AS "review_grant" ON ("review_grant"."work_order_id" = "t1"."id") WHERE CASE WHEN (("review_grant"."role" IN (?, ?)) AND ("review_grant"."status" IN (?))) THEN ? ELSE ? END ORDER BY "t1"."code"
```

绑定参数：`["reviewer", "lead", "active", true, false]`

标量投影 SQL（核对每行归一化取值）：

```sql
SELECT "t1"."code", CASE WHEN (("review_grant"."role" IN (?, ?)) AND ("review_grant"."status" IN (?))) THEN ? ELSE ? END AS "sql_can_review" FROM "workorder" AS "t1" LEFT OUTER JOIN "reviewgrant" AS "review_grant" ON ("review_grant"."work_order_id" = "t1"."id") ORDER BY "t1"."code"
```

关联现场 SQL（实际选中的关联输入，含缺失行的 NULL）：

```sql
SELECT "t1"."code", "t1"."id" AS "work_order_id", "review_grant"."id" AS "grant_id", "review_grant"."role" AS "role", "review_grant"."status" AS "status" FROM "workorder" AS "t1" LEFT OUTER JOIN "reviewgrant" AS "review_grant" ON ("review_grant"."work_order_id" = "t1"."id") ORDER BY "t1"."code", "review_grant"."id"
```

绑定参数：`[]`

## 三组结果逐项核对

| 工单 | 分组 | 关联输入 | Python `can_review` | SQL 标量 | SQL 筛选选中 | 预期 | 对齐 |
|---|---|---|---|---|---|---|---|
| `WO-G1-GRANTED` | 有关联且获准（associated_authorized） | reviewer/active | True | 1 | True | True | ✅ |
| `WO-G2-MISSING` | 关系缺失（relation_missing） | 空 | False | 0 | False | False | ✅ |
| `WO-G3-UNAUTHORIZED` | 已有关系但未获准（relation_unauthorized） | intern/active | False | 0 | False | False | ✅ |
| `WO-G4-LEAD` | 有关联且获准（associated_authorized） | lead/active | True | 1 | True | True | ✅ |
| `WO-G5-PENDING` | 已有关系但未获准（relation_unauthorized） | reviewer/pending | False | 0 | False | False | ✅ |
| `WO-G6-MULTI-GRANT` | 有关联且获准（associated_authorized） | intern/active; reviewer/active | True | 1 | True | True | ✅ |

## 差异解释（真实 SQL、关联输入与实际选中对象）

### WO-G1-GRANTED · 有关联且获准

- 关联输入：`[{"id": 1, "role": "reviewer", "status": "active"}]`
- 实际 join 行：`[{"code": "WO-G1-GRANTED", "work_order_id": 1, "grant_id": 1, "role": "reviewer", "status": "active"}]`
- Python 判定：`True`；SQL 归一化标量序列：`[1]`；SQL 筛选选中：`True`
- 解释：关联行 [{'id': 1, 'work_order_id': 1, 'role': 'reviewer', 'status': 'active'}] 命中权限清单（角色在 ('reviewer', 'lead') 且状态为 ('active',)）；Python 任一关联命中即 True，SQL 的 CASE 归一化为 1 且 WHERE 选中该工单，两条路径一致。

### WO-G2-MISSING · 关系缺失

- 关联输入：`[]`
- 实际 join 行：`[{"code": "WO-G2-MISSING", "work_order_id": 2, "grant_id": null, "role": null, "status": null}]`
- Python 判定：`False`；SQL 归一化标量序列：`[0]`；SQL 筛选选中：`False`
- 解释：没有任何 ReviewGrant 关联行；LEFT OUTER JOIN 后关联列全部为 NULL（实际 join 行 grant_id=[None]），SQL 合取为三值 NULL，CASE ELSE 归一化为 0；Python 遍历空关联得到 False。两边取值相同，差异仅在取证层面：本案例缺少许可来源行。

### WO-G3-UNAUTHORIZED · 已有关系但未获准

- 关联输入：`[{"id": 2, "role": "intern", "status": "active"}]`
- 实际 join 行：`[{"code": "WO-G3-UNAUTHORIZED", "work_order_id": 3, "grant_id": 2, "role": "intern", "status": "active"}]`
- Python 判定：`False`；SQL 归一化标量序列：`[0]`；SQL 筛选选中：`False`
- 解释：存在关联行 [{'id': 2, 'work_order_id': 3, 'role': 'intern', 'status': 'active'}]，但按权限清单独立判定不命中（角色/状态不在获准组合内）；Python 分类为 relation_unauthorized 且取值 False；SQL 谓词对真实列计算为假（非 NULL），CASE 归一化为 0，WHERE 不选中。与“关系缺失”取值相同，但 join 现场保留了未获准的许可来源行，可据此解释差异。

### WO-G4-LEAD · 有关联且获准

- 关联输入：`[{"id": 3, "role": "lead", "status": "active"}]`
- 实际 join 行：`[{"code": "WO-G4-LEAD", "work_order_id": 4, "grant_id": 3, "role": "lead", "status": "active"}]`
- Python 判定：`True`；SQL 归一化标量序列：`[1]`；SQL 筛选选中：`True`
- 解释：关联行 [{'id': 3, 'work_order_id': 4, 'role': 'lead', 'status': 'active'}] 命中权限清单（角色在 ('reviewer', 'lead') 且状态为 ('active',)）；Python 任一关联命中即 True，SQL 的 CASE 归一化为 1 且 WHERE 选中该工单，两条路径一致。

### WO-G5-PENDING · 已有关系但未获准

- 关联输入：`[{"id": 4, "role": "reviewer", "status": "pending"}]`
- 实际 join 行：`[{"code": "WO-G5-PENDING", "work_order_id": 5, "grant_id": 4, "role": "reviewer", "status": "pending"}]`
- Python 判定：`False`；SQL 归一化标量序列：`[0]`；SQL 筛选选中：`False`
- 解释：存在关联行 [{'id': 4, 'work_order_id': 5, 'role': 'reviewer', 'status': 'pending'}]，但按权限清单独立判定不命中（角色/状态不在获准组合内）；Python 分类为 relation_unauthorized 且取值 False；SQL 谓词对真实列计算为假（非 NULL），CASE 归一化为 0，WHERE 不选中。与“关系缺失”取值相同，但 join 现场保留了未获准的许可来源行，可据此解释差异。

### WO-G6-MULTI-GRANT · 有关联且获准

- 关联输入：`[{"id": 5, "role": "intern", "status": "active"}, {"id": 6, "role": "reviewer", "status": "active"}]`
- 实际 join 行：`[{"code": "WO-G6-MULTI-GRANT", "work_order_id": 6, "grant_id": 5, "role": "intern", "status": "active"}, {"code": "WO-G6-MULTI-GRANT", "work_order_id": 6, "grant_id": 6, "role": "reviewer", "status": "active"}]`
- Python 判定：`True`；SQL 归一化标量序列：`[0, 1]`；SQL 筛选选中：`True`
- 解释：关联行 [{'id': 5, 'work_order_id': 6, 'role': 'intern', 'status': 'active'}, {'id': 6, 'work_order_id': 6, 'role': 'reviewer', 'status': 'active'}] 命中权限清单（角色在 ('reviewer', 'lead') 且状态为 ('active',)）；Python 任一关联命中即 True，SQL 的 CASE 归一化为 1 且 WHERE 选中该工单，两条路径一致。

## 接入契约要点（两边同样适用）

1. 权限清单只定义一次，Python getter 与 SQL 表达式都从同一份角色/状态常量推导，禁止在 SQL 里另抄一份角色名单。
2. 两边对外取值都是严格 `bool`；SQL 必须用 `CASE WHEN <清单谓词> THEN TRUE ELSE FALSE END`（或 `COALESCE(..., 0)`）消除 LEFT JOIN 缺失行的三值 NULL。
3. 关联通过 `Related.alias("review_grant")` 取得稳定别名，同一个别名句柄同时用于 SQL 表达式和 `@prop.join(handle, on=...)`；结构关联条件（外键=主键）放在 ON，权限谓词放在 hybrid 表达式/WHERE。
4. 默认 `LEFT OUTER JOIN`：关系缺失的工单仍留在不带筛选的列表里；“关系缺失”与“已有关系但未获准”取值都是 `False`，差异由记录中的关联输入与 join 现场解释，而不是靠不同的布尔值。
5. 一个工单多条关联时筛选是“存在命中行”语义；标量投影可能扇出，列表对比以工单 ID 集合为准，需要单行标量时加 `DISTINCT`/`GROUP BY`。

完整契约见 `hybrid_review_contract/CONTRACT.md`；结构化记录见 `records/verification_record.json` 与本地小模型库 `records/repro_records.sqlite3`（表 `hybrid_contract_run/case/sql`）。
