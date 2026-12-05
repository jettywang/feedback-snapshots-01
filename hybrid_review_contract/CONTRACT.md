# 复核工单 Hybrid 权限：Python / SQL 两边取值契约（接入负责人版）

- 任务：FB-20261205-WORK-58525《混合属性的角色过滤在 Python 和 SQL 对齐》
- 适用仓库：Peewee 4.5.3（`peewee.py`、`playhouse/hybrid.py`），SQLite 本地复跑
- 参考实现与可复跑记录：`hybrid_review_contract/contract_scenario.py`、`hybrid_review_contract/reproduce.py`、`hybrid_review_contract/records/`

## 1. 结论先行

业务把“能否复核工单”放在一个同名 hybrid 属性 `WorkOrder.can_review` 上，它有两个实现入口：

1. **单条入口（Python）**：`wo.can_review` → `hybrid_property.fget(wo)`，在实例上执行 Python 判断，关联通过 `wo.review_grants` 这类关系读取。
2. **列表入口（SQL）**：`WorkOrder.can_review`（类访问）→ `hybrid_property.expr(WorkOrder)` 生成 SQL 表达式；团队用 `WorkOrder.select().where(WorkOrder.can_review)` 筛列表。

两条路径**可以解释同一条权限政策**，前提是满足本契约的四条约束：政策只定义一次、SQL 取值归一化为严格布尔、关联用稳定别名以 `LEFT OUTER JOIN` 进入列表查询、别名句柄在表达式与连接声明间共用。本次已用真实 SQLite、真实 SQL、关联输入和实际选中对象核对三组结果，全部一致（见 `records/verification_report.md` 与 `records/verification_record.json`）。

## 2. 三组结果的独立判定（按权限清单）

权限清单（唯一政策来源，参考实现 `ReviewChecklist`）：

- 必需权限：`workorder.review`
- 角色授权：`reviewer`、`lead` 持有该权限；`intern` 不持有
- 关联行有效状态：`active`（`pending`/`revoked` 不算）
- 判定规则：工单存在**至少一条**关联行满足 `role ∈ {reviewer, lead}` 且 `status = active`

按清单独立得到三组（也是验收要求的三组）：

| 分组键 | 中文含义 | 关联输入 | Python `wo.can_review` | SQL 归一化值 | SQL 列表筛选 |
|---|---|---|---|---|---|
| `associated_authorized` | 有关联且获准（G1） | `reviewer/active`（或 `lead/active`） | `True` | `1` | 选中 |
| `relation_missing` | 关系缺失（G2） | 无任何 `ReviewGrant` 行 | `False` | `0` | 不选中 |
| `relation_unauthorized` | 已有关系但未获准（G3） | 如 `intern/active` 或 `reviewer/pending` | `False` | `0` | 不选中 |

关键语义：**G2 与 G3 的对外布尔值相同（都是 `False`）**，这是权限契约要求的统一取值；二者的差异由“关联输入 + 实际 join 行”留痕解释（G2 的关联列全为 NULL；G3 的 join 现场有真实但不命中清单的行）。接入方不得为了区分这两组而让 hybrid 返回 `None`、字符串或异常——列表筛选与单条访问必须共用同一个严格布尔取值。

## 3. 两边同样适用的取值契约

### 3.1 类型与三值逻辑

- 两个入口对外都只返回严格 `bool`：Python 侧 `True/False`；SQL 侧表达式必须把 SQL 三值逻辑归一化到 `TRUE/FALSE`（SQLite 中为 `1/0`）。
- 推荐写法（参考实现）：

```python
def sql_can_review(self, alias):
    match = (alias.role.in_(('reviewer', 'lead')) &
             alias.status.in_(('active',)))
    return Case(None, [(match, True)], default=False)
```

  生成：`CASE WHEN (("review_grant"."role" IN (?, ?)) AND ("review_grant"."status" IN (?))) THEN ? ELSE ? END`，参数 `['reviewer', 'lead', 'active', True, False]`。
- 禁止把未经归一化的关联列合取直接当作 hybrid 的 SQL 值：`LEFT OUTER JOIN` 缺失行时合取为 `NULL`，在 `WHERE` 里虽按假处理，但在 `select(WorkOrder.can_review)` 投影或被其它表达式复用时会把 `NULL` 泄漏给调用方，造成“单条 `False`、列表投影 `None`”的分叉。

### 3.2 政策唯一定义点

- 角色→权限、有效状态、必需权限只在一处定义（参考实现是 `ROLE_PERMISSIONS` / `EFFECTIVE_STATUSES` / `REVIEW_PERMISSION`）。
- Python `fget` 与 SQL `expr` 都从这一份常量推导；不要在 SQL 表达式里硬编码另一套角色名单。
- 权限清单变更时，先改清单常量，再跑 `reproduce.py` 与 `tests/hybrid.py` 的契约测试；记录里会同时给出两边选中集合，漂移会直接表现为 `aligned=false`、退出码 1。

### 3.3 别名与关联进入列表查询的正版入口

仓库新增的正版入口是 **hybrid 描述符上的 `join()` 配置方法 + 查询编译期自动装配**，而不是让每个列表查询手工 `.join()` 并同步维护一份别名表达式。`join(target, on=..., join_type=...)` 是普通配置调用（返回描述符自身以便链式），在模型类创建后调用即可（ON 里要引用模型类，类体内拿不到类名）：

```python
from peewee import *
from playhouse.hybrid import hybrid_property, Case

db = SqliteDatabase('app.db')

class WorkOrder(Model):
    code = CharField(unique=True)
    class Meta:
        database = db

class ReviewGrant(Model):
    work_order = ForeignKeyField(WorkOrder, backref='review_grants')
    role = CharField()
    status = CharField(default='active')
    class Meta:
        database = db

# 1) 用稳定别名句柄表示关联表；表达式和连接声明共用这一个对象。
grant_alias = ReviewGrant.alias('review_grant')

# 2) 定义同名 hybrid 的两个入口。
def can_review_fget(self):
    # Python 路径：基于关联输入做同一清单判定（严格 bool）。
    return any(g.status == 'active' and g.role in ('reviewer', 'lead')
               for g in self.review_grants)

def can_review_expr(cls):
    # SQL 路径：同一清单常量，CASE 把三值 NULL 归一化为严格布尔。
    match = (grant_alias.role.in_(('reviewer', 'lead')) &
             grant_alias.status.in_(('active',)))
    return Case(None, [(match, True)], default=False)

can_review = (hybrid_property(can_review_fget)
              .expression(can_review_expr))

# 3) 正版入口：声明该 SQL 表达式依赖的别名关联（默认 LEFT OUTER）。
can_review.join(
    grant_alias,
    on=(grant_alias.work_order == WorkOrder.id),
)
WorkOrder.can_review = can_review
```

> 也可以在类体内用 `@hybrid_property` / `@can_review.expression` 定义，然后在类外执行 `WorkOrder.can_review.join(...)`（注意类访问 `WorkOrder.can_review` 会触发 SQL 表达式生成并返回表达式节点；要拿描述符本身请用 `WorkOrder.__dict__['can_review']`，或像上面那样保留 `can_review` 变量）。参考实现 `hybrid_review_contract/contract_scenario.py` 用的是链式构造 + 类赋值，可直接照抄。

使用方式（团队列表代码无需任何额外 join）：

```python
# 引用 WorkOrder.can_review 即自动把别名 LEFT OUTER JOIN 放进查询：
q = WorkOrder.select().where(WorkOrder.can_review).order_by(WorkOrder.code)
print(q.sql())   # 可见真实 SQL 与参数
rows = list(q)   # 实际执行，选中对象与 Python 判定一致
```

生成的真实 SQL（本次记录）：

```sql
SELECT "t1"."id", "t1"."code", "t1"."title"
FROM "workorder" AS "t1"
LEFT OUTER JOIN "reviewgrant" AS "review_grant"
  ON ("review_grant"."work_order_id" = "t1"."id")
WHERE CASE WHEN (("review_grant"."role" IN (?, ?))
                  AND ("review_grant"."status" IN (?)))
           THEN ? ELSE ? END
ORDER BY "t1"."code"
```

机制要点（已在 `peewee.py` 的 `ModelSelect.__sql__` 与 `playhouse/hybrid.py` 实现）：

- 类访问 hybrid 时，描述符把绑定元组打在 SQL 表达式根节点上；`ModelSelect` 编译前遍历 WHERE/SELECT/ORDER BY/HAVING/GROUP BY 表达式树收集绑定，把声明的别名连接幂等地追加到 `FROM`（同一别名源已存在则不重复加）。
- 该钩子在 `Context.sql(query)` 这一统一编译口生效，因此 `query.sql()`、迭代执行、`.count()`、`.exists()`、`str(query)` 都带上同一个连接。
- 另有显式入口 `ModelSelect.with_hybrid_joins(*hybrid)`：用于直接投影别名列或表达式被间接构造时，例如 `WorkOrder.select(WorkOrder.code, grant_alias.role).with_hybrid_joins(WorkOrder.can_review)`。它同时接受描述符和 `Model.can_review` 类访问得到的带标记表达式。
- 旧用法完全兼容：没有声明 `.join()` 的 hybrid 行为不变；团队手工 `.join(same_alias)` 时自动装配会去重。

### 3.4 别名与连接条件分工

- 别名必须显式且稳定（`ReviewGrant.alias('review_grant')`），并在**表达式引用**和**连接绑定**中使用同一个句柄；不要在策略表达式里混用模型类列（会渲染成自动别名 `t2`）与别名句柄列（`review_grant`），否则 SELECT 投影先于 FROM 分配别名时可能出现别名不一致。
- 结构关联条件（`grant.work_order_id = work_order.id`）放在 `Join ON`；权限谓词（角色/状态/清单）放在 hybrid SQL 表达式（最终在 WHERE/CASE）。
- 不要把权限过滤塞进 `LEFT JOIN ... ON`：那样 G3（有关联但未获准）的连接列会被 ON 过滤成 NULL，与 G2 无法在 SQL 现场区分“缺少关系”和“未获准”，也丢失许可来源。

### 3.5 基数与列表对比口径

- 一个工单可有多条关联行。筛选语义是“存在至少一条命中清单的关联行”：WHERE 按行求值，命中行让该工单入选；若同一工单有多条**都命中**的关联，JOIN 会产生重复主记录。
- 列表主查询默认只选工单字段时，本场景夹具（每工单至多一条命中）不产生重复；若业务存在多条命中关联，列表应加 `.distinct()` 或按工单 `GROUP BY`，标量投影需要单行值时用 `MAX(CASE WHEN ... THEN 1 ELSE 0 END)` + `GROUP BY`。
- 两路径核对以**工单 ID/编码集合**为准；标量投影的逐行值可能扇出，记录中保留全部投影行并取 `max` 作为该工单的归一化值。

## 4. 差异排查手册（两边不一致时按序检查）

1. **别名源是否同一对象**：表达式里的关联列与 `join()` 绑定的 target 是否都是同一个 `ModelAlias`；SQL 里表别名是否就是声明的 `review_grant`。
2. **NULL 归一化**：SQL 值是否经过 `CASE ... ELSE FALSE`/`COALESCE`；G2 在未归一化时投影为 `None`。
3. **连接类型**：是否误用 `INNER JOIN` 导致 G2 工单从列表消失；契约要求 `LEFT OUTER`。
4. **清单漂移**：SQL 的角色/状态常量是否与 `ReviewChecklist` 一致；是否把 `pending`/`revoked` 当成有效。
5. **基数/重复**：是否因多条关联导致列表重复；对比是否用了有序列表而非集合。
6. **真实执行而非只拼 SQL**：以 `reproduce.py` 记录的实际选中对象为准；`query.sql()` 的文本与参数和执行路径一致（同一编译口）。

## 5. 复跑与验收命令

```sh
# 聚焦基线（仓库自带）：
.venv/bin/python -m pytest -q -o addopts= tests/model_sql.py tests/hybrid.py

# 契约回归（新增的别名入口与三组对齐测试）：
.venv/bin/python -m pytest -q -o addopts= tests/hybrid.py

# 可复跑记录：内存 SQLite 跑真实两路径核对，写本地小模型记录库 + JSON + Markdown：
.venv/bin/python hybrid_review_contract/reproduce.py
# 也可用系统 python（脚本会把仓库根加入 sys.path，无需安装 peewee）：
python3 hybrid_review_contract/reproduce.py
```

产物：

- `hybrid_review_contract/records/repro_records.sqlite3`：用 Peewee 小模型 `hybrid_contract_run / hybrid_contract_case / hybrid_contract_sql` 持久化的可复跑记录（每次运行追加一个 `run_id`）。
- `hybrid_review_contract/records/verification_record.json`：最近一次运行的完整结构化证据（真实 SQL、参数、关联输入、逐案例两路径取值、实际选中对象、解释）。
- `hybrid_review_contract/records/verification_report.md`：人读报告，含三组表格与差异解释。
- 退出码：全部对齐 `0`，任一不一致 `1`（可接 CI）。

## 6. 给接入负责人的接入清单

- [ ] 权限清单收敛到一个 Python 定义点，SQL 表达式从同一常量生成。
- [ ] hybrid 的 Python getter 与 SQL expr 对同一组关联输入给出相同严格布尔。
- [ ] 关联表用 `Model.alias('<稳定别名>')`，同一别名句柄用于 expr 与 `@prop.join(..., on=...)`。
- [ ] join 用 `LEFT OUTER`，ON 只放结构外键条件；权限谓词在 hybrid 表达式内并做布尔归一化。
- [ ] 列表代码直接 `Model.select().where(Model.<hybrid>)`，不手工拼 join/别名；需要投影别名列时用 `with_hybrid_joins`。
- [ ] 用三组夹具（获准 / 关系缺失 / 未获准）跑 `reproduce.py` 与 `tests/hybrid.py`，归档 JSON/MD/SQLite 记录。
- [ ] 多关联场景确认去重策略（`distinct()`/`group_by`）与集合对比口径。
