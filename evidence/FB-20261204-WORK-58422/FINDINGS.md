# 结论：换源后什么情况下仍可用直接许可

回执把一次派生表访问拆成两条独立判定，最终 `decision.allowed =
direct_path.allowed OR lineage_path.inherited_allowed`，`basis` 标明生效路径。

1. **派生项自身持有针对当前身份的显式 `view-table` 直接规则时，直接许可始终可用。**
   规则来自 Datasette 真实权限入口（`permission_resources_sql` 插件 / 配置），
   与登记来源是哪张表、来源是否可核对无关。实证：
   `daily_revenue_rollup` 在 v1 指向被拒源 `src_restricted` 时，回执
   `basis=direct`、真实表查询 HTTP 200 并返回数据；`unregistered_metrics`
   在完全没有派生登记时同样靠直接许可放行。

2. **换源只使旧的“继承决议”失效，不触碰直接许可。** 注册表每次改源都新增
   关系版本并把旧版本置为 `superseded`（带 `superseded_at`）。保存的 v1
   回执经 `registry.verify_saved_receipt()` 复核为 `superseded`：旧继承结论
   （当时源 `src_restricted` 被拒）自换源登记时刻起不能再用于新血缘；必须
   对当前 v2 重新查询取得新回执。换源后 B 的 v2 回执为
   `basis=direct+inherited`，而直接规则的 live 复核仍为 allow，可独立复核。

3. **“来源不可核对”与“未登记派生关系”是两种必须分开的状态，继承路径都
   fail-closed，但直接判断保留。**
   - `DERIVED_RELATION_NOT_REGISTERED`：派生项在注册表中没有当前关系
     （`ghost` 之外的 `unregistered_metrics` 属此）；没有可跟随的登记边。
   - `DERIVED_SOURCE_DATABASE_MISSING` / `DERIVED_SOURCE_TABLE_MISSING` /
     `DERIVED_SOURCE_CHECK_FAILED`：关系存在，但登记源所在库未挂载、表已
     删除或权限核对出错（`ghost_metrics` 属 `SOURCE_TABLE_MISSING`）。
   两种状态下若没有直接许可，最终决定为 deny（`ghost_metrics` 的表查询
   HTTP 403）；若另有直接许可，仍按第 1 条放行并在回执中分别说明。

4. **相近名称/同名不是授权依据。** 资源身份按 Datasette 的
   `database/table`（表名 ASCII NOCASE）+ 注册表 `relation_id/version`
   确定；`daily_revenue` 与 `daily_revenue_rollup` 是两个独立资源、两条
   不同源关系，回执不会互相借用结论。

5. **可选回执的使用方式**
   - 表数据查询：`GET /<db>/<table>.json?receipt=1`（也接受
     `?_receipt=1`），响应在正常行数据之外增加 `derived_receipt`；不传
     参时响应与旧版完全一致。
   - 任意 SQL 查询：`GET /<db>/-/query.json?sql=...&receipt=1`，对语句
     实际读取且已登记的派生表返回 `derived_receipts`。
   - 值班工具端点：`GET /-/derived-receipt.json?database=<db>&table=<table>[&sql=<stmt>]`，
     只按当前请求身份出回执，不接受 actor 参数。
   - 编程入口：`await datasette.derived_access_receipt(actor=...,
     resource=TableResource(...), query_sql=...)`；注册表用
     `DerivedLineageRegistry(path=...)` 并
     `datasette.set_derived_lineage_registry(registry)` 挂载。挂载后真实
     `datasette.allowed(view-table, ...)` 闸门也按“直接许可 OR 当前源继承”
     合并；不挂载注册表时该层完全惰性，既有行为不变。
