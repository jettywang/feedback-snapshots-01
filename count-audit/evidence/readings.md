# 实际查询读数表（由 count_audit.py 生成）

- 演练开始（CST）：2026-12-08T00:37:03.181861+08:00
- 读数条数：26；完整 SQL/成员/哈希见 `evidence/readings.jsonl` 与 `evidence/readings.csv`
- 口径标签：`global-real-count`=真实全表 COUNT(*)；`global-fast-cache`=sqlite-utils `_counts` 触发器缓存；`scope-approved-v1/v2`=按审批登记谓词/角色视图重算的批准范围数。

| 编号 | 时点 (Asia/Shanghai) | 阶段 | 读数口径 | 访问路径 | 事务状态/连接 | 数值 | 计入工单 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R01 | 12-08 00:37:03.185853 | S0 建库后·快速计数基线建立前 | global-real-count（全局真实计数） | 原生 sqlite3 读写连接执行全表 COUNT(*) | autocommit / sqlite3 读写连接 | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R02 | 12-08 00:37:03.188888 | S0 建库后·快速计数基线建立前 | global-real-count（sqlite-utils 默认路径） | sqlite_utils.Database 默认 use_counts_table=False，Table.count 真实下发 COUNT(*) | autocommit / sqlite-utils Database(DB) | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R03 | 12-08 00:37:03.190091 | S0 冻结基线前状态副本 | global-real-count（冻结副本实测） | 独立打开快照 01-feedback.pre-counts-baseline.db 执行 COUNT(*)，并核对 sqlite_master 无计数对象 | autocommit / sqlite3 打开冻结快照 | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R04 | 12-08 00:37:03.297939 | S1 启用真实计数触发器 | global-fast-cache（_counts 触发器缓存） | CLI enable-counts：先建 _counts，再用一次 SELECT count(*) 初始化基线，随后建 AFTER INSERT/DELETE 触发器 | autocommit / sqlite3 读写连接 | 12 |  |
| R05 | 12-08 00:37:03.298330 | S1 启用真实计数触发器 | global-fast-cache（sqlite-utils Table.count 缓存路径） | Database(use_counts_table=True).table('feedback').count —— 命中 _counts 单行查询 | autocommit / sqlite-utils cache-enabled | 12 |  |
| R06 | 12-08 00:37:03.298385 | S1 启用真实计数触发器 | global-real-count（execute_count 独立复核） | Table.execute_count() 绕过缓存执行真实 COUNT(*) | autocommit / sqlite-utils cache-enabled（强制真实计数） | 12 |  |
| R07 | 12-08 00:37:03.298847 | S2 事务内·插入后未提交 | global-real-count（事务内真实计数） | 写连接同一事务内 COUNT(*)，可见本事务未提交的 FB-2413 | open-tx-uncommitted / sqlite-utils 写连接（已 BEGIN） | 13 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412、FB-2413 |
| R08 | 12-08 00:37:03.298863 | S2 事务内·插入后未提交 | global-fast-cache（触发器缓存·事务内） | AFTER INSERT 触发器已在同一事务内把 _counts 从 12 加到 13 | open-tx-uncommitted / sqlite-utils 写连接（已 BEGIN） | 13 |  |
| R09 | 12-08 00:37:03.298899 | S2 事务内·插入后未提交 | global-fast-cache（sqlite-utils 缓存读·事务内） | 同一写连接上 Table.count 走 _counts，读到触发器刚更新的 13 | open-tx-uncommitted / sqlite-utils cache-enabled 写连接 | 13 |  |
| R10 | 12-08 00:37:03.299179 | S2 事务内·另一独立只读连接 | global-real-count（独立连接·已提交口径） | 另一个只读连接在写事务未提交时查询，看不到 FB-2413 | reader-sees-committed-only / sqlite3 只读 URI 连接（独立） | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R11 | 12-08 00:37:03.299206 | S2 事务内·另一独立只读连接 | global-fast-cache（缓存·独立连接） | 独立连接读 _counts：触发器的 +1 同样未提交，仍为 12 | reader-sees-committed-only / sqlite3 只读 URI 连接（独立） | 12 |  |
| R12 | 12-08 00:37:03.299265 | S2 事务内·另一独立只读连接 | scope-approved-v1（批准范围重算·角色视图） | 独立角色连接经 v1 批准视图计数：新插入行虽为 approved 但未提交，仍只看到 8 | reader-sees-committed-only / sqlite3 只读 URI 连接（独立） | 8 | FB-2401、FB-2402、FB-2404、FB-2405、FB-2407、FB-2408、FB-2410、FB-2411 |
| R13 | 12-08 00:37:03.299293 | S2 事务内·插入后未提交 | scope-approved-v1（按批准范围重算·事务内） | 写连接按 v1 批准谓词真实重算：8 条已批准种子 + 事务内新插入的 FB-2413 | open-tx-uncommitted / sqlite-utils 写连接（已 BEGIN） | 9 | FB-2401、FB-2402、FB-2404、FB-2405、FB-2407、FB-2408、FB-2410、FB-2411、FB-2413 |
| R14 | 12-08 00:37:03.299318 | S2 事务内·插入后未提交 | scope-approved-v1（角色视图·写连接自身视角） | 同一写连接查 v1 视图，视图谓词同样能看到本事务未提交的 approved 新行 | open-tx-uncommitted / sqlite-utils 写连接（已 BEGIN） | 9 |  |
| R15 | 12-08 00:37:03.299612 | S2 ROLLBACK 之后 | global-real-count（回滚后真实计数） | 回滚后写连接全表 COUNT(*)：插入行消失，总数回到 12 | after-rollback / sqlite-utils 写连接 | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R16 | 12-08 00:37:03.299634 | S2 ROLLBACK 之后 | global-fast-cache（回滚后缓存） | 回滚后 _counts 回到基线 12：触发器计数没有留下“虚高” | after-rollback / sqlite-utils 写连接 | 12 |  |
| R17 | 12-08 00:37:03.299683 | S2 ROLLBACK 之后 | scope-approved-v1（独立连接回滚后复核） | 独立只读连接复核：v1 批准视图回到 8，_counts 回到 12 | after-rollback / sqlite3 只读 URI 连接（独立） | 8 | FB-2401、FB-2402、FB-2404、FB-2405、FB-2407、FB-2408、FB-2410、FB-2411 |
| R18 | 12-08 00:37:03.302337 | S3 提交一笔审批状态 UPDATE | global-fast-cache（UPDATE 后） | FB-2403 由 pending 改为 approved（已提交）；计数触发器只挂 INSERT/DELETE，UPDATE 不触发，_counts 仍为 12 | committed / sqlite-utils cache-enabled | 12 |  |
| R19 | 12-08 00:37:03.302372 | S3 提交一笔审批状态 UPDATE | global-real-count（UPDATE 后） | 真实全表 COUNT(*) 同样为 12（UPDATE 不增减行数） | committed / sqlite-utils execute_count | 12 |  |
| R20 | 12-08 00:37:03.302413 | S3 提交一笔审批状态 UPDATE | scope-approved-v1（按批准范围重算·已提交） | 按 v1 批准谓词真实重算：FB-2403 获批后范围数 8 -> 9，成员为已提交的 9 张工单 | committed / sqlite-utils 连接 | 9 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2407、FB-2408、FB-2410、FB-2411 |
| R21 | 12-08 00:37:03.302644 | S4 收窄角色范围前 | scope-approved-v1（角色只读连接·收窄前） | 角色 launch_auditor 经 v1 视图（全部已审批）读到 9 | committed / sqlite3 只读 URI 角色连接 | 9 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2407、FB-2408、FB-2410、FB-2411 |
| R22 | 12-08 00:37:03.305844 | S4 收窄角色读取范围后 | scope-approved-v2（角色视图·收窄后实测） | 重建后的 v2 角色视图只暴露支付组已审批工单：9 -> 4 | committed / sqlite3 只读 URI 角色连接 | 4 | FB-2401、FB-2402、FB-2403、FB-2410 |
| R23 | 12-08 00:37:03.305902 | S4 收窄角色读取范围后 | scope-approved-v2（按审批登记表谓词重算） | 从 approval_scope 取当前生效谓词 v2 后直接对基表重算，与角色视图结果互相印证 | committed / sqlite3 只读 URI 角色连接 | 4 | FB-2401、FB-2402、FB-2403、FB-2410 |
| R24 | 12-08 00:37:03.305936 | S4 收窄角色读取范围后 | global-real-count（角色连接直查基表·边界验证） | 同一个只读角色 DSN 若绕过视图直查 feedback 基表，仍得到全局 12 | committed / sqlite3 只读 URI 角色连接 | 12 | FB-2401、FB-2402、FB-2403、FB-2404、FB-2405、FB-2406、FB-2407、FB-2408、FB-2409、FB-2410、FB-2411、FB-2412 |
| R25 | 12-08 00:37:03.305973 | S4 收窄角色读取范围后 | role-write-denied（角色只读边界控制） | 用 mode=ro 角色连接尝试写入，SQLite 拒绝 | control-check / sqlite3 只读 URI 角色连接 | —（写入被拒） |  |
| R26 | 12-08 00:37:03.463866 | S5 reset-counts 校准后 | global-fast-cache（reset 后缓存） | reset-counts 删除 _counts 并重算：对有触发器的 feedback 执行真实 COUNT(*) 回填 | committed / sqlite3 读写连接 | 12 |  |
