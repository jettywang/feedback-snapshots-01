# 导入列迁移审批 · 分阶段迁移场景（UID 58522）

本目录用可复现的端到端场景演示 `playhouse.dataset_approval`：团队通过
`DataSet` 接历史供方 CSV，列扩充不再在导入时由 `_migrate` 隐式执行，
而是进入**明确批准的分阶段迁移步骤**；旧记录仍按各供方自己的映射读入；
待审批列只保存诊断，不混入正式表结构。

## 运行

```sh
# 仓库根目录（使用仓库自带 .venv 或任意安装了 peewee 的 Python 3.8+）
.venv/bin/python scenario/run_approval_scenario.py
# 可选：指定输出目录
.venv/bin/python scenario/run_approval_scenario.py --out /tmp/migration-scenario
```

脚本会清空并重建 `scenario/out/` 下的证据产物，逐阶段执行 54 项断言；
任一断言失败则退出码非 0。测试见 `tests/dataset_approval.py`（含对本场景
`run_scenario()` 的端到端回放）：

```sh
.venv/bin/python -m pytest -q -o addopts= tests/dataset_approval.py
```

## 输入夹具

- `fixtures/mappings/supplier_mappings.json`：三个供方的版本化表头映射。
  - `SUP-01 / legacy-2023`：2023 年老版中文表头（送货单号、供应商编码、
    商品编码、商品名称、数量、送货日期）。
  - `SUP-02 / csv-2025-base`：现代英文表头基线；批准后追加
    `csv-2026-with-tax` 映射版本（含 `tax_reg_no`，关联迁移步骤）。
  - `SUP-03 / legacy-2026`：中文短表头（单号、供方、货号、品名、件数、日期）。
- `fixtures/csv/historical_SUP-01_2023.csv`：3 行历史记录，按 SUP-01 映射读入。
- `fixtures/csv/approved_SUP-02_2026.csv`：3 行新批次，多出获准列
  `tax_reg_no`（统一社会信用代码）。
- `fixtures/csv/pending_SUP-03_2026.csv`：3 行待核对批次，多出未批准列
  `quality_cert_code`（质检证书编号）。

## 阶段与决定

1. **初始化**：建立正式表 `supplier_delivery`（7 个基础列），载入映射登记。
2. **旧记录读入**：SUP-01 老 CSV 经映射写入 3 行；计划差异为空。
3. **计划（基于实际表）**：对 SUP-02 批次对照 `PRAGMA table_info` 计算差异，
   得到 1 个候选列 `tax_reg_no TEXT`，附带 `ADD COLUMN` DDL 与
   `DROP COLUMN` 回滚提议；台账步骤 `planned`、诊断 `pending_approval`，
   物理表不变。
4. **明确批准**：`approve(step_id, approver, note)` 记录批准人/时间/理由与
   回滚提议 JSON；此时仍未执行 DDL（表仍 7 列）。
5. **分阶段应用**：`SchemaMigrator.add_column` 在事务化迁移上下文内执行
   可空 `ADD COLUMN`，刷新 DataSet 模型缓存；步骤 `applied`，记录实际 DDL；
   登记 SUP-02 含新列的映射版本。
6. **获准批次导入**：3 行写入，`tax_reg_no` 业务值落库；历史行该列为 NULL。
7. **切换待核对输入**：SUP-03 批次计划出 `quality_cert_code`，**不予批准**；
   加载时 6 个核心表头经映射写入 3 行，未批准表头被拦截，诊断保留 3 个样例
   值与出现次数；正式表保持 8 列（含 `tax_reg_no`，不含
   `quality_cert_code`）；待批步骤保持 `planned` 且预存回滚 SQL。
8. **回滚提议核验**：把主库备份到 `out/rollback_check.db`，在副本上执行
   台账中的 `DROP COLUMN tax_reg_no` 提议：SQL 与持久化提议逐字一致，
   副本列被移除而 9 行业务行完整；主库维持批准后的最终状态。

## 产物（`scenario/out/`）

- `supplier_intake.db`：证据 SQLite 库。
  - 业务表 `supplier_delivery`：最终 8 列、9 行业务数据。
  - `dataset_migration_step`：迁移台账（步骤状态、批准人、提议/实际 DDL、
    回滚 SQL 与回滚提议 JSON）。
  - `dataset_column_finding`：列诊断（`tax_reg_no=approved`、
    `quality_cert_code=pending_approval`，含样例与计数）。
  - `dataset_column_mapping`：可确认的供方映射版本（含获批后 SUP-02 v2）。
- `rollback_check.db`：回滚提议实际执行的副本。
- `migration_report.json`：每个阶段的计划差异、加载结果、决定、结构快照、
  回滚核验与 54 条断言结果。

## 库 API

核心实现位于 `playhouse/dataset_approval.py`，是 `playhouse.dataset.DataSet`
与 `playhouse.migrate.SchemaMigrator` 之上的可选治理层；默认 `DataSet`
的隐式扩列行为保持不变（旧 `thaw` 调用与旧程序读法不受影响）。
文档见 `docs/peewee/orm_utils.rst` 的 “Approval-gated column migrations”。
