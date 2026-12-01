# PURL 导入核对步骤示例（原始包名台账 → PURL）

本示例演示库新增的可复用导入核对步骤
`packageurl.contrib.reconcile`：把“以不同生态原始包名索引”的治理台账迁移到
PURL 时，显式处理归一化冲突，并产出可审计的核对报告。

## 场景与数据

- 导入坐标批次：`tests/data/reconcile/import_coordinates.json`
  （14 条合法坐标，覆盖 **npm** 与 **PyPI** 两个生态）。
- 已有治理索引：`tests/data/reconcile/legacy_ledger.json`
  （11 条旧台账记录，每条有独立旧编号 `legacy_id`、逐字保留的原始坐标和
  访问资格 `access`）。

数据故意包含四类情形：

1. **同一项的拼写变体（可证明，应合并）**
   - PyPI `python_dateutil` / `Python-Dateutil` / `python-dateutil`
     按 PEP 503 归一为 `python-dateutil`；旧索引里 `LEG-PY-0002`
     （`python_dateutil`）与 `LEG-PY-0003`（`python-dateutil`）是两个旧编号，
     被证明属于同一项后并入一个 PURL 项。
   - npm `Lodash` 对旧条目 `LEG-NPM-0002`（`lodash`）；
     npm `@Babel/Core` 与 `@babel/core` 同组；
     导入 `@angular/core` 对旧条目 `LEG-NPM-0005`（`@Angular/Core`）；
     PyPI `Requests` 对 `LEG-PY-0001`（`requests`）。
     npm 名称与 scope 大小写不敏感，归一规则可证明等价。
2. **精确匹配（直接链回旧编号）**
   - `@babel/core` → `LEG-NPM-0001`，`react` → `LEG-NPM-0003`，
     npm `requests` → `LEG-NPM-0004`，`Django` → `LEG-PY-0004`。
3. **仅相似、无归一规则可证明（留待人工确认）**
   - npm `react-dom` 与旧条目 `react`（`LEG-NPM-0003`）相似度 0.71；
   - PyPI `urllib` 与旧条目 `urllib3`（`LEG-PY-0005`）相似度 0.92。
     相似度只是提示，不是同一性证明，生成 `pending_human_review` 冲突记录，
     且**不**把旧条目的访问资格带到新坐标。
4. **跨生态同名（按 PURL 类型显式隔离）**
   - npm `requests`（`LEG-NPM-0004`，访问资格 `team-integrations:write`）与
     PyPI `requests`（`LEG-PY-0001`，访问资格 `team-platform:admin`、
     `secops:read`）名称归一后相同，但 `pkg:npm/requests` 与
     `pkg:pypi/requests` 是不同包；生成 `cross_ecosystem_same_name` 记录，
     两者各自保留旧引用与访问资格，互不转移。
5. **新坐标与未被本次导入触及的旧条目**
   - `django-allauth` 在旧索引中无对应项，判为 `new`；
   - `LEG-PY-0006`（`PyYAML`）没有任何导入坐标，在回溯表中保持
     `preserved_unmatched`，旧编号与访问资格原样保留。

## 运行

在仓库根目录（已安装本库或使用 `.venv`）：

```sh
.venv/bin/python examples/import_reconcile/demo_reconcile.py
# 或使用模块 CLI：
.venv/bin/python -m packageurl.contrib.reconcile \
  --ledger tests/data/reconcile/legacy_ledger.json \
  --coordinates tests/data/reconcile/import_coordinates.json \
  --json-output examples/import_reconcile/output/reconciliation_report.json \
  --markdown-output examples/import_reconcile/output/reconciliation_report.md
```

`--fail-on-pending` 可在 CI 导入门禁中使用：存在待人工确认冲突时退出码为 1。

## 输出

- `output/reconciliation_report.json`：完整结构化报告
  （`summary` / `items` / `merge_records` / `conflicts` / `legacy_trace` /
  `normalization_rules` / `issues`）。
- `output/reconciliation_report.md`：人工审计报告，含
  “导入核对项 / 已证明合并 / 待人工冲突 / 旧编号回溯 / 归一规则”。

本次固定时间戳运行的预期计数：

- 14 条导入坐标 → 11 个规范项：`linked=7`、`merged=1`、`new=1`、
  `pending_review=2`；
- 4 条已证明合并证据（`MG-001`–`MG-004`）；
- 3 条冲突：`CF-001`/`CF-002` 待人工确认，`CF-003` 跨生态同名按类型隔离；
- 11 条旧编号全部出现在 `legacy_trace`：9 条 `incorporated`、
  2 条 `preserved_unmatched`。

## 从输出查回旧引用

```sh
# 某个规范项合并了哪些旧编号与原始坐标
jq '.items[] | select(.item_key=="pypi:python-dateutil")
    | {item_key, disposition, legacy_ids, access_grants}' \
  examples/import_reconcile/output/reconciliation_report.json

# 从旧编号反查它的最终去向与关联冲突
jq '.legacy_trace[] | select(.legacy_id=="LEG-PY-0003")' \
  examples/import_reconcile/output/reconciliation_report.json

# 看待人工确认冲突的双方与各自访问资格
jq '.conflicts[] | select(.status=="pending_human_review")
    | {conflict_id, kind, candidates}' \
  examples/import_reconcile/output/reconciliation_report.json
```

## 作为库复用

```python
from packageurl.contrib.reconcile import (
    load_legacy_index,
    load_import_batch,
    reconcile_imports,
)

ledger = load_legacy_index("tests/data/reconcile/legacy_ledger.json")
batch = load_import_batch("tests/data/reconcile/import_coordinates.json")
report = reconcile_imports(batch.coordinates, ledger)

for item in report.items:
    print(item.disposition, item.item_key, item.legacy_ids)

report.write_json("report.json")
print(report.render_markdown())
```

## 安全边界

- 旧编号、原始坐标、旧访问资格在输入与输出中均逐字保留，步骤不修改输入。
- 只有同一生态内、由确定性归一规则证明同一的坐标才会并入；
  相似度永不作为合并证据。
- 访问资格仅沿“已证明同一”的旧链接汇总，并带 `grant -> legacy_id` 来源；
  待确认冲突与跨生态同名场景不发生任何访问资格转移。
- 未知生态默认只做逐字比较（`raw_coordinate_verbatim`），不做大小写折叠，
  可通过扩展 `canonicalize_name` 的规则注册表加入新生态的证明规则。
