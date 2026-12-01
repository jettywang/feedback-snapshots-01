# PURL 规则离线对比与迁移回执

团队自维护多个软件生态的 PURL 校验规则。每次规则发布升级，需要对存量已批准坐标做一次
审查。本工具在**完全离线**的条件下，对两代规则重放同一批坐标，按**实际变化**挑出需要
重审的条目，并给出可逐项对账、可回滚验证的迁移回执。

## 设计约束

- **既有批准继续有效**：已批准坐标的原始依据（`approved_finding`）只读取、永不重算覆盖。
- **待处理与已确认分离**：迁移回执是不可变记录；人工确认写入独立的、只追加的
  `review-log.json`，回执文件本身不被改写。
- **无法比对必须说明原因**：某一代缺少类型规则（`unknown-type`）或 purl 无法解析
  （`unparseable-purl`）时标记 `incomparable` 并写明原因，原始依据原样保留。
- **逐项可对账**：每个回执条目都带两代规则指纹、两代校验结果及结果签名；回滚时重放
  规则并逐条比对签名。
- **防篡改**：回执整体带 SHA-256 摘要，审查日志每条目也带摘要；任何事后修改都会在
  `rollback` 校验中暴露（退出码非零）。

## 目录结构

```
tools/rule_migration/
├── packageurl_migration/
│   ├── models.py      # TypeRule / RuleSet / Coordinate / MigrationReceipt 数据模型与指纹
│   ├── engine.py      # 离线校验引擎与两代结果对比分类
│   ├── migration.py   # 回执生成、审查流转、回滚对账
│   └── cli.py         # snapshot / migrate / confirm / show / rollback 子命令
└── examples/
    ├── rules/
    │   ├── v1/        # 2026.10 代：pypi / npm / maven
    │   └── v2/        # 2026.11 代：新增 swid 类型，收紧 pypi 名称规则，调整 npm/maven
    └── ledger.json    # 7 条存量已批准坐标
```

## 变化分类（change_status）

对同一坐标在两代规则下的校验结果签名做比较：

| 状态 | 含义 | 默认审查状态 |
| --- | --- | --- |
| `unchanged` | 两代 findings 完全一致，原依据继续有效 | confirmed |
| `improved` | 最高严重级下降（如告警消失） | confirmed |
| `regressed` | 最高严重级上升（如新规则报错） | pending |
| `changed` | 同级严重但 finding 内容变化（如限定符替换） | pending |
| `incomparable` | 缺规则或无法解析，附 `incomparable_reason` | pending |

只有 `regressed` / `changed` / `incomparable` 进入待重审队列；`unchanged` 与 `improved`
自动确认，避免对存量坐标做无差别重审。

## 工作流

所有命令均离线运行，不访问任何网络。

```sh
# 1. 查看某代规则的确定性快照与指纹
PYTHONPATH=tools/rule_migration .venv/bin/python -m packageurl_migration.cli \
  snapshot tools/rule_migration/examples/rules/v2

# 2. 两代规则对比，生成迁移回执（严格模式纳入限定符校验）
PYTHONPATH=tools/rule_migration .venv/bin/python -m packageurl_migration.cli migrate \
  --old-ruleset tools/rule_migration/examples/rules/v1 \
  --new-ruleset tools/rule_migration/examples/rules/v2 \
  --ledger    tools/rule_migration/examples/ledger.json \
  --work-dir  ./migration-work --strict

# 3. 人工确认待处理条目（可逐条，也可 --all-pending）
PYTHONPATH=tools/rule_migration .venv/bin/python -m packageurl_migration.cli confirm \
  --receipt RCP-0001 --work-dir ./migration-work \
  --items COORD-0001 COORD-0002 --by reviewer-a

# 4. 查看回执与合并审查日志后的有效审查状态
PYTHONPATH=tools/rule_migration .venv/bin/python -m packageurl_migration.cli show \
  --receipt RCP-0001 --work-dir ./migration-work

# 5. 回滚：重放旧代或新代规则，逐项核对结果签名（全部一致退出码为 0）
PYTHONPATH=tools/rule_migration .venv/bin/python -m packageurl_migration.cli rollback \
  --receipt RCP-0001 --ruleset tools/rule_migration/examples/rules/v1 \
  --work-dir ./migration-work
```

## 编号与产物

- 回执编号在工作区内单调递增：`RCP-0001`、`RCP-0002`……重跑不会覆盖既有回执
  （同名写入直接报错）。
- 产物位于 `--work-dir`：
  - `receipts/RCP-XXXX.json`：不可变迁移回执，含两代规则集指纹、每代规则指纹、
    逐条结果与签名、分类汇总、整体摘要。
  - `review-log.json`：只追加的人工确认流水，每条记录引用回执摘要并自带摘要。

## 示例覆盖的两类规则变化

`examples/` 用两代小规则完整追踪了题目要求的两种变化：

1. **新增类型**：`swid` 仅存在于 v2。v1 下坐标 `COORD-0005` 为 `unknown-type`，
   因此标记 `incomparable`（原因 `unknown-type`），人工批准的原始依据保留，
   v2 的新规则结果单独记录，不覆盖旧依据。
2. **已有坐标规则变更**：v2 给 `pypi` 增加名称正则
   `[a-z0-9]+(-[a-z0-9]+)*`，导致 `COORD-0001/0002/0006` 由 valid 变为
   `name-pattern` 错误，标记 `regressed` 进入重审；`npm` 大小写规则放宽使
   `COORD-0003` 告警消除（`improved`）；`maven` 限定符集合替换使
   `COORD-0004` 出现同级内容变化（`changed`，仅严格模式）。

## 测试

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_rule_migration.py
```

测试覆盖：五类变化分类、只对实际变化项重审、原始依据不被覆盖、回执/日志摘要防篡改、
回执编号递增、确认幂等、两代回滚逐项对账，以及 CLI 端到端流程。
