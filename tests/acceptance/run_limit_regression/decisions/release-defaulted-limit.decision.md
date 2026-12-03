# 决策记录 DCR-58389-02：默认值补全的发布工作流（不得算作作者声明）

- 记录编号：DCR-58389-02
- 日期：2026-12-04
- 关联工作流：`../workflows/release-defaulted-limit.yml`
- 关联规则 schema：`../release_run_limits.schema.json`（与仓库内置发布规则
  `github-workflows-require-timeout` 同构；后者的标准作业 `oneOf` 分支同样在
  `timeout-minutes` 上声明 `default: 360`）
- 真实验证入口：`check-jsonschema` CLI / `SchemaChecker` → `SchemaLoader`
  → `_extend_with_default`
- Provenance verdict: `validator-assigned`（运行限制由校验过程赋值）

## 发布规则要求

发布规则要求配置作者**明确写出运行限制**。某些项目在提交前或 CI 中使用
`check-jsonschema --fill-defaults` 补默认值，使缺省文件在验证（或回写/导出）后
与显式声明的文件看起来一样；本记录固定这一差别的判定依据。

## 两个观察点的核对结果

1. **解析后的原声明**（`InstanceLoader` 解析、验证前留证）：
   `jobs.release` 仅含 `runs-on` 与 `steps`，**不存在** `timeout-minutes`。
2. **带默认值的实例**（真实入口 `--fill-defaults` 完整验证后）：
   `jobs.release.timeout-minutes == 360`，该键在原声明中缺失、在验证后出现，
   值等于组合 schema 中唯一的运行限制默认值
   （`oneOf[0].properties.timeout-minutes.default`）。

CLI 结果保持既有验证语义：

- 不带 `--fill-defaults`：退出码 1——标准作业分支要求 `timeout-minutes`，
  复用调用分支要求 `uses`，本作业两者都不满足；
- 带 `--fill-defaults`：退出码 0——默认值在分支 0 的 `properties` 钩子中写入，
  随后 `required` 校验通过。

## 组合条件中"只有一个分支采用默认值"的特殊情形

`oneOf` 校验会收集全部分支的错误：jsonschema 对每个分支 `descend` 并完整执行。
默认值填充挂载在 `properties` 关键字上，且直接改写共享实例，因此：

- 命中默认值分支的缺省作业（本工作流）：由匹配分支写入 `360`；
- 命中无默认值分支的复用调用作业（`jobs.<id>.uses`）：探测带默认值的分支 0 时，
  其 `properties` 钩子会先把 `timeout-minutes=360` 写入该作业，随后分支 0 因
  缺少 `runs-on` 失败、分支 1 匹配成功——最终实例同样出现 `360`，但该项仍是
  **校验过程在分支探测期间赋值**，而非提交者声明。

因此任何"验证后实例"层面的比对都无法单独判定来源；必须对照解析后的原声明。

## 决策

**驳回本次发布，要求整改。** 观察点 1 证明提交者未明确写出运行限制；观察点 2
中的 `timeout-minutes=360` 由校验过程赋值，不能满足发布规则。要求作者在工作流中
显式写入 `timeout-minutes`（建议值与策略一致，如 `360`，或按作业实际需要填写
`1..1440` 范围内的整数）后重新提交。发布门禁/回归以"解析后的原声明"为来源
判定凭据，默认填充只用于验证期补全，不改变提交事实。

## 回归证据

- `tests/acceptance/test_run_limit_provenance_regression.py::test_missing_limit_absent_in_original_but_assigned_after_validation`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_two_workflows_identical_after_fill_but_provenance_differs`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_two_composition_branches_validated_in_sequence_contrast`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_shipped_require_timeout_rule_cli_contrast`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_shipped_require_timeout_rule_attributes_single_branch_default`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_cli_fill_defaults_assigns_in_memory_and_never_rewrites_submission`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_decision_record_names_its_workflow_and_provenance_verdict`

复现命令（仓库根目录）：

```sh
# 不带补默认值：缺省运行限制被发布规则拒绝（退出码 1）
.venv/bin/check-jsonschema \
  --schemafile tests/acceptance/run_limit_regression/release_run_limits.schema.json \
  tests/acceptance/run_limit_regression/workflows/release-defaulted-limit.yml
# 带补默认值：校验通过，但 360 是校验过程赋值
.venv/bin/check-jsonschema --fill-defaults \
  --schemafile tests/acceptance/run_limit_regression/release_run_limits.schema.json \
  tests/acceptance/run_limit_regression/workflows/release-defaulted-limit.yml
# 仓库内置的真实发布规则呈现同一机制
.venv/bin/check-jsonschema --fill-defaults \
  --builtin-schema github-workflows-require-timeout \
  tests/acceptance/run_limit_regression/workflows/release-defaulted-limit.yml
```
