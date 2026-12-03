# 决策记录 DCR-58389-01：显式声明运行限制的发布工作流

- 记录编号：DCR-58389-01
- 日期：2026-12-04
- 关联工作流：`../workflows/release-explicit-limit.yml`
- 关联规则 schema：`../release_run_limits.schema.json`（与仓库内置发布规则
  `check_jsonschema/builtin_schemas/custom/github-workflows-require-timeout.json`
  的组合结构同构：`oneOf` 的标准作业分支是唯一携带运行限制 `default` 的分支）
- 真实验证入口：`check-jsonschema` CLI / `check_jsonschema.checker.SchemaChecker`
  → `check_jsonschema.schema_loader.main.SchemaLoader.get_validator`
  → `_extend_with_default`
- Provenance verdict: `submitter-declared`（运行限制由提交者明确声明）

## 发布规则要求

发布规则要求配置作者在工作流中**明确写出运行限制**（GitHub Actions 语义下即
job 级 `timeout-minutes`）。校验器补默认值产生的字段不能算作作者声明。

## 两个观察点的核对结果

1. **解析后的原声明**（经 `check_jsonschema.instance_loader.InstanceLoader`
   解析工作流文件、在验证前深拷贝留证）：
   `jobs.release.timeout-minutes == 360`，该键明确存在于提交者提交的 YAML 中。
2. **带默认值的实例**（经真实入口以 `--fill-defaults` 完整消费
   `validator.iter_errors(...)` 后的同一对象）：
   `jobs.release.timeout-minutes` 仍为 `360`，值未被默认值机制改写
   （`_extend_with_default` 仅在键缺失时赋值，显式值永远优先）。

无论是否带 `--fill-defaults`，CLI 对该工作流的退出码均为 0。

## 组合条件说明

schema 的 `oneOf` 有两个分支：分支 0（标准作业）要求 `runs-on` 与
`timeout-minutes`，并在 `timeout-minutes` 上声明 `default: 360`，是唯一采用
默认值的分支；分支 1（复用工作流调用）只要求 `uses`，没有运行限制默认值。
本工作流命中分支 0，且提交者写入的值恰好与该默认值相同——因此验证后的实例与
另一份"缺省后被补值"的工作流逐值相同，但来源判定以观察点 1 为准。

## 决策

**批准发布。** 运行限制项 `jobs.release.timeout-minutes=360` 由提交者明确声明，
满足发布规则；校验过程没有对该项赋值。

## 回归证据

- `tests/acceptance/test_run_limit_provenance_regression.py::test_parsed_original_records_submitter_declared_limit`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_two_workflows_identical_after_fill_but_provenance_differs`
- `tests/acceptance/test_run_limit_provenance_regression.py::test_cli_real_entry_validates_explicit_workflow_in_both_modes`

复现命令（仓库根目录）：

```sh
.venv/bin/check-jsonschema \
  --schemafile tests/acceptance/run_limit_regression/release_run_limits.schema.json \
  tests/acceptance/run_limit_regression/workflows/release-explicit-limit.yml
.venv/bin/check-jsonschema --fill-defaults \
  --schemafile tests/acceptance/run_limit_regression/release_run_limits.schema.json \
  tests/acceptance/run_limit_regression/workflows/release-explicit-limit.yml
```
