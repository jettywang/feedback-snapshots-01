# Run-limit provenance regression (FB-20261204-WORK-58389)

The release rule requires workflow authors to **explicitly write a runtime
limit** (`timeout-minutes` in GitHub Actions terms). `check-jsonschema
--fill-defaults` assigns schema `default` values while validating, so a
workflow that omits the limit can produce a post-validation instance whose
limit is value-identical to one where the author wrote it by hand. The two
files then look the same at the only observation point a filled view offers.

This directory holds the fixtures and decision records for the regression
suite in `../test_run_limit_provenance_regression.py`, which tells the two
facts apart **through the real validation entry point**
(`check-jsonschema` CLI and `SchemaChecker` → `SchemaLoader` →
`_extend_with_default` in `src/check_jsonschema/schema_loader/main.py`).

## Observation points

1. **Parsed original declaration** — the workflow file parsed by
   `check_jsonschema.instance_loader.InstanceLoader` and deep-copied before
   validation. This is the only evidence of what the submitter wrote.
2. **Default-filled instance** — the same parsed object after the production
   fill-defaults validator has fully consumed `validator.iter_errors(...)`.
   The default hook mutates the instance in place.

A runtime-limit item is classified as:

- `submitter-declared` when the path exists at observation point 1 (the
  validator never overwrites an existing value);
- `validator-assigned` when it is absent at point 1 but present at point 2
  with the schema default value.

## Composition case

`release_run_limits.schema.json` mirrors the shipped
`src/check_jsonschema/builtin_schemas/custom/github-workflows-require-timeout.json`:
a `oneOf` where **only the standard-job branch** carries a `default` for the
run limit; the reusable-workflow branch has none. jsonschema descends into
every `oneOf` branch while collecting errors, so the default hook can insert
the sole default while probing a non-matching branch. Provenance is therefore
always decided by comparing the two observation points, never from the filled
instance alone. The sequential two-branch contrast test pins this behavior.

## Contents

- `release_run_limits.schema.json` — small composition schema (two `oneOf`
  branches, single-branch default).
- `workflows/release-explicit-limit.yml` — workflow #1: `timeout-minutes: 360`
  written by the submitter.
- `workflows/release-defaulted-limit.yml` — workflow #2: limit omitted;
  `360` is assigned by the validation process. After filling, its parsed
  instance is deeply equal to workflow #1's.
- `decisions/release-explicit-limit.decision.md` — decision record DCR-58389-01
  (approve: the limit is explicitly declared).
- `decisions/release-defaulted-limit.decision.md` — decision record DCR-58389-02
  (block: the value is validator-assigned, not an author declaration).

## Run

```sh
.venv/bin/python -m pytest -q -o addopts= \
  tests/acceptance/test_run_limit_provenance_regression.py
```

The suite also drives the real CLI via the `run_line` fixture and checks the
shipped `github-workflows-require-timeout` builtin rule, including that
invalid explicit values (e.g. `timeout-minutes: 0`) still fail with and
without `--fill-defaults` and are never replaced by the default.

## 需求对照（FB-20261204-WORK-58389）

- “发布规则要求作者明确写出运行限制，`check-jsonschema` 补默认值后两份文件
  看起来一样” → 两份小工作流 `workflows/release-explicit-limit.yml`（提交者
  显式写 `timeout-minutes: 360`）与 `workflows/release-defaulted-limit.yml`
  （缺省，验证期被赋值 `360`）；
  `test_two_workflows_identical_after_fill_but_provenance_differs` 断言验证后
  实例逐值相同、解析原声明的来源事实相反。
- “从解析后的原声明到带默认值的实例都可核对” → `ProvenanceRunner` 用生产
  `InstanceLoader` 取解析原声明并深拷贝，再经 `SchemaChecker.get_validator`
  构造的生产 fill-defaults 验证器完整消费 `iter_errors`，保留被原地改写的
  带默认值实例；`ProvenanceObservation.is_submitter_declared` /
  `is_validator_assigned` 与 `added_leaf_paths` 逐项核对。
- “组合条件中只有一个分支采用默认值” → schema 的 `oneOf` 仅标准作业分支带
  `default: 360`；序列对照同时覆盖匹配分支赋值与复用调用分支探测时的跨分支
  旁路上赋值，并对仓库内置 `github-workflows-require-timeout` 真实规则复现。
- “维持已有的配置值验证结果” → 显式合法值两种模式均通过且不被改写；缺省工作流
  不带 `--fill-defaults` 退出 1、带则退出 0；显式非法值 `timeout-minutes: 0`
  两种模式均失败且保留 `0`；既有 `test_fill_defaults.py` 与
  `custom_schemas/test_github_workflow_require_explicit_timeout.py` 全部保持通过。
- “两份小工作流各留一条决策记录” →
  `decisions/release-explicit-limit.decision.md`（DCR-58389-01，
  `submitter-declared`，批准）与
  `decisions/release-defaulted-limit.decision.md`（DCR-58389-02，
  `validator-assigned`，驳回整改）；
  `test_decision_record_names_its_workflow_and_provenance_verdict` 校验记录
  与工作流、判定标记一一对应。
- “两分支先后验证的对照” →
  `test_two_composition_branches_validated_in_sequence_contrast` 在同一个真实
  验证器上按分支顺序连续观察三次（分支 0 显式声明 → 分支 0 缺省赋值 →
  分支 1 无默认分支的跨分支补值），并以台账直接断言每一项是
  “提交者明确声明”还是“校验过程赋值”。

