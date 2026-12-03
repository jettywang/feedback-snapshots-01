---
title: Build plan review
ref: plan-review
---

# Reviewing the approved build steps before a run

Release approvers need to see, *before* cibuildwheel starts building, exactly
which commands each target will run and where each decision came from. Reading
the configuration files by hand is error-prone: defaults, platform tables,
`overrides` selectors, environment variables and inheritance all merge in a
fixed cascade, and platform-level preparation has a different execution
convention from per-target hooks.

cibuildwheel provides a machine-readable **review plan** that is built with the
same `Options` resolution and `BuildSelector` machinery as a real run. Nothing
is built or executed while generating it.

## `--print-plan`

```sh
cibuildwheel --platform macos --print-plan path/to/project
```

The command prints a JSON document and exits with status `0`. It works with the
same arguments and environment as a normal invocation (`--config-file`,
`--only`, `--archs` via configuration or `CIBW_ARCHS`, …).

The plan contains:

- `selection` — the resolved `build`, `skip`, `test-skip`, `archs` and `enable`
  rules, each with its full cascade trace and the effective source; plus the
  `requires-python` source and any CLI `--enable` groups.
- `overrides` — every declared `[tool.cibuildwheel.overrides]` rule with its
  `select` pattern, source location (file and line), raw options, inheritance
  rules, and the selected/all candidate identifiers it matches.
- `platform_steps` — platform-group preparation (`before-all`). On macOS and
  Windows cibuildwheel runs this **once per platform invocation**, resolving it
  from the first selected identifier's options; on Linux the platform module
  groups configurations into container build steps keyed by platform tag, image
  and `before-all`.
- `targets` — the selected identifiers in the platform module's enumeration
  order. Each target carries its matched override indices, resolved environment
  variables with per-variable sources, and its ordered steps
  (`before_build`, `build_wheel`, `repair`, `audit`, `before_test`, `test`).
  Every step has the resolved command/argv and a `trace` of all cascade layers
  with the decisive layer flagged.
- `excluded` — every candidate identifier the platform module enumerates that
  is not selected, with one or more reasons (`architecture`, `build_pattern`,
  `skip_pattern`, `enable_group`, `requires_python`) and the source rule that
  caused the exclusion.

Source references look like
`/path/to/pyproject.toml [tool.cibuildwheel.overrides[0]] select='cp312-macosx_arm64' before-build`
and include a best-effort TOML line number, so an approver can open the exact
rule.

## Programmatic API

```python
from cibuildwheel.plan import build_review_plan

plan = build_review_plan(package_dir="path/to/project", platform="macos", env=os.environ)
print(plan.to_json())
```

If you already constructed `Options` (for example inside a tool that drives
`cibuildwheel.__main__`), use `plan_from_options(options, selected_identifiers=...)`.

`format_plan_review(plan)` renders an approver-friendly plain-text report.

## Local stub execution and sequence verification

The companion module `cibuildwheel.plan_stub` contains a recording command
runner and an executor that drives a plan using the real execution convention
(shared platform preparation first, once per group; then each target's pipeline
in identifier order). It never spawns a shell or a build: every planned step
becomes a `CallRecord` with its sequence number, scope (`platform` vs
`target`), target/anchor identifiers, command, resolved environment snapshot and
source reference.

```python
from cibuildwheel.plan_stub import StubPlanExecutor, reconcile_plan_record

record = StubPlanExecutor().execute(plan)
report = reconcile_plan_record(plan, record)
assert report.ok
assert report.shared_preparation_count == 1
```

`reconcile_plan_record` checks that the recorded sequence matches the planned
step order and that the shared `before_all` call occurs exactly once and
precedes every target-scoped call.

## Worked two-architecture scenario

The repository ships a checked-in scenario under
[`examples/plan_review`](https://github.com/pypa/cibuildwheel/tree/main/examples/plan_review):

- `fixture_project/pyproject.toml` selects `cp312-macosx_x86_64` and
  `cp312-macosx_arm64` with `build = "cp312-macosx_*"` and
  `archs = ["x86_64", "arm64", "universal2"]`;
- `skip = ["*universal2*"]` gives the excluded `cp312-macosx_universal2` a
  reviewable skip-rule source;
- a project-level `before-all` is the shared platform preparation;
- an override `select = "cp312-macosx_arm64"` replaces that target's
  `before-build` and appends a target environment variable;
- `CIBW_ENVIRONMENT` together with `CIBW_INHERIT="environment: append"` adds an
  environment-layer variable, exercising all three environment sources.

Run the verification driver (it also cross-checks the selection against the
real `cibuildwheel --print-build-identifiers` CLI, rebuilds each architecture
plan separately via `CIBW_BUILD`, and writes JSON evidence to
`examples/plan_review/out/`):

```sh
.venv/bin/python examples/plan_review/run_review.py
```

The driver asserts 19 comparison checks. The combined two-target run records
the sequence:

1. `#00 before_all` — `SHARED-PLATFORM`, the project `before-all`, exactly once,
   anchored at the first target `cp312-macosx_x86_64`;
2. `#01–#04` — the x86_64 target's default `before_build` (project config),
   core `build_wheel`, platform-default `repair` and default `audit`;
3. `#05–#08` — the arm64 target's overridden `before_build` (override source),
   then its `build_wheel`, `repair` and `audit`.

The key invariant: the shared platform command appears exactly once in the
execution record and never as a per-target call, while the override command
appears only for the arm64 target and the default hook only for x86_64. The
driver additionally rebuilds each architecture as a standalone plan
(`CIBW_BUILD=cp312-macosx_x86_64` / `..._arm64`): each rebuild selects one
target, keeps exactly one shared `before_all`, and records the default hook for
x86_64 versus the override hook for arm64 — the two plan rebuilds explain the
difference via their recorded calls. `reconcile_plan_record` enforces the
sequence alignment and the single shared-preparation count. The matching unit
tests live in `unit_test/plan_review_test.py`.
