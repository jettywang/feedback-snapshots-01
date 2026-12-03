# Plan review scenario: two architectures, shared platform preparation

This directory contains the reproducible acceptance scenario for the
pre-build **approval plan** feature (`cibuildwheel/plan.py`,
`cibuildwheel/plan_stub.py`, and the `cibuildwheel --print-plan` CLI flag).

It answers the release-approval question: *before cibuildwheel builds
anything, what approved steps will each target run, and where did each step
come from?*

## Run it

From the repository root, using the project virtualenv:

```sh
.venv/bin/python examples/plan_review/run_review.py
```

The script:

1. Builds the review plan for the fixture project with cibuildwheel's real
   `Options`/`OptionsReader` cascade and the macOS platform selector — it does
   not parse config files itself.
2. Drives the local stub executor (`StubPlanExecutor` + `StubCommandRunner`),
   which records the ordered call sequence instead of spawning commands.
3. Cross-checks the selected identifiers against the real CLI
   (`python -m cibuildwheel --platform macos --print-build-identifiers`).
4. Runs 19 comparison assertions over selected targets, source provenance,
   the actual call sequence, and two per-architecture plan rebuilds.
5. Writes JSON evidence to `out/` (`plan.json`, `execution-record.json`,
   `reconciliation.json`, `comparison.json`, `rebuilds.json`).

Exit code `0` means every check passed.

## Scenario mapping

The fixture `fixture_project/pyproject.toml` selects exactly two targets of
different architectures:

- `cp312-macosx_x86_64` — keeps the project-level default `before-build`;
  it is also the first selected identifier, so the shared platform
  `before-all` is resolved from its options (matching
  `cibuildwheel/platforms/macos.py: build()`).
- `cp312-macosx_arm64` — matches the override
  `select = "cp312-macosx_arm64"`, which replaces its `before-build` with an
  approved target-specific command and appends a target environment variable
  (`inherit = { environment = "append" }`).

Three kinds of reviewable sources are exercised:

- **Override rules** — `[[tool.cibuildwheel.overrides]]` with select pattern,
  source file/line and matched identifiers.
- **Environment options** — project `environment` table (both targets), the
  override `environment` table (arm64 only), and `CIBW_ENVIRONMENT` merged via
  `CIBW_INHERIT="environment: append"` (both targets); every variable carries
  its source layer.
- **Excluded targets** — `cp312-macosx_universal2` is excluded by
  `skip = ["*universal2*"]` (skip-rule source); CPython 3.13+ targets by the
  `build = "cp312-macosx_*"` pattern; PyPy/GraalPy candidates by the disabled
  enable groups.

## Convention invariant

The recorded sequence is
`before_all(platform, once) → x86_64 pipeline → arm64 pipeline`.
The shared `before_all` command appears exactly once (call `#00`, scope
`platform`, anchor `cp312-macosx_x86_64`) and never as a per-target call;
the override `before_build` appears only for arm64 and the default
`before_build` only for x86_64. `reconcile_plan_record` enforces the sequence
alignment and the single shared-preparation count.

The same scenario is covered by fast unit tests in
`unit_test/plan_review_test.py` (including the checked-in driver itself).
