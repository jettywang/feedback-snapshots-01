# Per-Group Update Admission (Freeze-Window Gates)

During a release freeze a team may want `pipenv update` to touch only the
development group (`[dev-packages]` → lock section `develop`).  The
deployment group (`[packages]` → lock section `default`) and the development
group declare different top-level packages, but their dependency closures can
share an indirect dependency.  A full solver candidate can therefore change
groups nobody asked for, and a change can be marker-gated so it only takes
effect on one target interpreter (for example a shared release that requires
`python_version >= '3.12'`).

Pipenv's **group admission** flow makes these group changes explicit and
CI-gatable.  It is opt-in: without any admission flag or environment
variable, `pipenv update` behaves exactly as before (lock then sync).

## The group impact report

Every admission run resolves the **complete candidate lock** for all Pipfile
categories (not just the requested selection) and compares it with the
on-disk `Pipfile.lock`.  Each group is classified as one of:

- `requested` — the group the update selection asked for (for example
  `--categories develop` or `--dev`);
- `impacted` — a group that was not requested but whose solver candidate
  contains a substantive change (typically a shared indirect dependency);
- `cosmetic-only` — the candidate differs only by package/entry output
  ordering, hash/extras list order, or equivalent marker representation
  (quote/spacing rewrites, or a marker-condition edit that does not change
  adoption on any supplied target environment);
- `unchanged`.

Each substantive package change records:

- the changed fields (`version`, `hashes`, `source`, `markers`, ...);
- the target deployments on which the change is effective (marker
  projection against `--target-env` environments);
- its source chain through the dependency graph (when an offline graph is
  supplied to the API, as the bundled demo does).

A marker-gated change is annotated with the deployment it affects, e.g.
`affects deployment(s): deploy-py312`, and the report flags targets where the
new pin is inactive.

## CI usage

### 1. Plan (read-only)

Resolve the candidate and print the report without writing `Pipfile.lock`
and without installing anything:

```console
$ pipenv update --categories develop --admission-plan --admission-json \
    --target-env deploy-py311:python_version=3.11 \
    --target-env deploy-py312:python_version=3.12
```

The JSON payload contains `candidate_digest`, `required_groups`,
`impacted_groups`, `cosmetic_groups`, per-group changes, target effects and
provenance.  The human-readable form (without `--admission-json`) prints the
same classification for logs and approvers.

### 2. Approve the affected groups

Approval sets come from three sources, merged together:

- repeatable `--admit-group GROUP` (canonical lock sections `default`,
  `develop`, custom categories, or Pipfile categories `packages` /
  `dev-packages`);
- the `PIPENV_ADMIT_GROUPS` environment variable (comma/space separated);
- a JSON `--admission-file FILE` approval document.

An approval document produced for a plan can bind the candidate digest so an
approval for a different candidate is rejected:

```json
{
  "schema": "pipenv-group-admission-approval/1",
  "candidate_digest": "sha256:<digest from the plan>",
  "approver": "ci-release-bot",
  "approved_groups": ["develop", "default"],
  "targets": [
    {"name": "deploy-py311", "markers": {"python_version": "3.11"}},
    {"name": "deploy-py312", "markers": {"python_version": "3.12"}}
  ]
}
```

### 3. Apply the same candidate

```console
$ pipenv update --categories develop \
    --admission-file approval.json \
    --target-env deploy-py311:python_version=3.11 \
    --target-env deploy-py312:python_version=3.12
```

The gate evaluates the freshly resolved candidate against the approval set.

- If any group with a substantive change is unapproved, or the admission
  file binds a different candidate digest, Pipenv prints the report and
  exits with code `3`.  **No `Pipfile.lock` write and no install/sync call
  happens.**
- Once every affected group is approved, the solver candidate is committed
  through the normal atomic lockfile writer (with fresh `_meta`) and the
  usual sync/install step runs.  The committed lock therefore matches the
  solver's actual group changes, including shared indirect dependencies in
  groups outside the requested selection.

For a freeze window that only permits the development group, the first CI
run approves only `develop`; the report reveals any `impacted` deployment
group (for example `default` via a shared indirect dependency).  The
approver reviews the target annotations and provenance, adds the second
group to the approval document for the **same candidate digest**, and
re-runs.

`--require-admission` (or `PIPENV_GROUP_ADMISSION=true`) enables the gate
without pre-populating approvals, so every substantive group blocks until
explicitly approved.

## Programmatic API

The analysis and gate live in
[`pipenv/routines/group_admission.py`](https://github.com/pypa/pipenv/blob/main/pipenv/routines/group_admission.py):

- `build_admission_report(baseline_lock, candidate_lock, requested_groups=..., targets=..., graph=...)`
  — side-effect-free three-way classification;
- `OfflineDependencyGraph` — deterministic offline graph with per-state
  catalogs, per-target expansion and source-path provenance;
- `build_approval_set(...)` / `load_approval_document(...)` and
  `evaluate_decision(report, approval)` — merging and the gate;
- `render_admission_report(report, decision)` and `report_to_dict(...)` —
  text/JSON output;
- `run_group_admission(project, ctx, options, ...)` — the orchestration used
  by `pipenv update` (candidate resolution via `do_lock(write=False)`, real
  `project.lockfile.write`, then `do_sync`).

## Offline scenario demo

`examples/group_admission_demo/` ships two target environments
(`deploy-py311`, `deploy-py312`) and three groups (`default`, `develop`,
`test`) as offline dependency graphs:

- `graph_dev_only.json` — the same top-level dev update changes only
  `develop`; one approval commits;
- `graph_shared.json` — the same update moves a shared indirect dependency
  into `default` too, marker-gated to `deploy-py312`; the first
  develop-only approval blocks with zero lock writes/install calls, and the
  second approval bound to the same candidate digest commits both groups.

Run it with the repository environment:

```console
$ .venv/bin/python examples/group_admission_demo/run_demo.py
```

The corresponding unit and scenario tests are
`tests/unit/test_group_admission.py` and
`tests/unit/test_group_admission_scenario.py`.
