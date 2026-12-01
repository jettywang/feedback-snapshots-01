"""End-to-end offline scenario tests for per-group update admission.

These tests load the executable scenario harness shipped with the demo
(``examples/group_admission_demo/scenario.py``) and the two offline
dependency graphs (two target environments × three groups).  They verify
the exact acceptance cycle from the task:

* the same top-level dev update changes only ``develop`` in the
  ``dev-only`` graph;
* in the ``shared-cross-group`` graph it also moves a shared indirect
  dependency in the deployment (``default``) group, marker-gated to
  ``deploy-py312``;
* the first approval (develop only) blocks before any real lock write
  or install call;
* adding the second group's approval to the *same candidate digest*
  commits the real ``Pipfile.lock`` through the real writer and runs the
  sync/install boundary exactly once;
* each committed group's change traces to its own top-level source.

A separate test drives :func:`pipenv.routines.update.do_update` itself
with the graph plugged into the real ``venv_resolve_deps`` boundary,
proving the CLI/routine wiring and the blocked exit code.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipenv.routines.context import AdmissionOptions, RoutineContext
from pipenv.routines.group_admission import BLOCKED_EXIT_CODE
from pipenv.routines.update import do_update

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_DIR = REPO_ROOT / "examples" / "group_admission_demo"
GRAPH_DIR = DEMO_DIR / "graphs"

_spec = importlib.util.spec_from_file_location(
    "group_admission_demo_scenario", DEMO_DIR / "scenario.py"
)
scenario = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(scenario)


def _group_report(evidence: dict, run_index: int, group: str) -> dict:
    return next(
        g
        for g in evidence["runs"][run_index]["report"]["groups"]
        if g["group"] == group
    )


def test_dev_only_graph_single_approval_commits_only_dev_change(tmp_path, monkeypatch):
    root = tmp_path / "dev-only"
    root.mkdir()
    monkeypatch.chdir(root)

    evidence = scenario.execute_cycle(
        GRAPH_DIR / "graph_dev_only.json", root=str(root), change_cwd=False
    )

    assert evidence["profile"] == "dev-only"
    assert len(evidence["runs"]) == 1
    assert evidence["runs"][0]["status"] == "committed"
    assert evidence["write_calls"] == 1
    assert evidence["sync_calls"] == 1

    committed = evidence["committed_lock"]
    assert committed["develop"]["devtool"]["version"] == "==2.0.0"
    assert committed["develop"]["sharedlib"]["version"] == "==2.0.0"
    # Deployment group stays on the old shared indirect release because
    # deployapp constrains sharedlib<2.
    assert committed["default"]["sharedlib"]["version"] == "==1.4.2"
    assert committed["default"]["deployapp"]["version"] == "==1.0.0"

    default_group = _group_report(evidence, 0, "default")
    assert default_group["classification"] == "unchanged"
    dev_group = _group_report(evidence, 0, "develop")
    assert dev_group["classification"] == "requested"
    substantive = {c["name"] for c in dev_group["changes"] if c["classification"] == "substantive"}
    assert substantive == {"devtool", "sharedlib"}

    test_group = _group_report(evidence, 0, "test")
    assert test_group["classification"] == "cosmetic-only"
    six = next(c for c in test_group["changes"] if c["name"] == "six")
    assert six["classification"] == "cosmetic"


def test_shared_graph_two_phase_approval_binds_same_candidate(tmp_path, monkeypatch):
    root = tmp_path / "shared"
    root.mkdir()
    monkeypatch.chdir(root)

    evidence = scenario.execute_cycle(
        GRAPH_DIR / "graph_shared.json", root=str(root), change_cwd=False
    )

    runs = evidence["runs"]
    assert [run["status"] for run in runs] == ["blocked", "committed"]
    assert runs[0]["missing"] == ["default"]
    assert runs[1]["missing"] == []
    # The second approval document is bound to the first run's digest and
    # the candidate is deterministic: both runs describe the same candidate.
    assert runs[0]["candidate_digest"] == runs[1]["candidate_digest"]

    # Nothing was written/installed while blocked; the single commit write
    # and single sync happen only on the approved second run.
    assert evidence["write_calls"] == 1
    assert evidence["sync_calls"] == 1

    committed = evidence["committed_lock"]
    assert committed["develop"]["devtool"]["version"] == "==2.0.0"
    default_shared = committed["default"]["sharedlib"]
    assert default_shared["version"] == "==2.0.0"
    assert "3.12" in default_shared.get("markers", "")
    assert committed["develop"]["sharedlib"]["version"] == "==2.0.0"

    default_group = _group_report(evidence, 0, "default")
    assert default_group["classification"] == "impacted"
    change = next(c for c in default_group["changes"] if c["name"] == "sharedlib")
    assert change["classification"] == "substantive"
    assert change["applies_to"] == ["deploy-py312"]
    sources = [p["source"] for p in change["provenance"]]
    assert any("default[deployapp] > sharedlib" == source for source in sources)

    dev_group = _group_report(evidence, 0, "develop")
    dev_change = next(c for c in dev_group["changes"] if c["name"] == "sharedlib")
    dev_sources = [p["source"] for p in dev_change["provenance"]]
    assert any("develop[devtool] > sharedlib" == source for source in dev_sources)

    test_group = _group_report(evidence, 0, "test")
    assert test_group["classification"] == "cosmetic-only"

    # The approval file written for phase two exists and binds the digest.
    approval_file = root / "admission-approval.json"
    assert approval_file.exists()
    approval_doc = json.loads(approval_file.read_text(encoding="utf-8"))
    assert approval_doc["approved_groups"] == ["develop", "default"]
    assert approval_doc["candidate_digest"] == runs[0]["candidate_digest"]


def test_do_update_routine_gate_blocks_then_commits_with_real_boundaries(
    tmp_path, monkeypatch
):
    """Drive ``do_update`` with the graph at the real resolver boundary."""
    profile_data = scenario.load_profile(GRAPH_DIR / "graph_shared.json")
    root = tmp_path / "routine"
    root.mkdir()
    monkeypatch.chdir(root)

    project = scenario.create_project(root, profile_data, change_cwd=False)

    write_calls: list[dict] = []
    real_write = project.lockfile.write

    def recording_write(content):
        write_calls.append(copy.deepcopy(dict(content)))
        return real_write(content)

    project.lockfile.write = recording_write  # type: ignore[method-assign]

    sync_calls: list[tuple] = []

    def recording_sync(proj, ctx):
        sync_calls.append((proj, ctx))

    monkeypatch.setattr("pipenv.routines.update.ensure_project", lambda *a, **k: None)
    monkeypatch.setattr(
        "pipenv.utils.resolver.venv_resolve_deps",
        scenario.make_graph_resolver_fake(profile_data),
    )
    monkeypatch.setattr("pipenv.routines.sync.do_sync", recording_sync)

    target_specs = scenario.target_specs(profile_data)
    blocked_ctx = RoutineContext.from_cli(
        categories=["develop"],
        admission=AdmissionOptions(
            enabled=True, admit_groups=("develop",), target_specs=tuple(target_specs)
        ),
    )

    # Phase 1: only the dev group is approved -> blocked exit, no side effects.
    with pytest.raises(SystemExit) as excinfo:
        do_update(project, blocked_ctx)
    assert excinfo.value.code == BLOCKED_EXIT_CODE
    assert write_calls == []
    assert sync_calls == []

    # The on-disk lock is still the baseline (sharedlib 1.4.2 in default).
    on_disk_after_block = json.loads(Path(project.lockfile.location).read_text("utf-8"))
    assert on_disk_after_block["default"]["sharedlib"]["version"] == "==1.4.2"

    # Phase 2: both affected groups approved against the same graph candidate.
    approved_ctx = RoutineContext.from_cli(
        categories=["develop"],
        admission=AdmissionOptions(
            enabled=True,
            admit_groups=("develop", "default"),
            target_specs=tuple(target_specs),
        ),
    )
    do_update(project, approved_ctx)  # must not exit

    assert len(write_calls) == 1
    assert len(sync_calls) == 1
    committed = json.loads(Path(project.lockfile.location).read_text("utf-8"))
    assert committed["default"]["sharedlib"]["version"] == "==2.0.0"
    assert committed["develop"]["devtool"]["version"] == "==2.0.0"
    # The captured install call carries the update selection context.
    _, sync_ctx = sync_calls[0]
    assert list(sync_ctx.package_selection.categories) == ["develop"]


def test_shipped_demo_script_runs_successfully():
    """The reviewer-facing executable demo must be green in this checkout."""
    result = subprocess.run(
        [sys.executable, str(DEMO_DIR / "run_demo.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stderr[-4000:] + result.stdout[-4000:]
    assert "All acceptance expectations passed" in result.stdout
