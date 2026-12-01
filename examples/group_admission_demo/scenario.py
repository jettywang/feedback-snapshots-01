"""Offline acceptance-scenario harness for Pipenv per-group admission.

This module prepares the *two target environments / three groups* offline
dependency graphs shipped under ``graphs/`` and drives the production
admission orchestrator (``pipenv.routines.group_admission.run_group_admission``)
against a real ``Project`` in a temporary directory.

What is real vs. substituted:

* ``Pipfile`` and ``Pipfile.lock`` are real files; the baseline lock is
  written through the real :class:`pipenv.utils.lockfile.Lockfile` atomic
  writer and the committed candidate goes through the same
  ``project.lockfile.write`` boundary (a spy records every write call and
  the exact content).
* Resolution is served by the deterministic
  :class:`~pipenv.routines.group_admission.OfflineDependencyGraph`
  (the offline dependency graph), so no network and no resolver subprocess
  are involved.  The pytest wiring test additionally plugs this graph
  into the real ``venv_resolve_deps`` boundary used by ``do_lock``.
* The install step is captured via a recording ``sync_runner`` standing
  in for ``pipenv.routines.sync.do_sync``; the demo/pytest assert that no
  sync call happens while the gate is blocked and exactly one happens
  after approval.

The two shipped profiles encode the two required worlds:

* ``graph_dev_only.json`` — the same top-level dev update changes only
  the ``develop`` group.
* ``graph_shared.json`` — the same update also moves the shared indirect
  dependency in the ``default`` (deployment) group, and that move is
  marker-gated to the ``deploy-py312`` interpreter.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

EXAMPLE_DIR = Path(__file__).resolve().parent
GRAPH_DIR = EXAMPLE_DIR / "graphs"

REPO_ROOT = EXAMPLE_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipenv.routines.context import AdmissionOptions, RoutineContext  # noqa: E402
from pipenv.routines.group_admission import (  # noqa: E402
    OfflineDependencyGraph,
    run_group_admission,
)
from pipenv.utils.dependencies import (  # noqa: E402
    get_lockfile_section_using_pipfile_category,
)


def load_profile(profile: str | Path) -> dict[str, Any]:
    path = Path(profile)
    if not path.is_absolute() and not path.exists():
        candidate = GRAPH_DIR / f"{profile}.json"
        if candidate.exists():
            path = candidate
    return json.loads(path.read_text(encoding="utf-8"))


def graph_for(profile_data: dict[str, Any]) -> OfflineDependencyGraph:
    return OfflineDependencyGraph(profile_data)


def _fake_hash(name: str, version: str) -> str:
    digest = hashlib.sha256(f"{name}=={version}".encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def build_lock_sections(
    profile_data: dict[str, Any],
    state: str,
    *,
    runner_python: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve one graph state with the runner interpreter into lock sections.

    The output mirrors the shape ``venv_resolve_deps`` hands to the lock
    writer: ``{section: {pkg: {"version": "==x", "hashes": [...]}}}`` with
    optional ``markers`` taken from the graph version node.
    """
    graph = graph_for(profile_data)
    py = runner_python or profile_data.get("runner_python") or "3.12"
    runner_target = type(graph.targets[0])(name="runner", markers={"python_version": py}) if graph.targets else None
    if runner_target is None:
        from pipenv.routines.group_admission import TargetEnvironment

        runner_target = TargetEnvironment(name="runner", markers={"python_version": py})

    sections: dict[str, dict[str, Any]] = {}
    groups = (profile_data.get("states") or {}).get(state, {}).get("groups") or {}
    catalog = graph._catalog_for(state)
    for group in groups:
        expansion = graph.expand(state, group, runner_target)
        section: dict[str, Any] = {}
        for canonical, info in expansion.items():
            version = info["version"]
            node = graph._version_node(canonical, version, catalog) or {}
            entry: dict[str, Any] = {
                "version": f"=={version}",
                "hashes": [_fake_hash(canonical, version)],
            }
            lock_markers = node.get("lock_markers") if isinstance(node, dict) else None
            if lock_markers:
                entry["markers"] = lock_markers
            # The real Lockfile writer serializes with sort_keys=True, so the
            # on-disk (baseline) order is canonical; emit the same canonical
            # entry key order for the in-memory candidate to avoid artificial
            # entry-order noise in the group story. Order-only detection is
            # covered directly by the unit tests.
            section[canonical] = dict(sorted(entry.items()))
        sections[group] = section
    return sections


def make_graph_resolver_fake(profile_data: dict[str, Any]):
    """Return a ``venv_resolve_deps``-shaped fake backed by the graph."""

    def fake_venv_resolve_deps(
        deps=None,
        which=None,
        project=None,
        pipfile_category=None,
        pre=False,
        clear=False,
        allow_global=False,
        pypi_mirror=None,
        pipfile=None,
        lockfile=None,
        old_lock_data=None,
        extra_pip_args=None,
        resolved_default_deps=None,
        resolver_backend=None,
        **_kwargs,
    ):
        lock_section = get_lockfile_section_using_pipfile_category(pipfile_category or "packages")
        sections = build_lock_sections(profile_data, "candidate")
        resolved = sections.get(lock_section, {})
        if lockfile is not None:
            lockfile[lock_section] = copy.deepcopy(resolved)
        return copy.deepcopy(resolved)

    return fake_venv_resolve_deps


def target_specs(profile_data: dict[str, Any]) -> list[str]:
    specs = []
    for target in profile_data.get("targets") or []:
        markers = target.get("markers") or {}
        varspec = ",".join(f"{key}={value}" for key, value in markers.items())
        specs.append(f"{target['name']}:{varspec}" if varspec else target["name"])
    return specs


def make_ctx(profile_data: dict[str, Any], groups: list[str], *, admission_file: str | None = None,
             plan_only: bool = False, json_output: bool = False) -> RoutineContext:
    options = AdmissionOptions(
        enabled=True,
        plan_only=plan_only,
        json_output=json_output,
        admit_groups=tuple(groups),
        admission_file=admission_file,
        target_specs=tuple(target_specs(profile_data)),
    )
    return RoutineContext.from_cli(categories=["develop"], admission=options)


class WriteSpy:
    """Records ``Lockfile.write`` calls while delegating to the real writer."""

    def __init__(self, lockfile):
        self._lockfile = lockfile
        self._original_write = lockfile.write
        self.calls: list[dict[str, Any]] = []
        lockfile.write = self._spy  # type: ignore[method-assign]

    def _spy(self, content) -> None:
        self.calls.append(copy.deepcopy(dict(content)))
        return self._original_write(content)

    def restore(self) -> None:
        self._lockfile.write = self._original_write  # type: ignore[method-assign]


class SyncRecorder:
    def __init__(self):
        self.calls: list[tuple[Any, Any]] = []

    def __call__(self, project, ctx) -> None:
        self.calls.append((project, ctx))


def create_project(root: Path, profile_data: dict[str, Any], *, change_cwd: bool = True):
    """Write Pipfile + baseline Pipfile.lock and return the Project."""
    from pipenv.project import Project

    root.mkdir(parents=True, exist_ok=True)
    (root / "Pipfile").write_text(profile_data["pipfile_text"], encoding="utf-8")
    if change_cwd:
        os.chdir(root)
    project = Project(chdir=False)

    baseline_sections = build_lock_sections(profile_data, "baseline")
    baseline_lock: dict[str, Any] = {"_meta": project.lockfile.meta()}
    baseline_lock.update(baseline_sections)
    # Deliberately serialize the baseline through the real writer so the
    # on-disk artifact is a genuine Pipenv lockfile.
    project.lockfile.write(baseline_lock)
    return project


def write_approval_file(root: Path, digest: str, groups: list[str], profile_data: dict[str, Any]) -> Path:
    path = root / "admission-approval.json"
    document = {
        "schema": "pipenv-group-admission-approval/1",
        "candidate_digest": digest,
        "approver": "ci-release-bot",
        "reason": "Freeze-window group admission for the offline acceptance cycle",
        "approved_groups": groups,
        "targets": profile_data.get("targets") or [],
    }
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def execute_cycle(profile: str | Path, root: str | Path | None = None, *, change_cwd: bool = True) -> dict[str, Any]:
    """Run the full acceptance cycle for one profile and return evidence."""
    profile_data = load_profile(profile)
    root_path = Path(root) if root else Path(tempfile.mkdtemp(prefix=f"pipenv-admission-{profile_data['profile']}-"))
    project = create_project(root_path, profile_data, change_cwd=change_cwd)

    baseline_on_disk = json.loads(Path(project.lockfile.location).read_text(encoding="utf-8"))
    candidate = build_lock_sections(profile_data, "candidate")
    graph_data = profile_data

    write_spy = WriteSpy(project.lockfile)
    sync = SyncRecorder()
    runs: list[dict[str, Any]] = []

    try:
        sequence = profile_data["expected"]["approval_sequence"]
        for step_index, approved_groups in enumerate(sequence):
            admission_file = None
            groups_for_options = list(approved_groups)
            if step_index >= 1:
                # The second approval is added to the SAME candidate:
                # bind the approval document to run 1's candidate digest.
                first_digest = runs[0]["report"]["candidate_digest"]
                admission_file = str(write_approval_file(root_path, first_digest, approved_groups, profile_data))
                groups_for_options = []
            ctx = make_ctx(profile_data, groups_for_options, admission_file=admission_file)
            result = run_group_admission(
                project,
                ctx,
                ctx.admission,
                graph=graph_data,
                candidate=candidate,
                baseline=baseline_on_disk,
                sync_runner=sync,
            )
            runs.append(
                {
                    "step": step_index + 1,
                    "approved_groups": list(approved_groups),
                    "status": result.status,
                    "ready": result.decision.ready,
                    "missing": result.decision.missing_groups,
                    "digest_matches": result.decision.digest_matches,
                    "candidate_digest": result.report.candidate_digest,
                    "report": result.report.to_dict(),
                    "decision": result.decision.to_dict(),
                }
            )
    finally:
        write_spy.restore()

    committed_lock = json.loads(Path(project.lockfile.location).read_text(encoding="utf-8"))
    return {
        "profile": profile_data["profile"],
        "root": str(root_path),
        "profile_data": profile_data,
        "runs": runs,
        "write_calls": len(write_spy.calls),
        "write_contents": list(write_spy.calls),
        "sync_calls": len(sync.calls),
        "sync_targets": [
            {
                "categories": list(call[1].package_selection.categories),
                "dev": call[1].package_selection.dev,
            }
            for call in sync.calls
        ],
        "baseline_lock": baseline_on_disk,
        "committed_lock": committed_lock,
    }
