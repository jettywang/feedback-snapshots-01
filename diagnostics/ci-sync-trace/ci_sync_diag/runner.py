"""Scenario runner: drives the real pipenv sync chain with fault injection.

The stage order below is the body of ``pipenv.routines.sync.do_sync``
(pipenv/routines/sync.py:13-85) with the same real production calls:

1. ``Project`` construction (real ``Setting`` / Pipfile / Lockfile / VenvLocator).
2. Lock existence check — ``project.lockfile.any_exists`` (same guard as do_sync).
3. ``ensure_project(..., lockfile_only=True)`` — real venv location/existence
   path; our synthetic venvs already contain ``bin/activate``.
4. ``do_init(project, init_ctx)`` with sync's historical pin
   (``ignore_pipfile=True, skip_lock=True``).
5. ``do_install_dependencies(project, ctx, requirements_dir)`` — real lock load,
   requirement rendering and batch orchestration, ending at the patched
   ``pipenv.utils.pip.subprocess_run`` recording seam.

Fault injections are installed as narrow wrappers around the very functions
``do_sync`` calls, so timing is exact:

* ``env-hint-switch`` wraps ``pipenv.routines.sync.ensure_project`` and flips
  ``VIRTUAL_ENV`` only AFTER location resolution completed under the origin.
* ``lock-input-swap`` wraps ``pipenv.routines.sync.do_init`` and overwrites the
  origin lock bytes with the intruder lock AFTER the lock check and
  ``ensure_project``, but BEFORE the lock is consumed by
  ``do_install_dependencies``.
* ``partial-install`` scripts the recording pip boundary to fail after one
  package receipt; the real ``_cleanup_procs`` raises ``InstallError``.
"""

from __future__ import annotations

import os
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .fixtures import (
    FixtureSet,
    ProjectFixture,
    copy_fixture_template,
    fingerprint_lock,
)
from .instrument import InstallBoundaryRecorder, install_boundary
from .ledger import Ledger

ORDER_PROJECTS: dict[str, tuple[str, str]] = {
    "alpha-first": ("alpha", "beta"),
    "beta-first": ("beta", "alpha"),
}

SCENARIOS: tuple[str, ...] = (
    "baseline-consistent",
    "env-hint-switch",
    "lock-input-swap",
    "partial-install",
)

SCENARIO_TITLES: dict[str, str] = {
    "baseline-consistent": "基线对照：无注入，三阶段应指向同一项目",
    "env-hint-switch": "注入一：定位完成后切换 VIRTUAL_ENV 环境提示",
    "lock-input-swap": "注入二：锁检查之后、安装前替换锁输入",
    "partial-install": "注入三：模拟安装只完成一部分后失败",
}

_HINT_KEYS = (
    "VIRTUAL_ENV",
    "PIPENV_ACTIVE",
    "PIPENV_VENV_IN_PROJECT",
    "PIPENV_CUSTOM_VENV_NAME",
    "PIPENV_IGNORE_VIRTUALENVS",
    "PIPENV_PIPFILE",
)


@contextmanager
def controlled_environment(overrides: dict[str, str], remove: tuple[str, ...] = ()) -> Iterator[None]:
    """Apply a hermetic env map for one case and restore the ambient env."""
    saved = os.environ.copy()
    try:
        for key in remove:
            os.environ.pop(key, None)
        for key, value in overrides.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(value)
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def build_env_overrides(fixtures: FixtureSet, origin: ProjectFixture) -> dict[str, str]:
    """Initial environment that selects the origin project's environment kind."""
    env: dict[str, str] = {
        "PIPENV_PIPFILE": str(origin.pipfile_path),
        "PIPENV_CACHE_DIR": str(fixtures.cache_dir),
        "WORKON_HOME": str(fixtures.workon_home),
        "HOME": str(fixtures.home_dir),
        "PIPENV_DONT_LOAD_ENV": "1",
        "PIPENV_NOSPIN": "1",
        "PIPENV_HIDE_EMOJIS": "1",
        "PIPENV_MAX_RETRIES": "0",
        "PIPENV_VERBOSITY": "-1",
    }
    if origin.env_kind == "in-project":
        # Alpha: explicit in-project selection; no external active hint.
        env["PIPENV_VENV_IN_PROJECT"] = "1"
        env["VIRTUAL_ENV"] = None  # explicitly absent
        env["PIPENV_ACTIVE"] = None
    else:
        # Beta: a plain activated external venv (VIRTUAL_ENV set, PIPENV_ACTIVE
        # unset — the locator's dynamic VIRTUAL_ENV branch then wins).
        env["VIRTUAL_ENV"] = str(origin.venv_root)
        env["PIPENV_VENV_IN_PROJECT"] = None
        env["PIPENV_ACTIVE"] = None
    env["PIPENV_CUSTOM_VENV_NAME"] = None
    env["PIPENV_IGNORE_VIRTUALENVS"] = None
    return env


def snapshot_selection(project: Any) -> dict[str, Any]:
    """Phase-I evidence: the first selection a CI log would summarise."""
    env_hints = {key: os.environ.get(key) for key in _HINT_KEYS}
    try:
        locator_location = str(project.venv_locator.location)
    except Exception as exc:  # noqa: BLE001
        locator_location = f"<error: {type(exc).__name__}: {exc}>"
    try:
        locator_python = str(project.venv_locator._which("python"))
    except Exception as exc:  # noqa: BLE001
        locator_python = f"<error: {type(exc).__name__}: {exc}>"
    try:
        lock_fp = fingerprint_lock(Path(project.lockfile.location))
    except Exception as exc:  # noqa: BLE001
        lock_fp = {"error": f"{type(exc).__name__}: {exc}"}
    return {
        "cwd_at_project_init": str(project._original_dir),
        "cwd_after_project_init": os.getcwd(),
        "env_hints": env_hints,
        "pipfile_location": project.pipfile.location,
        "project_directory": project.pipfile.project_directory,
        "pipfile_exists": bool(project.pipfile.exists),
        "lockfile_location": project.lockfile.location,
        "lockfile_any_exists": bool(project.lockfile.any_exists),
        "lock_fingerprint": lock_fp,
        "locator_location": locator_location,
        "locator_exists": bool(project.venv_locator.exists),
        "locator_python": locator_python,
        "pip_python_path_env_at_selection": os.environ.get("PIP_PYTHON_PATH"),
        "selection_note": (
            "第一次选择：Project 构造后、任何 sync 阶段动作前的定位快照；"
            "等价于失败日志里 'found virtualenv' 那条信息的完整上下文。"
        ),
    }


def _install_sync_hooks(
    ledger: Ledger,
    *,
    order: str,
    scenario: str,
    case_id: str,
    fixtures: FixtureSet,
    origin: ProjectFixture,
    intruder: ProjectFixture,
) -> list[Any]:
    """Install scenario hooks on the real ``pipenv.routines.sync`` globals."""
    import pipenv.routines.sync as sync_mod

    installed: list[tuple[str, Any, Any]] = []

    if scenario == "env-hint-switch":
        original_ensure_project = sync_mod.ensure_project

        def hooked_ensure_project(project: Any, *args: Any, **kwargs: Any) -> Any:
            result = original_ensure_project(project, *args, **kwargs)
            completed = {
                "locator_location_after_ensure": str(project.venv_locator.location),
                "locator_python_after_ensure": str(project.venv_locator._which("python")),
                "pip_python_path_env": os.environ.get("PIP_PYTHON_PATH"),
                "origin_project": origin.variant_id,
                "origin_venv": str(origin.venv_root),
            }
            ledger.event(
                order=order,
                scenario=scenario,
                case_id=case_id,
                phase="location_completed",
                data=completed,
            )
            previous_hint = os.environ.get("VIRTUAL_ENV")
            os.environ["VIRTUAL_ENV"] = str(intruder.venv_root)
            ledger.event(
                order=order,
                scenario=scenario,
                case_id=case_id,
                phase="env_hint_switched",
                data={
                    "variable": "VIRTUAL_ENV",
                    "from": previous_hint,
                    "to": str(intruder.venv_root),
                    "intruder_project": intruder.variant_id,
                    "intruder_venv_kind": intruder.env_kind,
                    "mechanism": (
                        "ensure_project/定位已完成；随后 CI 用显式环境变量把环境提示"
                        "切到另一个项目的活动环境。VenvLocator.location 在 "
                        "PIPENV_ACTIVE 未设置时每次访问都动态读取 VIRTUAL_ENV。"
                    ),
                },
            )
            return result

        sync_mod.ensure_project = hooked_ensure_project  # type: ignore[assignment]
        installed.append(("ensure_project", sync_mod.ensure_project, original_ensure_project))

    if scenario == "lock-input-swap":
        original_do_init = sync_mod.do_init

        def hooked_do_init(project: Any, ctx: Any, *args: Any, **kwargs: Any) -> Any:
            before = fingerprint_lock(origin.lock_path)
            shutil.copyfile(intruder.lock_path, origin.lock_path)
            after = fingerprint_lock(origin.lock_path)
            ledger.event(
                order=order,
                scenario=scenario,
                case_id=case_id,
                phase="lock_input_replaced",
                data={
                    "lock_path": str(origin.lock_path),
                    "origin_project": origin.variant_id,
                    "intruder_project": intruder.variant_id,
                    "before_swap": {
                        "sha256": before["sha256"],
                        "x_diag_variant": before.get("x_diag_variant"),
                        "packages": before["packages"],
                    },
                    "after_swap": {
                        "sha256": after["sha256"],
                        "x_diag_variant": after.get("x_diag_variant"),
                        "packages": after["packages"],
                    },
                    "intruder_pristine_sha256": fingerprint_lock(intruder.lock_path)["sha256"],
                    "mechanism": (
                        "do_sync 的 lockfile.any_exists 检查与 ensure_project 已完成；"
                        "在 do_init 之后、do_install_dependencies 经 "
                        "Project.get_or_create_lockfile()->Req_Lockfile.load() 读取锁之前，"
                        "把被检查路径上的锁字节替换为另一份同包名、不同内容的锁。"
                    ),
                },
            )
            return original_do_init(project, ctx, *args, **kwargs)

        sync_mod.do_init = hooked_do_init  # type: ignore[assignment]
        installed.append(("do_init", sync_mod.do_init, original_do_init))

    return installed


def _restore_hooks(installed: list[tuple[str, Any, Any]]) -> None:
    import pipenv.routines.sync as sync_mod

    for attr_name, _patched, original in installed:
        setattr(sync_mod, attr_name, original)


def run_case(
    ledger: Ledger,
    *,
    run_dir: Path,
    template_fixtures_root: Path,
    order: str,
    scenario: str,
    harness_python: str,
) -> dict[str, Any]:
    case_id = f"{order}--{scenario}"
    case_dir = Path(run_dir) / "cases" / case_id
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    fixtures = copy_fixture_template(template_fixtures_root, case_dir, harness_python)
    origin_id, intruder_id = ORDER_PROJECTS[order]
    origin = fixtures.project(origin_id)
    intruder = fixtures.project(intruder_id)

    recorder = InstallBoundaryRecorder(
        ledger,
        order=order,
        scenario=scenario,
        case_id=case_id,
        outcome="partial" if scenario == "partial-install" else "success",
        partial_completed=1,
    )

    chain: dict[str, Any] = {"status": "not-started"}
    env_overrides = build_env_overrides(fixtures, origin)
    hooks: list[tuple[str, Any, Any]] = []

    try:
        with controlled_environment(env_overrides):
            hooks = _install_sync_hooks(
                ledger,
                order=order,
                scenario=scenario,
                case_id=case_id,
                fixtures=fixtures,
                origin=origin,
                intruder=intruder,
            )
            with install_boundary(recorder):
                # Imported after env is controlled; pipenv itself is already
                # importable from the repository checkout.
                from pipenv.routines.context import RoutineContext
                from pipenv.routines.sync import do_sync
                from pipenv.project import Project

                project = Project(chdir=True)
                recorder.project = project

                first_selection = snapshot_selection(project)
                ledger.event(
                    order=order,
                    scenario=scenario,
                    case_id=case_id,
                    phase="first_selection",
                    data=first_selection,
                )

                lock_check = {
                    "guard": "project.lockfile.any_exists in pipenv/routines/sync.py:33",
                    "any_exists": bool(project.lockfile.any_exists),
                    "lockfile_location": project.lockfile.location,
                    "lock_fingerprint": fingerprint_lock(Path(project.lockfile.location)),
                }
                ledger.event(
                    order=order,
                    scenario=scenario,
                    case_id=case_id,
                    phase="lock_check",
                    data=lock_check,
                )

                ctx = RoutineContext.from_cli(categories=("packages",), dev=False)
                try:
                    do_sync(project, ctx)
                    chain = {"status": "completed", "raised": None}
                except SystemExit as exc:  # noqa: BLE001
                    chain = {
                        "status": "raised",
                        "raised": "SystemExit",
                        "code": exc.code,
                        "message": f"SystemExit(code={exc.code})",
                    }
                except Exception as exc:  # noqa: BLE001 — recorded as diagnostic evidence
                    chain = {
                        "status": "raised",
                        "raised": type(exc).__name__,
                        "message": str(exc)[:3000],
                    }
                ledger.event(
                    order=order,
                    scenario=scenario,
                    case_id=case_id,
                    phase="chain_end",
                    data=chain,
                )
    finally:
        _restore_hooks(hooks)

    events = ledger.events_for(case_id)
    by_phase: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_phase.setdefault(event["phase"], []).append(event)

    return {
        "case_id": case_id,
        "order": order,
        "scenario": scenario,
        "scenario_title": SCENARIO_TITLES[scenario],
        "origin_project": origin_id,
        "intruder_project": intruder_id,
        "case_dir": str(case_dir),
        "fixture_paths": {
            "origin_pipfile": str(origin.pipfile_path),
            "origin_lock": str(origin.lock_path),
            "origin_venv": str(origin.venv_root),
            "origin_interpreter": str(origin.venv_python),
            "intruder_pipfile": str(intruder.pipfile_path),
            "intruder_lock": str(intruder.lock_path),
            "intruder_venv": str(intruder.venv_root),
            "intruder_interpreter": str(intruder.venv_python),
        },
        "chain": chain,
        "events": events,
        "by_phase": {phase: [e["seq"] for e in records] for phase, records in by_phase.items()},
        "install_calls": recorder.calls,
    }
