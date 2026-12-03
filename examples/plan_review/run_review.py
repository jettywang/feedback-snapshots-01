#!/usr/bin/env python3
"""Acceptance driver for the cibuildwheel pre-build approval-plan review.

This script realizes the review scenario from task FB-20261204-WORK-58400:

* builds a review plan for two macOS architectures (``cp312-macosx_x86_64``
  and ``cp312-macosx_arm64``) using cibuildwheel's real Options/selector
  machinery - no config-file guessing;
* drives a local stub executor (``cibuildwheel.plan_stub``) that records the
  exact call sequence instead of spawning builds;
* compares selected targets, the provenance of every plan source (override
  rules, environment options, excluded targets) and the recorded call order;
* asserts the execution convention: the platform ``before_all`` shared
  preparation happens exactly once, while the arm64 target's overridden
  ``before_build`` and the x86_64 target's default hook happen per target.

Run from the repository root with the project virtualenv::

    .venv/bin/python examples/plan_review/run_review.py

The script exits non-zero if any comparison check fails. JSON evidence is
written next to the script in ``out/``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
FIXTURE_DIR = SCRIPT_DIR / "fixture_project"
OUT_DIR = SCRIPT_DIR / "out"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cibuildwheel.plan import BuildPlan, build_review_plan, format_plan_review  # noqa: E402
from cibuildwheel.plan_stub import (  # noqa: E402
    ExecutionRecord,
    StubPlanExecutor,
    format_execution_record,
    reconcile_plan_record,
    sequence_signature,
)

EXPECTED_TARGETS = ["cp312-macosx_x86_64", "cp312-macosx_arm64"]
ARM64_TARGET = "cp312-macosx_arm64"
X86_64_TARGET = "cp312-macosx_x86_64"
UNIVERSAL2_TARGET = "cp312-macosx_universal2"


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, str | bool]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


def controlled_environment() -> dict[str, str]:
    """Deterministic environment: strip inherited CIBW_* vars, add the two
    environment-layer sources exercised by the review scenario."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("CIBW_")}
    env["CIBW_INHERIT"] = "environment: append"
    env["CIBW_ENVIRONMENT"] = "PLAN_REVIEW_ENV_LAYER=from-cibw-env"
    return env


def load_fixture_config() -> dict[str, Any]:
    with (FIXTURE_DIR / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def run_real_cli_identifiers(env: Mapping[str, str]) -> list[str]:
    """Cross-check the plan against the real ``cibuildwheel`` CLI selector."""
    cli_env = dict(env)
    cli_env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + cli_env.get("PYTHONPATH", "")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "cibuildwheel",
            "--platform",
            "macos",
            "--print-build-identifiers",
            str(FIXTURE_DIR),
        ],
        cwd=REPO_ROOT,
        env=cli_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        msg = f"real CLI failed ({result.returncode}): {result.stderr.strip()}"
        raise RuntimeError(msg)
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def line_containing(text: str, needle: str) -> int | None:
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return None


def run_architecture_rebuilds(
    base_env: Mapping[str, str], fixture_config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Rebuild and stub-run one plan per architecture via CIBW_BUILD scoping.

    This is the "two plan rebuilds" comparison: each architecture is planned
    on its own, and the recorded call sequence explains which hook is
    overridden versus shared.
    """
    expected_default = fixture_config["tool"]["cibuildwheel"]["before-build"]
    expected_override = fixture_config["tool"]["cibuildwheel"]["overrides"][0]["before-build"]
    expected = {
        X86_64_TARGET: (expected_default, "config"),
        ARM64_TARGET: (expected_override, "override"),
    }

    rebuilds: list[dict[str, Any]] = []
    for architecture_id in EXPECTED_TARGETS:
        rebuild_env = dict(base_env)
        rebuild_env["CIBW_BUILD"] = architecture_id
        rebuild_plan = build_review_plan(package_dir=FIXTURE_DIR, platform="macos", env=rebuild_env)
        rebuild_record = StubPlanExecutor().execute(rebuild_plan)
        rebuild_report = reconcile_plan_record(rebuild_plan, rebuild_record)
        before_build_calls = rebuild_record.filter_calls(phase="before_build", scope="target")
        command, source_kind = expected[architecture_id]
        rebuilds.append(
            {
                "architecture": architecture_id,
                "build_selector_source": rebuild_plan.selection.build.effective_source.label,
                "selected_targets": [target.identifier for target in rebuild_plan.targets],
                "reconcile_ok": rebuild_report.ok,
                "shared_before_all_calls": len(rebuild_record.shared_preparation_calls()),
                "before_build_calls": [
                    {
                        "target": call.target,
                        "command": call.command,
                        "source_kind": call.source["kind"],
                    }
                    for call in before_build_calls
                ],
                "expected_command": command,
                "expected_source_kind": source_kind,
                "sequence_signature": sequence_signature(rebuild_record),
            }
        )
    return rebuilds


def collect_checks(
    *,
    plan: BuildPlan,
    record: ExecutionRecord,
    reconciliation: Any,
    cli_identifiers: list[str],
    fixture_config: dict[str, Any],
    fixture_text: str,
    rebuilds: list[dict[str, Any]] | None = None,
) -> list[Check]:
    checks: list[Check] = []
    cibw_config = fixture_config["tool"]["cibuildwheel"]
    expected_before_all = cibw_config["before-all"]
    expected_default_before_build = cibw_config["before-build"]
    override = cibw_config["overrides"][0]
    expected_override_before_build = override["before-build"]
    override_line = line_containing(fixture_text, "before-build = \"echo '[override")

    plan_ids = [target.identifier for target in plan.targets]

    checks.append(
        Check(
            "selected_targets_are_two_architectures",
            plan_ids == EXPECTED_TARGETS,
            f"plan selected: {plan_ids}",
        )
    )
    checks.append(
        Check(
            "real_cli_selection_matches_plan",
            cli_identifiers == EXPECTED_TARGETS == plan_ids,
            f"CLI --print-build-identifiers: {cli_identifiers}",
        )
    )

    override_records = plan.overrides
    override_record = override_records[0] if override_records else None
    checks.append(
        Check(
            "override_rule_selects_only_arm64",
            override_record is not None
            and override_record.select == ARM64_TARGET
            and override_record.matched_identifiers == (ARM64_TARGET,),
            f"override select={override_record.select if override_record else None!r} "
            f"matched={override_record.matched_identifiers if override_record else None}",
        )
    )

    arm_target = plan.target_by_identifier(ARM64_TARGET)
    x86_target = plan.target_by_identifier(X86_64_TARGET)
    checks.append(
        Check(
            "targets_carry_expected_override_indices",
            arm_target.matched_override_indices == (0,)
            and x86_target.matched_override_indices == (),
            f"arm64={arm_target.matched_override_indices}, x86_64={x86_target.matched_override_indices}",
        )
    )

    arm_before_build = next(step for step in arm_target.steps if step.phase == "before_build")
    x86_before_build = next(step for step in x86_target.steps if step.phase == "before_build")
    checks.append(
        Check(
            "arm64_before_build_comes_from_override_source",
            arm_before_build.command == expected_override_before_build
            and arm_before_build.source.kind == "override"
            and arm_before_build.source.override_index == 0
            and arm_before_build.source.line == override_line,
            f"command={arm_before_build.command!r} source={arm_before_build.source.label}",
        )
    )
    checks.append(
        Check(
            "x86_64_before_build_comes_from_project_config",
            x86_before_build.command == expected_default_before_build
            and x86_before_build.source.kind == "config"
            and x86_before_build.source.option == "before-build",
            f"command={x86_before_build.command!r} source={x86_before_build.source.label}",
        )
    )

    checks.append(
        Check(
            "platform_before_all_is_single_shared_step",
            len(plan.platform_steps) == 1
            and plan.platform_steps[0].phase == "before_all"
            and plan.platform_steps[0].shared is True
            and plan.platform_steps[0].command == expected_before_all
            and plan.platform_steps[0].anchor_target == X86_64_TARGET
            and plan.platform_steps[0].source.kind == "config",
            f"platform step={plan.platform_steps[0].command if plan.platform_steps else None!r} "
            f"anchor={plan.platform_steps[0].anchor_target if plan.platform_steps else None}",
        )
    )

    excluded_by_id = {target.identifier: target for target in plan.excluded}
    universal2_excluded = excluded_by_id.get(UNIVERSAL2_TARGET)
    universal2_reason = universal2_excluded.reasons[0] if universal2_excluded else None
    checks.append(
        Check(
            "universal2_excluded_with_skip_source",
            universal2_reason is not None
            and universal2_reason.code == "skip_pattern"
            and universal2_reason.pattern == "*universal2*"
            and universal2_reason.source is not None
            and universal2_reason.source.kind == "config"
            and universal2_reason.source.option == "skip",
            f"reason={universal2_reason.to_dict() if universal2_reason else None}",
        )
    )

    cp313_excluded = excluded_by_id.get("cp313-macosx_x86_64")
    cp313_reason = cp313_excluded.reasons[0] if cp313_excluded else None
    checks.append(
        Check(
            "cp313_excluded_with_build_pattern_source",
            cp313_reason is not None
            and cp313_reason.code == "build_pattern"
            and cp313_reason.source is not None
            and cp313_reason.source.option == "build",
            f"reason={cp313_reason.to_dict() if cp313_reason else None}",
        )
    )

    pypy_excluded = excluded_by_id.get("pp311-macosx_arm64")
    pypy_reason = pypy_excluded.reasons[0] if pypy_excluded else None
    checks.append(
        Check(
            "pypy_excluded_with_enable_group_source",
            pypy_reason is not None
            and pypy_reason.code == "enable_group"
            and pypy_reason.source is not None
            and pypy_reason.source.kind == "default",
            f"reason={pypy_reason.to_dict() if pypy_reason else None}",
        )
    )

    arm_env = arm_target.environment_variables
    x86_env = x86_target.environment_variables
    arm_env_sources = {record.name: record.source for record in arm_target.environment_sources}
    x86_env_sources = {record.name: record.source for record in x86_target.environment_sources}
    checks.append(
        Check(
            "environment_options_have_per_variable_sources",
            arm_env.get("PLAN_REVIEW_PROJECT") == "shared-project-env"
            and arm_env_sources["PLAN_REVIEW_PROJECT"].kind == "config"
            and arm_env.get("PLAN_REVIEW_TARGET") == "arm64-override-env"
            and arm_env_sources["PLAN_REVIEW_TARGET"].kind == "override"
            and arm_env.get("PLAN_REVIEW_ENV_LAYER") == "from-cibw-env"
            and arm_env_sources["PLAN_REVIEW_ENV_LAYER"].kind == "env"
            and "PLAN_REVIEW_TARGET" not in x86_env
            and x86_env_sources["PLAN_REVIEW_PROJECT"].kind == "config",
            f"arm64 env={arm_env}; x86_64 env={x86_env}",
        )
    )

    checks.append(
        Check(
            "plan_record_reconcile",
            reconciliation.ok,
            f"planned={reconciliation.planned_step_count} recorded={reconciliation.recorded_call_count} "
            f"shared={reconciliation.shared_preparation_count} issues={[i.detail for i in reconciliation.issues]}",
        )
    )

    shared_calls = record.shared_preparation_calls()
    checks.append(
        Check(
            "shared_before_all_call_occurs_exactly_once_first",
            len(shared_calls) == 1
            and shared_calls[0].seq == 0
            and shared_calls[0].command == expected_before_all
            and shared_calls[0].scope == "platform"
            and shared_calls[0].anchor_target == X86_64_TARGET,
            f"shared calls={[call.to_dict() for call in shared_calls]}",
        )
    )

    expected_phases = [step.phase for step in plan.iter_execution_steps()]
    checks.append(
        Check(
            "recorded_call_sequence_matches_plan_order",
            record.phases() == expected_phases,
            f"recorded phases={record.phases()}",
        )
    )

    target_before_build = {
        call.target: call for call in record.filter_calls(phase="before_build", scope="target")
    }
    checks.append(
        Check(
            "per_target_before_build_calls_use_the_right_commands",
            set(target_before_build) == set(EXPECTED_TARGETS)
            and target_before_build[X86_64_TARGET].command == expected_default_before_build
            and target_before_build[ARM64_TARGET].command == expected_override_before_build
            and target_before_build[X86_64_TARGET].source["kind"] == "config"
            and target_before_build[ARM64_TARGET].source["kind"] == "override",
            " | ".join(
                f"{target}: {call.command!r} [{call.source['kind']}]"
                for target, call in sorted(target_before_build.items())
            ),
        )
    )

    duplicated_shared = [call for call in record.calls if call.command == expected_before_all]
    checks.append(
        Check(
            "shared_command_is_not_duplicated_per_target",
            len(duplicated_shared) == 1
            and all(call.scope == "platform" for call in duplicated_shared)
            and not any(
                call.phase == "before_all" and call.scope == "target" for call in record.calls
            ),
            f"calls matching the shared command: {len(duplicated_shared)}",
        )
    )

    checks.append(
        Check(
            "every_recorded_call_carries_a_source",
            all(call.source.get("label") for call in record.calls),
            f"{len(record.calls)} calls all have source labels",
        )
    )

    for rebuild in rebuilds or []:
        architecture = rebuild["architecture"]
        hook_calls = rebuild["before_build_calls"]
        hook_ok = (
            rebuild["selected_targets"] == [architecture]
            and rebuild["reconcile_ok"] is True
            and rebuild["shared_before_all_calls"] == 1
            and len(hook_calls) == 1
            and hook_calls[0]["target"] == architecture
            and hook_calls[0]["command"] == rebuild["expected_command"]
            and hook_calls[0]["source_kind"] == rebuild["expected_source_kind"]
        )
        checks.append(
            Check(
                f"per_architecture_rebuild_{architecture}",
                hook_ok,
                f"selected={rebuild['selected_targets']} shared={rebuild['shared_before_all_calls']} "
                f"hook={hook_calls} selector_source={rebuild['build_selector_source']}",
            )
        )

    return checks


def run_scenario(*, write_artifacts: bool = True) -> dict[str, Any]:
    env = controlled_environment()
    fixture_config = load_fixture_config()
    fixture_text = (FIXTURE_DIR / "pyproject.toml").read_text(encoding="utf-8")

    plan = build_review_plan(package_dir=FIXTURE_DIR, platform="macos", env=env)
    runner_executor = StubPlanExecutor()
    record = runner_executor.execute(plan)
    reconciliation = reconcile_plan_record(plan, record)
    cli_identifiers = run_real_cli_identifiers(env)
    rebuilds = run_architecture_rebuilds(env, fixture_config)
    checks = collect_checks(
        plan=plan,
        record=record,
        reconciliation=reconciliation,
        cli_identifiers=cli_identifiers,
        fixture_config=fixture_config,
        fixture_text=fixture_text,
        rebuilds=rebuilds,
    )

    comparison = {
        "scenario": "two macOS architectures; arm64 override steps; x86_64 shares platform before_all",
        "selected_targets": [target.identifier for target in plan.targets],
        "cli_identifiers": cli_identifiers,
        "checks": [check.to_dict() for check in checks],
        "sequence_signature": sequence_signature(record),
        "per_architecture_rebuilds": rebuilds,
    }

    artifacts: dict[str, Path] = {}
    if write_artifacts:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        artifacts["plan"] = OUT_DIR / "plan.json"
        artifacts["record"] = OUT_DIR / "execution-record.json"
        artifacts["reconciliation"] = OUT_DIR / "reconciliation.json"
        artifacts["comparison"] = OUT_DIR / "comparison.json"
        artifacts["rebuilds"] = OUT_DIR / "rebuilds.json"
        artifacts["plan"].write_text(plan.to_json() + "\n", encoding="utf-8")
        artifacts["record"].write_text(
            json.dumps(record.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        artifacts["reconciliation"].write_text(
            json.dumps(reconciliation.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        artifacts["comparison"].write_text(
            json.dumps(comparison, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        artifacts["rebuilds"].write_text(
            json.dumps(rebuilds, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        for path in artifacts.values():
            json.loads(path.read_text(encoding="utf-8"))

    return {
        "plan": plan,
        "record": record,
        "reconciliation": reconciliation,
        "cli_identifiers": cli_identifiers,
        "rebuilds": rebuilds,
        "checks": checks,
        "comparison": comparison,
        "artifacts": artifacts,
    }


def main() -> int:
    result = run_scenario()
    plan: BuildPlan = result["plan"]
    record: ExecutionRecord = result["record"]
    checks: list[Check] = result["checks"]

    print("=" * 78)
    print(format_plan_review(plan))
    print()
    print("=" * 78)
    print(format_execution_record(record))
    print()
    print("=" * 78)
    print("PER-ARCHITECTURE PLAN REBUILDS (local stub)")
    print("=" * 78)
    for rebuild in result["rebuilds"]:
        hook = rebuild["before_build_calls"][0] if rebuild["before_build_calls"] else None
        print(
            f"  {rebuild['architecture']}: selected={rebuild['selected_targets']} "
            f"shared_before_all={rebuild['shared_before_all_calls']}"
        )
        print(f"      build selector source: {rebuild['build_selector_source']}")
        if hook is not None:
            print(f"      before_build [{hook['source_kind']}]: {hook['command']}")
    print()
    print("=" * 78)
    print("COMPARISON CHECKS")
    print("=" * 78)
    for check in checks:
        mark = "PASS" if check.ok else "FAIL"
        print(f"[{mark}] {check.name}")
        print(f"       {check.detail}")

    failed = [check for check in checks if not check.ok]
    print()
    if failed:
        print(f"VERIFICATION FAILED: {len(failed)}/{len(checks)} checks failed")
        return 1

    artifact_lines = ", ".join(str(path) for path in result["artifacts"].values())
    print(f"VERIFICATION PASSED: {len(checks)} checks passed")
    print(f"Evidence written: {artifact_lines}")
    print(
        "Convention confirmed: the shared platform before_all ran exactly once "
        "(call #0, anchored at cp312-macosx_x86_64); the arm64 override "
        "before_build and the x86_64 project default before_build each ran for "
        "their own target only."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
