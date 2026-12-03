"""Tests for the pre-build review plan and the local stub executor."""

from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from cibuildwheel.__main__ import main
from cibuildwheel.plan import BuildPlan, build_review_plan
from cibuildwheel.plan_stub import StubPlanExecutor, reconcile_plan_record
from cibuildwheel.selector import BuildSelector

REPO_ROOT = Path(__file__).resolve().parents[1]

SCENARIO_TOML = """
[project]
name = "plan-review-unit"
version = "0.1.0"
requires-python = ">=3.9"

[tool.cibuildwheel]
build = "cp312-macosx_*"
skip = ["*universal2*"]
archs = ["x86_64", "arm64", "universal2"]
environment = { PLAN_REVIEW_PROJECT = "shared-env" }
before-all = "echo shared-prepare"
before-build = "echo default-before-build"

[[tool.cibuildwheel.overrides]]
select = "cp312-macosx_arm64"
inherit = { environment = "append" }
before-build = "echo arm64-override"
environment = { PLAN_REVIEW_TARGET = "arm64-env" }
"""

CONTROLLED_ENV = {
    "CIBW_INHERIT": "environment: append",
    "CIBW_ENVIRONMENT": "PLAN_REVIEW_ENV_LAYER=env-layer",
}


@pytest.fixture
def review_project(tmp_path: Path) -> Path:
    project = tmp_path / "review_project"
    project.mkdir()
    (project / "pyproject.toml").write_text(SCENARIO_TOML, encoding="utf-8")
    return project


def build_scenario_plan(project: Path) -> BuildPlan:
    return build_review_plan(package_dir=project, platform="macos", env=CONTROLLED_ENV)


def test_plan_selects_exactly_the_two_architecture_targets(review_project: Path) -> None:
    plan = build_scenario_plan(review_project)

    assert [target.identifier for target in plan.targets] == [
        "cp312-macosx_x86_64",
        "cp312-macosx_arm64",
    ]
    assert plan.platform == "macos"
    assert plan.config_file is not None and plan.config_file.endswith("pyproject.toml")


def test_plan_target_steps_carry_resolved_commands_and_sources(review_project: Path) -> None:
    plan = build_scenario_plan(review_project)
    x86_64 = plan.target_by_identifier("cp312-macosx_x86_64")
    arm64 = plan.target_by_identifier("cp312-macosx_arm64")

    x86_before_build = next(step for step in x86_64.steps if step.phase == "before_build")
    arm_before_build = next(step for step in arm64.steps if step.phase == "before_build")

    assert x86_before_build.command == "echo default-before-build"
    assert x86_before_build.source.kind == "config"
    assert x86_before_build.source.option == "before-build"
    assert x86_before_build.source.line is not None
    assert any(layer.decisive and layer.source.kind == "config" for layer in x86_before_build.trace)

    assert arm_before_build.command == "echo arm64-override"
    assert arm_before_build.source.kind == "override"
    assert arm_before_build.source.override_index == 0
    assert arm_before_build.source.override_select == "cp312-macosx_arm64"
    assert arm_before_build.source.line is not None

    assert x86_64.matched_override_indices == ()
    assert arm64.matched_override_indices == (0,)

    assert len(plan.overrides) == 1
    assert plan.overrides[0].matched_identifiers == ("cp312-macosx_arm64",)
    assert plan.overrides[0].inherit == {"environment": "append"}


def test_platform_before_all_is_a_single_shared_step_anchored_at_first_target(
    review_project: Path,
) -> None:
    plan = build_scenario_plan(review_project)

    assert len(plan.platform_steps) == 1
    before_all = plan.platform_steps[0]
    assert before_all.phase == "before_all"
    assert before_all.scope == "platform"
    assert before_all.shared is True
    assert before_all.command == "echo shared-prepare"
    assert before_all.anchor_target == "cp312-macosx_x86_64"
    assert before_all.target is None
    assert before_all.source.kind == "config"


def test_environment_options_have_per_variable_reviewable_sources(review_project: Path) -> None:
    plan = build_scenario_plan(review_project)
    arm64 = plan.target_by_identifier("cp312-macosx_arm64")
    x86_64 = plan.target_by_identifier("cp312-macosx_x86_64")

    arm_sources = {record.name: record.source for record in arm64.environment_sources}
    x86_sources = {record.name: record.source for record in x86_64.environment_sources}

    assert arm64.environment_variables["PLAN_REVIEW_PROJECT"] == "shared-env"
    assert arm64.environment_variables["PLAN_REVIEW_TARGET"] == "arm64-env"
    assert arm64.environment_variables["PLAN_REVIEW_ENV_LAYER"] == "env-layer"
    assert arm_sources["PLAN_REVIEW_PROJECT"].kind == "config"
    assert arm_sources["PLAN_REVIEW_TARGET"].kind == "override"
    assert arm_sources["PLAN_REVIEW_ENV_LAYER"].kind == "env"
    assert arm_sources["PLAN_REVIEW_ENV_LAYER"].env_var == "CIBW_ENVIRONMENT"

    assert "PLAN_REVIEW_TARGET" not in x86_64.environment_variables
    assert x86_sources["PLAN_REVIEW_PROJECT"].kind == "config"
    assert x86_64.environment_variables["PLAN_REVIEW_ENV_LAYER"] == "env-layer"


def test_excluded_targets_each_have_a_reason_and_source(review_project: Path) -> None:
    plan = build_scenario_plan(review_project)
    excluded = {target.identifier: target for target in plan.excluded}

    universal2 = excluded["cp312-macosx_universal2"]
    assert universal2.reasons[0].code == "skip_pattern"
    assert universal2.reasons[0].pattern == "*universal2*"
    assert universal2.reasons[0].source is not None
    assert universal2.reasons[0].source.option == "skip"
    assert universal2.reasons[0].source.kind == "config"

    cp313 = excluded["cp313-macosx_x86_64"]
    assert cp313.reasons[0].code == "build_pattern"
    assert cp313.reasons[0].source is not None
    assert cp313.reasons[0].source.option == "build"

    pypy = excluded["pp311-macosx_arm64"]
    assert pypy.reasons[0].code == "enable_group"
    assert pypy.reasons[0].source is not None
    assert pypy.reasons[0].source.kind == "default"

    # Every excluded candidate carries at least one citable source.
    for target in plan.excluded:
        assert target.reasons, target.identifier
        assert all(reason.source is not None for reason in target.reasons), target.identifier


def test_architecture_exclusion_carries_archs_source(tmp_path: Path) -> None:
    project = tmp_path / "arch_project"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        """
[tool.cibuildwheel]
build = "*"
archs = ["arm64"]
""",
        encoding="utf-8",
    )
    plan = build_review_plan(package_dir=project, platform="macos", env={})
    excluded = {target.identifier: target for target in plan.excluded}

    x86_64 = excluded["cp312-macosx_x86_64"]
    assert x86_64.reasons[0].code == "architecture"
    assert x86_64.reasons[0].source is not None
    assert x86_64.reasons[0].source.option == "archs"

    assert all(target.identifier.endswith("macosx_arm64") for target in plan.targets)
    assert "cp312-macosx_x86_64" in excluded


def test_env_build_selector_rebuilds_each_architecture_with_its_hook(
    review_project: Path,
) -> None:
    x86_env = {**CONTROLLED_ENV, "CIBW_BUILD": "cp312-macosx_x86_64"}
    arm_env = {**CONTROLLED_ENV, "CIBW_BUILD": "cp312-macosx_arm64"}

    x86_plan = build_review_plan(package_dir=review_project, platform="macos", env=x86_env)
    arm_plan = build_review_plan(package_dir=review_project, platform="macos", env=arm_env)

    assert [target.identifier for target in x86_plan.targets] == ["cp312-macosx_x86_64"]
    assert [target.identifier for target in arm_plan.targets] == ["cp312-macosx_arm64"]
    assert x86_plan.selection.build.effective_source.kind == "env"

    x86_before_build = next(
        step for target in x86_plan.targets for step in target.steps if step.phase == "before_build"
    )
    arm_before_build = next(
        step for target in arm_plan.targets for step in target.steps if step.phase == "before_build"
    )
    assert x86_before_build.command == "echo default-before-build"
    assert x86_before_build.source.kind == "config"
    assert arm_before_build.command == "echo arm64-override"
    assert arm_before_build.source.kind == "override"

    for rebuilt_plan in (x86_plan, arm_plan):
        record = StubPlanExecutor().execute(rebuilt_plan)
        report = reconcile_plan_record(rebuilt_plan, record)
        assert report.ok
        assert report.shared_preparation_count == 1


def test_plan_json_is_round_trip_serializable(review_project: Path, tmp_path: Path) -> None:
    plan = build_scenario_plan(review_project)
    output = tmp_path / "plan.json"
    plan.write_json(output)

    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["kind"] == "cibuildwheel-review-plan"
    assert data["schema_version"] == 1
    assert len(data["targets"]) == 2
    assert data["platform_steps"][0]["phase"] == "before_all"
    assert data["selection"]["skip"]["effective_source"]["option"] == "skip"


def test_stub_executor_records_shared_preparation_once_and_reconciles(
    review_project: Path,
) -> None:
    plan = build_scenario_plan(review_project)
    record = StubPlanExecutor().execute(plan)
    report = reconcile_plan_record(plan, record)

    assert report.ok
    assert report.planned_step_count == report.recorded_call_count == len(record.calls)
    assert report.shared_preparation_count == 1

    shared = record.shared_preparation_calls()
    assert len(shared) == 1
    assert shared[0].seq == 0
    assert shared[0].scope == "platform"
    assert shared[0].target is None
    assert shared[0].anchor_target == "cp312-macosx_x86_64"
    assert shared[0].command == "echo shared-prepare"

    before_build_calls = record.filter_calls(phase="before_build", scope="target")
    assert {call.target: call.command for call in before_build_calls} == {
        "cp312-macosx_x86_64": "echo default-before-build",
        "cp312-macosx_arm64": "echo arm64-override",
    }

    phases = record.phases()
    assert phases[0] == "before_all"
    assert phases == [step.phase for step in plan.iter_execution_steps()]

    arm_call = next(call for call in before_build_calls if call.target == "cp312-macosx_arm64")
    assert arm_call.env["CIBUILDWHEEL_BUILD_IDENTIFIER"] == "cp312-macosx_arm64"
    assert arm_call.source["kind"] == "override"

    shared_command_calls = [call for call in record.calls if call.command == "echo shared-prepare"]
    assert len(shared_command_calls) == 1


def test_reconcile_flags_duplicated_shared_preparation(review_project: Path) -> None:
    plan = build_scenario_plan(review_project)
    record = StubPlanExecutor().execute(plan)

    duplicate_call = replace(record.calls[0], seq=len(record.calls))
    duplicated_record = replace(record, calls=(*record.calls, duplicate_call))

    report = reconcile_plan_record(plan, duplicated_record)
    assert not report.ok
    assert any(issue.code == "shared_preparation_count" for issue in report.issues)
    assert report.shared_preparation_count == 2


def test_selector_explain_matches_boolean_call() -> None:
    selector = BuildSelector(build_config="cp312-macosx_*", skip_config="*universal2*")
    for identifier in [
        "cp312-macosx_x86_64",
        "cp312-macosx_arm64",
        "cp312-macosx_universal2",
        "cp313-macosx_arm64",
        "pp311-macosx_arm64",
    ]:
        decision = selector.explain(identifier)
        assert decision.included == selector(identifier)
    assert selector.explain("cp312-macosx_universal2").stage == "skip_pattern"
    assert selector.explain("cp313-macosx_arm64").stage == "build_pattern"


def test_cli_print_plan_emits_json_and_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "cli_project"
    project.mkdir()
    (project / "pyproject.toml").write_text(SCENARIO_TOML, encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        ["cibuildwheel", "--platform", "macos", "--print-plan", str(project)],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()

    assert exc_info.value.code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["kind"] == "cibuildwheel-review-plan"
    assert [target["identifier"] for target in data["targets"]] == [
        "cp312-macosx_x86_64",
        "cp312-macosx_arm64",
    ]
    assert data["platform_steps"][0]["phase"] == "before_all"


def test_checked_in_plan_review_demo_scenario_passes() -> None:
    script_path = REPO_ROOT / "examples" / "plan_review" / "run_review.py"
    spec = importlib.util.spec_from_file_location("plan_review_demo", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["plan_review_demo"] = module
    spec.loader.exec_module(module)

    demo_module = cast(Any, module)
    result = demo_module.run_scenario(write_artifacts=False)
    failed = [check for check in result["checks"] if not check.ok]
    assert not failed, "; ".join(f"{check.name}: {check.detail}" for check in failed)
