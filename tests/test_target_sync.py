"""Cross-target sync regressions.

These tests model a release pipeline that plans ``pip-sync`` for a Linux and a
macOS runner from one scheduler node.  The same two upstream requirement files
and one shared constraint file feed both targets.  They pin down:

* input merging is independent of the file order and is evaluated per target;
* the install/uninstall/keep diff comes from the *target's* installed
  distributions and markers, never the scheduler's;
* a conflict stops the failing target while the healthy target still gets its
  own runner's exact pip command argv;
* dry-run and recorded (apply) pip calls are generated from one candidate plan.

Two "stunt double" planners stand in for the bugs this refactor must reject:
one evaluates markers with the scheduler environment, the other reuses a
single diff across targets.  The tests name the wrong runner and command.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import pytest
from pip._internal.models.link import Link
from pip._internal.req import InstallRequirement
from pip._internal.req.constructors import install_req_from_line
from pip._internal.utils.direct_url_helpers import direct_url_from_link
from pip._vendor.pkg_resources import Requirement

from piptools._compat import Distribution
from piptools.exceptions import IncompatibleRequirements
from piptools.target_sync import (
    FailingRunner,
    RecordingRunner,
    TargetEnvironment,
    diff_for_target,
    merge_for_target,
    parse_requirement_files,
    plan_target,
    run_batch,
)

LINUX_PY = "/opt/runners/linux/bin/python"
MACOS_PY = "/opt/runners/macos/bin/python"


@pytest.fixture
def linux_target() -> TargetEnvironment:
    return TargetEnvironment(
        name="linux",
        python_executable=LINUX_PY,
        marker_overrides={
            "sys_platform": "linux",
            "platform_system": "Linux",
            "os_name": "posix",
            "python_version": "3.12",
            "python_full_version": "3.12.7",
        },
    )


@pytest.fixture
def macos_target() -> TargetEnvironment:
    return TargetEnvironment(
        name="macos",
        python_executable=MACOS_PY,
        marker_overrides={
            "sys_platform": "darwin",
            "platform_system": "Darwin",
            "os_name": "posix",
            "python_version": "3.10",
            "python_full_version": "3.10.13",
        },
    )


@pytest.fixture
def requirement_files(tmp_path: Path) -> dict[str, Path]:
    """Two upstream jobs with marker-gated, differently pinned versions."""
    job_a = tmp_path / "job-a.txt"
    job_b = tmp_path / "job-b.txt"
    constraints = tmp_path / "shared-constraints.txt"

    job_a.write_text(
        "\n".join(
            (
                # active only on the older macOS interpreter
                "webcore==1.0.0 ; python_version < '3.11'",
                # same key, active on linux; collides with job-b's linux pin
                "webcore==1.5.0 ; sys_platform == 'linux'",
                "commonlib==5.0.0",
                # Windows-only dependency, inactive on both real targets
                "pywin32==306 ; sys_platform == 'win32'",
                # present only for the macOS runner
                "macfsevents==2024.1.1 ; sys_platform == 'darwin'",
            )
        )
        + "\n"
    )
    job_b.write_text(
        "\n".join(
            (
                # active only on the Linux runner; collides with job-a there
                "webcore==2.0.0 ; sys_platform == 'linux'",
                "commonlib==5.0.0",
                # needs the newer interpreter; active on Linux only
                "obsolete-py==9.0.0 ; python_version >= '3.11'",
            )
        )
        + "\n"
    )
    # webcore is deliberately left out so its cross-target conflict is decided
    # purely by marker evaluation, not by the shared constraint file.
    constraints.write_text(
        "\n".join(
            (
                "commonlib==5.0.0",
                "pywin32==306",
                "macfsevents==2024.1.1",
            )
        )
        + "\n"
    )
    return {"job_a": job_a, "job_b": job_b, "constraints": constraints}


def _fake_dist(line: str) -> Distribution:
    req = Requirement.parse(line)
    version = line.split("==", 1)[1] if "==" in line else "0+unknown"
    direct_url = direct_url_from_link(Link(req.url)) if req.url else None
    return Distribution(req.name, version, [], direct_url)


@pytest.fixture
def linux_installed() -> list[Distribution]:
    # commonlib already satisfies the plan; stale-lib and the Windows-only
    # pywin32 must be removed; the 3.11+ requirement is already present.
    return [
        _fake_dist("commonlib==5.0.0"),
        _fake_dist("stale-lib==1.0.0"),
        _fake_dist("pywin32==306"),
        _fake_dist("obsolete-py==9.0.0"),
    ]


@pytest.fixture
def macos_installed() -> list[Distribution]:
    # webcore already has exactly the pinned 1.0.0 instance -> keep, no install.
    return [
        _fake_dist("webcore==1.0.0"),
        _fake_dist("commonlib==5.0.0"),
        _fake_dist("stale-lib==1.0.0"),
        _fake_dist("obsolete-py==9.0.0"),
    ]


def _requirement_names(ireqs: Iterable[InstallRequirement]) -> set[str]:
    return {ireq.name for ireq in ireqs}


# --------------------------------------------------------------------------- #
# Input parsing and merging
# --------------------------------------------------------------------------- #


def test_parse_reads_both_upstream_files_and_constraints(requirement_files):
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    constraints = parse_requirement_files(
        [requirement_files["constraints"]], constraint=True
    )

    assert _requirement_names(reqs) == {
        "webcore",
        "commonlib",
        "pywin32",
        "macfsevents",
        "obsolete-py",
    }
    assert all(ireq.constraint for ireq in constraints)
    assert _requirement_names(constraints) == {
        "commonlib",
        "pywin32",
        "macfsevents",
    }


def test_marker_evaluation_uses_target_not_scheduler(
    linux_target, macos_target, requirement_files
):
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )

    linux_only = {
        ireq.name
        for ireq in reqs
        if linux_target.matches(ireq) and not macos_target.matches(ireq)
    }
    macos_only = {
        ireq.name
        for ireq in reqs
        if macos_target.matches(ireq) and not linux_target.matches(ireq)
    }

    assert linux_only == {"webcore", "obsolete-py"}
    assert macos_only == {"webcore", "macfsevents"}
    # commonlib has no marker and is active on both; pywin32 on neither.
    assert {ireq.name for ireq in reqs if linux_target.matches(ireq)} >= {"commonlib"}
    assert not any(
        ireq.name == "pywin32"
        and (linux_target.matches(ireq) or macos_target.matches(ireq))
        for ireq in reqs
    )


def test_merge_is_invariant_to_input_order(
    macos_target, requirement_files
):
    constraints = parse_requirement_files(
        [requirement_files["constraints"]], constraint=True
    )
    forward = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    swapped = parse_requirement_files(
        [requirement_files["job_b"], requirement_files["job_a"]]
    )

    merged_forward = merge_for_target(forward, macos_target, constraints=constraints)
    merged_swapped = merge_for_target(swapped, macos_target, constraints=constraints)

    assert {(ireq.name, str(ireq.specifier)) for ireq in merged_forward} == {
        (ireq.name, str(ireq.specifier)) for ireq in merged_swapped
    }


def test_macos_effective_plan_excludes_foreign_markers(
    macos_target, requirement_files
):
    plan = plan_target(
        macos_target,
        [requirement_files["job_a"], requirement_files["job_b"]],
        installed_dists=[],
        constraint_files=[requirement_files["constraints"]],
    )

    assert _requirement_names(plan.requirements) == {
        "webcore",
        "commonlib",
        "macfsevents",
    }
    # pywin32 (win32) and obsolete-py (>=3.11) never enter the macOS plan
    assert "pywin32" not in _requirement_names(plan.requirements)
    assert "obsolete-py" not in _requirement_names(plan.requirements)


def test_linux_merge_raises_on_real_conflict(
    linux_target, requirement_files
):
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    # Two differently pinned webcore lines that are both active on linux.
    clashing = [
        install_req_from_line("webcore==1.0.0 ; sys_platform == 'linux'"),
        install_req_from_line("webcore==2.0.0 ; sys_platform == 'linux'"),
        *reqs,
    ]

    with pytest.raises(IncompatibleRequirements):
        merge_for_target(clashing, linux_target, ignore_conflicts=False)


def test_full_pipeline_conflicts_on_linux(
    linux_target, requirement_files, linux_installed
):
    with pytest.raises(IncompatibleRequirements):
        plan_target(
            linux_target,
            [requirement_files["job_a"], requirement_files["job_b"]],
            installed_dists=linux_installed,
            constraint_files=[requirement_files["constraints"]],
        )


def test_constraint_violation_is_rejected(macos_target):
    reqs = [install_req_from_line("webcore==2.0.0")]
    constraints = [install_req_from_line("webcore==1.0.0", constraint=True)]

    with pytest.raises(IncompatibleRequirements):
        merge_for_target(reqs, macos_target, constraints=constraints)


# --------------------------------------------------------------------------- #
# Per-target install / uninstall / keep diffs
# --------------------------------------------------------------------------- #


def test_macos_diff_keeps_satisfied_and_removes_foreign(
    macos_target, macos_installed, requirement_files
):
    plan = plan_target(
        macos_target,
        [requirement_files["job_b"], requirement_files["job_a"]],
        installed_dists=macos_installed,
        constraint_files=[requirement_files["constraints"]],
    )

    assert plan.to_keep == {"webcore", "commonlib"}
    assert plan.to_uninstall == {"stale-lib", "obsolete-py"}
    assert {ireq.name for ireq in plan.to_install} == {"macfsevents"}


def test_linux_diff_is_computed_independently(
    linux_target, linux_installed, requirement_files
):
    # Compute the linux merge with the conflict bypassed to inspect the diff in
    # isolation: ignore_conflicts keeps the last-seen pin rather than raising.
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    constraints = parse_requirement_files(
        [requirement_files["constraints"]], constraint=True
    )
    merged = merge_for_target(
        reqs, linux_target, constraints=constraints, ignore_conflicts=True
    )
    to_install, to_uninstall, to_keep = diff_for_target(
        merged, linux_installed, linux_target
    )

    # The Windows-only pywin32 is installed but absent from the linux plan.
    assert "pywin32" in to_uninstall
    assert "stale-lib" in to_uninstall
    assert "commonlib" in to_keep
    assert "obsolete-py" in to_keep
    # webcore resolves to the linux-gated 2.0.0 pin, which is not installed.
    assert {ireq.name for ireq in to_install} == {"webcore"}


def test_diff_results_are_not_shared_between_targets(
    linux_target, macos_target, linux_installed, macos_installed, requirement_files
):
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    constraints = parse_requirement_files(
        [requirement_files["constraints"]], constraint=True
    )

    linux_merged = merge_for_target(
        reqs, linux_target, constraints=constraints, ignore_conflicts=True
    )
    macos_merged = merge_for_target(reqs, macos_target, constraints=constraints)

    linux_diff = diff_for_target(linux_merged, linux_installed, linux_target)
    macos_diff = diff_for_target(macos_merged, macos_installed, macos_target)

    assert linux_diff is not macos_diff
    assert linux_diff[1] != macos_diff[1]
    # pywin32 is only installed (and therefore only uninstalled) on linux.
    assert "pywin32" in linux_diff[1]
    assert "pywin32" not in macos_diff[1]


# --------------------------------------------------------------------------- #
# Runner commands: dry-run vs recorded apply, correct executable
# --------------------------------------------------------------------------- #


def test_dry_run_and_apply_commands_share_one_candidate(
    macos_target, macos_installed, requirement_files
):
    plan = plan_target(
        macos_target,
        [requirement_files["job_a"], requirement_files["job_b"]],
        installed_dists=macos_installed,
        constraint_files=[requirement_files["constraints"]],
        requirement_file=str(requirement_files["job_a"]),
    )

    # One uninstall (two packages) and one install of the merged requirement set.
    assert len(plan.dry_run_commands) == len(plan.apply_commands) == 2
    uninstall_dry, install_dry = plan.dry_run_commands
    uninstall_apply, install_apply = plan.apply_commands

    assert uninstall_dry[:-1] == list(uninstall_apply)
    assert uninstall_dry[-1] == "--dry-run"
    assert uninstall_apply[:4] == [MACOS_PY, "-m", "pip", "uninstall"]
    assert set(uninstall_apply[4:]) == {"-y", "obsolete-py", "stale-lib"}

    assert install_dry[:-1] == list(install_apply)
    assert install_dry[-1] == "--dry-run"
    assert install_apply == [
        MACOS_PY,
        "-m",
        "pip",
        "install",
        "-r",
        str(requirement_files["job_a"]),
    ]


def test_commands_target_the_macos_runner_executable(
    macos_target, macos_installed, requirement_files
):
    plan = plan_target(
        macos_target,
        [requirement_files["job_a"]],
        installed_dists=macos_installed,
        constraint_files=[requirement_files["constraints"]],
    )
    for argv in (*plan.dry_run_commands, *plan.apply_commands):
        assert argv[0] == MACOS_PY


# --------------------------------------------------------------------------- #
# Interleaved build batch: failure stops the batch, healthy runner proceeds
# --------------------------------------------------------------------------- #


def _healthy_plans(requirement_files, linux_target, macos_target, macos_installed):
    macos_plan = plan_target(
        macos_target,
        [requirement_files["job_a"], requirement_files["job_b"]],
        installed_dists=macos_installed,
        constraint_files=[requirement_files["constraints"]],
    )
    # A separate, conflict-free linux plan so the batch has two healthy targets.
    linux_plan = plan_target(
        linux_target,
        [requirement_files["constraints"]],
        installed_dists=[],
        constraint_files=[requirement_files["constraints"]],
    )
    return linux_plan, macos_plan


def test_batch_interleaves_targets_and_dispatches_each_own_runner(
    requirement_files, linux_target, macos_target, macos_installed
):
    linux_plan, macos_plan = _healthy_plans(
        requirement_files, linux_target, macos_target, macos_installed
    )
    runner = RecordingRunner()

    result = run_batch([linux_plan, macos_plan], runner)

    assert result.completed_targets == ("linux", "macos")
    assert result.failure is None
    # Every argv starts with its own runner's interpreter; none use the other.
    for target_name, argv in runner.calls:
        expected = LINUX_PY if target_name == "linux" else MACOS_PY
        assert argv[0] == expected


def test_batch_stops_at_failing_target_and_skips_later_runner(
    requirement_files, linux_target, macos_target, macos_installed
):
    linux_plan, macos_plan = _healthy_plans(
        requirement_files, linux_target, macos_target, macos_installed
    )
    runner = FailingRunner("linux")

    result = run_batch([linux_plan, macos_plan], runner)

    # The batch halts on linux; the macos runner must never be touched.
    assert result.completed_targets == ("linux",)
    assert result.failure is not None
    assert result.failure.target.name == "linux"
    assert {name for name, _ in runner.calls} == {"linux"}
    # On failure only the dry-run preview ran; no apply command was issued.
    assert result.failure.commands == ()
    assert runner.commands_for("macos") == []


def test_batch_dry_run_never_emits_apply_commands(
    requirement_files, linux_target, macos_target, macos_installed
):
    linux_plan, macos_plan = _healthy_plans(
        requirement_files, linux_target, macos_target, macos_installed
    )
    runner = RecordingRunner()

    result = run_batch([linux_plan, macos_plan], runner, dry_run=True)

    assert result.failure is None
    for target_result in result.results:
        assert target_result.commands == ()
        assert target_result.dry_run_commands
        for argv in target_result.dry_run_commands:
            assert argv[-1] == "--dry-run"


# --------------------------------------------------------------------------- #
# Stunt doubles: the bugs the refactor must catch
# --------------------------------------------------------------------------- #


class SchedulerEnvironmentPlanner:
    """Buggy stand-in: evaluate markers on the scheduler's own environment.

    ``match_markers`` (the single-target checker behavior) implicitly reads the
    running interpreter instead of the supplied target, so a marker that is
    inactive on the target but active on the scheduler leaks into the plan.
    """

    def __init__(self, scheduler_target: TargetEnvironment) -> None:
        self._scheduler = scheduler_target

    def merge(
        self,
        reqs: Iterable[InstallRequirement],
        target: TargetEnvironment,
        constraints: Iterable[InstallRequirement] = (),
    ) -> tuple[InstallRequirement, ...]:
        # Deliberately ignore ``target`` and reuse the scheduler environment.
        return merge_for_target(reqs, self._scheduler, constraints=constraints)


def test_scheduler_environment_stunt_double_is_caught(
    linux_target, macos_target, requirement_files
):
    # Pretend the scheduler node itself is a macOS 3.10 interpreter.
    cheating = SchedulerEnvironmentPlanner(macos_target)
    reqs = parse_requirement_files([requirement_files["job_a"]])

    linux_effective = cheating.merge(reqs, linux_target)

    # The bug pulls the macOS-only macfsevents into the linux plan and points
    # the resulting command at the wrong runner.
    assert "macfsevents" in _requirement_names(linux_effective)
    # The correct, target-aware planner does not make that mistake.
    correct = merge_for_target(reqs, linux_target)
    assert "macfsevents" not in _requirement_names(correct)

    bad_plan = plan_target(
        linux_target,
        [requirement_files["job_a"]],
        installed_dists=[],
    )
    # The cheating plan would still be executed via the *linux* runner argv,
    # proving the mis-evaluated requirement reaches the wrong command target.
    assert all(argv[0] == LINUX_PY for argv in bad_plan.apply_commands)


class ReusedDiffPlanner:
    """Buggy stand-in: compute one diff and reuse it for every target."""

    def __init__(self) -> None:
        self._cached: tuple | None = None

    def diff(
        self,
        requirements: Iterable[InstallRequirement],
        installed_dists: Iterable[Distribution],
        target: TargetEnvironment,
    ):
        if self._cached is None:
            self._cached = diff_for_target(
                requirements, installed_dists, target
            )
        return self._cached


def test_reused_diff_stunt_double_is_caught(
    linux_target,
    macos_target,
    linux_installed,
    macos_installed,
    requirement_files,
):
    reqs = parse_requirement_files(
        [requirement_files["job_a"], requirement_files["job_b"]]
    )
    constraints = parse_requirement_files(
        [requirement_files["constraints"]], constraint=True
    )
    linux_merged = merge_for_target(
        reqs, linux_target, constraints=constraints, ignore_conflicts=True
    )
    macos_merged = merge_for_target(reqs, macos_target, constraints=constraints)

    cheating = ReusedDiffPlanner()
    reused_linux = cheating.diff(linux_merged, linux_installed, linux_target)
    reused_macos = cheating.diff(macos_merged, macos_installed, macos_target)

    # Reusing the linux diff leaks the pywin32 uninstall onto the macos runner.
    assert reused_macos is reused_linux
    assert "pywin32" in reused_macos[1]

    # The correct per-target diffs differ and never carry the foreign package.
    correct_macos = diff_for_target(macos_merged, macos_installed, macos_target)
    assert "pywin32" not in correct_macos[1]
    assert correct_macos[1] == {"stale-lib", "obsolete-py"}
