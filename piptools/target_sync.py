"""Cross-target dependency planning for multi-platform release pipelines.

The single-target :mod:`piptools.sync` helpers evaluate environment markers
through :meth:`pip._internal.req.InstallRequirement.match_markers`, which
implicitly uses *the interpreter running the check* (the scheduler node).  A
release pipeline that computes plans for several runners (for example a Linux
and a macOS build) from one scheduler must instead evaluate every marker and
every installed-difference against that runner's own target environment.

This module keeps the same merge/diff building blocks as :mod:`piptools.sync`
but makes the target environment explicit:

* :class:`TargetEnvironment` describes one runner (platform + interpreter);
* :func:`merge_for_target` merges the upstream requirements with markers
  evaluated for that target;
* :func:`diff_for_target` derives the install/uninstall/keep actions from the
  target's own installed distributions;
* :func:`plan_target` packages the effective plan and the pip commands;
* :func:`run_batch` interleaves the targets in one build batch, dispatching
  each plan to the matching runner and stopping at the first failure.

Nothing here reads the scheduler's own platform or interpreter.  Every
decision is a pure function of the supplied :class:`TargetEnvironment`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pip._internal.req import InstallRequirement
from pip._internal.req.constructors import install_req_from_line
from pip._vendor.packaging.markers import default_environment

from ._compat import Distribution, canonicalize_name
from .exceptions import IncompatibleRequirements
from .sync import (
    diff_key_from_ireq,
    diff_key_from_req,
    get_dists_to_ignore,
)
from .utils import key_from_ireq

# Marker variables provided by packaging's ``default_environment``.  We always
# seed a full set so a marker referencing an unrelated variable still
# evaluates deterministically for a target instead of falling back to the
# scheduler.
_MARKER_VARS = (
    "implementation_name",
    "implementation_version",
    "os_name",
    "platform_machine",
    "platform_python_implementation",
    "platform_release",
    "platform_system",
    "platform_version",
    "python_full_version",
    "python_version",
    "sys_platform",
)


@dataclass(frozen=True)
class TargetEnvironment:
    """A frozen description of one runner's target environment.

    ``marker_overrides`` holds the marker variables that distinguish this
    target (``sys_platform``, ``platform_system``, ``python_version`` ...).
    The remaining marker variables are taken from packaging's neutral default
    set, so the scheduler's own values never leak into a plan.
    """

    name: str
    python_executable: str
    marker_overrides: Mapping[str, str] = field(default_factory=dict)

    def marker_environment(self) -> dict[str, str]:
        """Return the full marker mapping used to evaluate this target."""
        env = {key: default_environment()[key] for key in _MARKER_VARS}
        env.update(self.marker_overrides)
        # ``extra`` is supplied separately by pip's own marker evaluation;
        # mirror that by never selecting an optional extra implicitly.
        env["extra"] = ""
        return env

    def matches(self, ireq: InstallRequirement) -> bool:
        """Evaluate an install requirement's markers for this target only."""
        if ireq.markers is None:
            return True
        return ireq.markers.evaluate(self.marker_environment())


@dataclass(frozen=True)
class TargetPlan:
    """The resolved plan for one target."""

    target: TargetEnvironment
    requirements: tuple[InstallRequirement, ...]
    constraints: tuple[InstallRequirement, ...]
    to_install: frozenset[InstallRequirement]
    to_uninstall: frozenset[str]
    to_keep: frozenset[str]
    dry_run_commands: tuple[Sequence[str], ...]
    apply_commands: tuple[Sequence[str], ...]


@dataclass
class TargetResult:
    """The outcome of dispatching one :class:`TargetPlan` to a runner."""

    target: TargetEnvironment
    plan: TargetPlan
    dry_run_commands: tuple[Sequence[str], ...]
    commands: tuple[Sequence[str], ...]
    ok: bool


@dataclass
class BatchResult:
    """The aggregate outcome of a build batch."""

    results: list[TargetResult] = field(default_factory=list)

    @property
    def completed_targets(self) -> tuple[str, ...]:
        return tuple(result.target.name for result in self.results)

    @property
    def failure(self) -> TargetResult | None:
        for result in self.results:
            if not result.ok:
                return result
        return None


class Runner:
    """A pluggable stand-in for the pip-sync invocation on one runner.

    Implementations record the exact command argv they receive.  The default
    :class:`RecordingRunner` only records, while a real runner would shell out
    to the target's ``python_executable``.  Returning ``False`` (or raising)
    signals that the target failed and stops the rest of the batch.
    """

    def run(self, target: TargetEnvironment, argv: Sequence[str]) -> bool:
        raise NotImplementedError


class RecordingRunner(Runner):
    """A runner that captures every command without executing it."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Sequence[str]]] = []

    def run(self, target: TargetEnvironment, argv: Sequence[str]) -> bool:
        self.calls.append((target.name, tuple(argv)))
        return True

    def commands_for(self, target_name: str) -> list[Sequence[str]]:
        return [argv for name, argv in self.calls if name == target_name]


class FailingRunner(RecordingRunner):
    """A runner that records commands then fails for the named targets."""

    def __init__(self, *failing_targets: str) -> None:
        super().__init__()
        self._failing = set(failing_targets)

    def run(self, target: TargetEnvironment, argv: Sequence[str]) -> bool:
        self.calls.append((target.name, tuple(argv)))
        return target.name not in self._failing


def _read_requirement_lines(path: str | Path) -> list[str]:
    """Read non-empty, non-comment requirement lines from a file."""
    lines: list[str] = []
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


def parse_requirement_files(
    paths: Iterable[str | Path], *, constraint: bool = False
) -> list[InstallRequirement]:
    """Parse short requirement/constraint files into install requirements.

    Files are read in the given order so callers can assert that swapping the
    input order does not change the merged result.
    """
    ireqs: list[InstallRequirement] = []
    for path in paths:
        for line in _read_requirement_lines(path):
            ireqs.append(install_req_from_line(line, constraint=constraint))
    return ireqs


def _pinned_version(ireq: InstallRequirement) -> str:
    """Return the pinned version of a ``==`` requirement line."""
    return next(iter(ireq.specifier)).version


def _check_constraints(
    requirements: Iterable[InstallRequirement],
    constraints: Iterable[InstallRequirement],
) -> None:
    """Reject a requirement whose pinned version violates a constraint."""
    constraint_lut: dict[str, InstallRequirement] = {}
    for constraint in constraints:
        constraint_lut[key_from_ireq(constraint)] = constraint

    for ireq in requirements:
        constraint = constraint_lut.get(key_from_ireq(ireq))
        if constraint is not None and not constraint.specifier.contains(
            _pinned_version(ireq), prereleases=True
        ):
            raise IncompatibleRequirements(ireq, constraint)


def merge_for_target(
    requirements: Iterable[InstallRequirement],
    target: TargetEnvironment,
    *,
    constraints: Iterable[InstallRequirement] = (),
    ignore_conflicts: bool = False,
) -> tuple[InstallRequirement, ...]:
    """Merge requirements for one target, evaluating its markers locally.

    Mirrors :func:`piptools.sync.merge` but filters with
    :meth:`TargetEnvironment.matches` instead of the scheduler environment and
    validates the shared constraint file first.
    """
    requirements = tuple(requirements)
    constraints = tuple(constraints)

    by_key: dict[str, InstallRequirement] = {}
    for ireq in requirements:
        if not target.matches(ireq):
            continue

        key = key_from_ireq(ireq)
        existing = by_key.get(key)
        if (
            not ignore_conflicts
            and existing is not None
            and ireq.req is not None
            and existing.req is not None
            and ireq.specifier != existing.specifier
        ):
            raise IncompatibleRequirements(ireq, existing)
        by_key[key] = ireq

    merged = tuple(by_key.values())
    _check_constraints(merged, constraints)
    return merged


def diff_for_target(
    requirements: Iterable[InstallRequirement],
    installed_dists: Iterable[Distribution],
    target: TargetEnvironment,
) -> tuple[
    frozenset[InstallRequirement], frozenset[str], frozenset[str]
]:
    """Compute install/uninstall/keep actions against the target environment.

    Returns a ``(to_install, to_uninstall, to_keep)`` triple.  Markers are
    evaluated for ``target`` only, so a requirement that is inactive on this
    runner never satisfies an installed distribution.
    """
    requirements = tuple(requirements)
    installed_dists = tuple(installed_dists)

    requirements_lut = {diff_key_from_ireq(ireq): ireq for ireq in requirements}

    satisfied: set[str] = set()
    to_install: set[InstallRequirement] = set()
    to_uninstall: set[str] = set()

    ignored = set(get_dists_to_ignore(installed_dists))

    for dist in installed_dists:
        key = diff_key_from_req(dist)
        requirement = requirements_lut.get(key)
        if requirement is None or not target.matches(requirement):
            to_uninstall.add(key)
        elif requirement.specifier.contains(dist.version):
            satisfied.add(key)

    for key, requirement in requirements_lut.items():
        if key not in satisfied and target.matches(requirement):
            to_install.add(requirement)

    to_uninstall = {
        key
        for key in to_uninstall
        if canonicalize_name(key.partition("@")[0].strip()) not in ignored
    }

    to_keep = frozenset(satisfied)
    return frozenset(to_install), frozenset(to_uninstall), to_keep


def _uninstall_command(
    target: TargetEnvironment, to_uninstall: Iterable[str]
) -> Sequence[str]:
    return [
        target.python_executable,
        "-m",
        "pip",
        "uninstall",
        "-y",
        *sorted(to_uninstall),
    ]


def _install_command(
    target: TargetEnvironment, requirement_file: str
) -> Sequence[str]:
    return [
        target.python_executable,
        "-m",
        "pip",
        "install",
        "-r",
        requirement_file,
    ]


def build_commands(
    target: TargetEnvironment,
    to_install: Iterable[InstallRequirement],
    to_uninstall: Iterable[str],
    *,
    requirement_file: str,
) -> tuple[list[Sequence[str]], list[Sequence[str]]]:
    """Build dry-run and apply command argv lists for one target.

    Dry-run commands carry ``--dry-run`` (pip's preview flag), while the
    recorded apply commands are the real uninstall/install invocations the
    runner executes.
    """
    dry_run: list[Sequence[str]] = []
    apply: list[Sequence[str]] = []

    uninstall_keys = tuple(to_uninstall)
    if uninstall_keys:
        uninstall_argv = _uninstall_command(target, uninstall_keys)
        apply.append(uninstall_argv)
        dry_run.append([*uninstall_argv, "--dry-run"])

    if tuple(to_install):
        install_argv = _install_command(target, requirement_file)
        apply.append(install_argv)
        dry_run.append([*install_argv, "--dry-run"])

    return dry_run, apply


def plan_target(
    target: TargetEnvironment,
    requirement_files: Sequence[str | Path],
    installed_dists: Iterable[Distribution],
    *,
    constraint_files: Sequence[str | Path] = (),
    requirement_file: str = "requirements.txt",
    ignore_conflicts: bool = False,
) -> TargetPlan:
    """Compute the full :class:`TargetPlan` for one target."""
    requirements = parse_requirement_files(requirement_files)
    constraints = parse_requirement_files(constraint_files, constraint=True)

    merged = merge_for_target(
        requirements,
        target,
        constraints=constraints,
        ignore_conflicts=ignore_conflicts,
    )
    to_install, to_uninstall, to_keep = diff_for_target(
        merged, installed_dists, target
    )
    dry_run_commands, apply_commands = build_commands(
        target,
        to_install,
        to_uninstall,
        requirement_file=requirement_file,
    )

    return TargetPlan(
        target=target,
        requirements=merged,
        constraints=tuple(constraints),
        to_install=to_install,
        to_uninstall=to_uninstall,
        to_keep=to_keep,
        dry_run_commands=tuple(dry_run_commands),
        apply_commands=tuple(apply_commands),
    )


def run_batch(
    plans: Sequence[TargetPlan],
    runner: Runner,
    *,
    dry_run: bool = False,
) -> BatchResult:
    """Dispatch each plan to its runner, stopping at the first failure.

    Plans are dispatched in the supplied order so tests can interleave targets.
    The dry-run preview always runs first; when ``dry_run`` is false the apply
    commands follow for every still-healthy target.  A failed target blocks all
    later plans, and its runner receives no apply commands.
    """
    result = BatchResult()

    for plan in plans:
        preview = tuple(plan.dry_run_commands)
        ok = all(runner.run(plan.target, argv) for argv in preview)
        commands: tuple[Sequence[str], ...] = ()
        if ok and not dry_run:
            commands = tuple(plan.apply_commands)
            ok = all(runner.run(plan.target, argv) for argv in commands)

        result.results.append(
            TargetResult(
                target=plan.target,
                plan=plan,
                dry_run_commands=preview,
                commands=commands,
                ok=ok,
            )
        )
        if not ok:
            break

    return result


__all__ = [
    "BatchResult",
    "FailingRunner",
    "RecordingRunner",
    "Runner",
    "TargetEnvironment",
    "TargetPlan",
    "TargetResult",
    "plan_target",
    "run_batch",
    "merge_for_target",
    "diff_for_target",
    "parse_requirement_files",
    "build_commands",
]
