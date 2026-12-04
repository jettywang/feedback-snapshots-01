"""Independent regression oracle for marker simplification.

A simplified marker is meant to be written into a release manifest and parsed
again by another tool, so every case here is checked twice: once on the
in-memory marker returned by ``parse_marker`` and once on the expression
printed by ``str()`` and reparsed.  A third check uses
``packaging.markers.Marker`` against the untouched input expression.

The oracle deliberately does not use dep-logic.  It enumerates a small table of
Python ``(minor, patch, platform)`` environments and evaluates the original
PEP 508 expressions with plain comparisons from ``packaging.version``.

Each generated expression has two OR branches, each with its own extra AND
condition.  One branch is unreachable over the whole target table.  The other
is reachable only on one platform and only from one patch release of one
Python minor, so losing that patch floor turns it into a rule that holds for
every patch release of the minor line.

The generator is seeded with ``SEED``.  Reproduce a failure with, for example::

    python -m pytest tests/marker/test_simplify_regression.py -k "3.11-linux-eq-v0"

or programmatically with ``reproduce_case(case_id)``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Iterable

import pytest
from packaging.markers import Marker
from packaging.version import Version

from dep_logic.markers import BaseMarker, parse_marker

SEED = 20261205
PLATFORMS = ("linux", "win32", "darwin")
# (minor, next_minor, first reachable patch release in that minor)
FAMILIES = (
    ("3.10", "3.11", "3.10.12"),
    ("3.11", "3.12", "3.11.4"),
    ("3.12", "3.13", "3.12.1"),
)
# Patch releases on both sides of every threshold, plus one next-minor release.
PATCHES: dict[str, tuple[str, ...]] = {
    "3.10": ("3.10.11", "3.10.12", "3.10.13"),
    "3.11": ("3.11.3", "3.11.4", "3.11.5"),
    "3.12": ("3.12.0", "3.12.1", "3.12.2"),
    "3.13": ("3.13.0", "3.13.1"),
}
STYLES = ("eq", "le", "lt_next", "band", "ge", "ne_next")
RECIPES = (
    "next-minor",
    "previous-line",
    "impossible-platform",
    "contradictory-version",
)

REFLECT = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}
VERSION_MARKERS = {"python_version", "python_full_version"}


@dataclass(frozen=True)
class Atom:
    name: str
    op: str
    value: str
    reversed: bool = False

    def render(self) -> str:
        if self.reversed:
            return f'"{self.value}" {REFLECT[self.op]} {self.name}'
        return f'{self.name} {self.op} "{self.value}"'


@dataclass(frozen=True)
class Branch:
    label: str
    atoms: tuple[Atom, ...]
    text: str


@dataclass(frozen=True)
class Target:
    minor: str
    full: str
    platform: str

    @property
    def environment(self) -> dict[str, str]:
        short = self.full.rsplit(".", 1)[0]
        assert short == self.minor
        return {
            "python_version": short,
            "python_full_version": self.full,
            "sys_platform": self.platform,
            "implementation_name": "cpython",
            "platform_machine": "x86_64",
        }


@dataclass(frozen=True)
class Case:
    case_id: str
    expression: str
    branches: tuple[Branch, ...]
    minor: str
    next_minor: str
    threshold: str
    platform: str
    tags: tuple[str, ...]

    @property
    def origin_branch(self) -> Branch | None:
        return next(
            (branch for branch in self.branches if branch.label == "reachable"),
            None,
        )


TARGETS = tuple(
    Target(minor, full, platform)
    for minor, fulls in PATCHES.items()
    for full in fulls
    for platform in PLATFORMS
)


def _version_compare(actual: str, op: str, value: str) -> bool:
    left, right = Version(actual), Version(value)
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if op == "<":
        return left < right
    if op == "<=":
        return left <= right
    if op == ">":
        return left > right
    if op == ">=":
        return left >= right
    raise AssertionError(f"unsupported operator {op!r}")


def atom_truth(atom: Atom, target: Target) -> bool:
    actual = target.environment[atom.name]
    if atom.name in VERSION_MARKERS:
        return _version_compare(actual, atom.op, atom.value)
    if atom.op == "==":
        return actual == atom.value
    if atom.op == "!=":
        return actual != atom.value
    raise AssertionError(f"unsupported operator {atom.op!r} on {atom.name}")


def branch_truth(branch: Branch, target: Target) -> bool:
    return all(atom_truth(atom, target) for atom in branch.atoms)


def case_truth(case: Case, target: Target) -> bool:
    return any(branch_truth(branch, target) for branch in case.branches)


def _branch(label: str, atoms: Iterable[Atom], *, reverse: bool = False) -> Branch:
    items = tuple(atoms)
    if reverse:
        items = tuple(reversed(items))
    return Branch(label, items, " and ".join(atom.render() for atom in items))


def _minor_block(
    style: str, minor: str, next_minor: str, *, reverse: bool
) -> list[Atom]:
    """The python_version part of the reachable branch.

    All styles denote the same minor lines over the target table, but they
    exercise different normalization paths.
    """
    if style == "eq":
        return [Atom("python_version", "==", minor, reverse)]
    if style == "le":
        return [Atom("python_version", "<=", minor, reverse)]
    if style == "lt_next":
        return [Atom("python_version", "<", next_minor, reverse)]
    if style == "band":
        return [
            Atom("python_version", ">=", minor, False),
            Atom("python_version", "<", next_minor, reverse),
        ]
    if style == "ge":
        return [Atom("python_version", ">=", minor, reverse)]
    if style == "ne_next":
        return [Atom("python_version", "!=", next_minor, reverse)]
    raise AssertionError(style)


def _minor_guard(style: str, next_minor: str) -> list[Atom]:
    """Keep the wide python_version forms inside the intended minor line."""
    if style in ("le", "lt_next", "ge", "ne_next"):
        return [Atom("python_full_version", "<", f"{next_minor}.0")]
    return []


def _unreachable_branch(
    recipe: str,
    minor: str,
    next_minor: str,
    platform: str,
    rng: random.Random,
) -> Branch:
    if recipe == "next-minor":
        atoms = [
            Atom("python_version", ">=", next_minor),
            Atom("python_full_version", "<", f"{next_minor}.0"),
            Atom("python_full_version", "<", f"{next_minor}.1"),
        ]
    elif recipe == "previous-line":
        atoms = [
            Atom("python_version", "==", minor),
            Atom("python_full_version", ">=", f"{next_minor}.0"),
            Atom("python_version", "<=", next_minor),
        ]
    elif recipe == "impossible-platform":
        other = "win32" if platform != "win32" else "linux"
        atoms = [
            Atom("sys_platform", "==", other),
            Atom("sys_platform", "!=", other),
        ]
    elif recipe == "contradictory-version":
        atoms = [
            Atom("python_version", "==", minor),
            Atom("python_version", "!=", minor),
            Atom("implementation_name", "==", "cpython"),
        ]
    else:  # pragma: no cover - keeps the generator total
        raise AssertionError(recipe)
    return _branch("unreachable", atoms, reverse=rng.random() < 0.5)


def build_case(
    family: tuple[str, str, str],
    platform: str,
    style: str,
    variant: int,
    seed: int = SEED,
) -> Case:
    minor, next_minor, threshold = family
    rng = random.Random(f"{seed}:{minor}:{platform}:{style}:{variant}")
    reverse_patch = rng.random() < 0.5
    reverse_platform = rng.random() < 0.5
    reverse_minor = rng.random() < 0.5

    reachable_atoms = [
        Atom("python_full_version", ">=", threshold, reverse_patch),
        Atom("sys_platform", "==", platform, reverse_platform),
        *_minor_block(style, minor, next_minor, reverse=reverse_minor),
        *_minor_guard(style, next_minor),
    ]
    other = {"linux": "win32", "win32": "darwin", "darwin": "linux"}[platform]
    reachable_atoms.append(Atom("sys_platform", "!=", other))
    reachable = _branch("reachable", reachable_atoms, reverse=rng.random() < 0.5)

    recipe = RECIPES[rng.randrange(len(RECIPES))]
    unreachable = _unreachable_branch(recipe, minor, next_minor, platform, rng)

    if rng.random() < 0.5:
        branches = (unreachable, reachable)
    else:
        branches = (reachable, unreachable)
    expression = " or ".join(f"({branch.text})" for branch in branches)
    tags = (
        "generated",
        style,
        "reversed"
        if reverse_patch or reverse_platform or reverse_minor
        else "canonical",
        "reordered" if branches[0].label == "unreachable" else "reachable-first",
        recipe,
    )
    return Case(
        case_id=f"{minor}-{platform}-{style}-v{variant}",
        expression=expression,
        branches=branches,
        minor=minor,
        next_minor=next_minor,
        threshold=threshold,
        platform=platform,
        tags=tags,
    )


def build_cases(seed: int = SEED) -> list[Case]:
    return [
        build_case(family, platform, style, variant, seed=seed)
        for family in FAMILIES
        for platform in PLATFORMS
        for style in STYLES
        for variant in (0, 1)
    ]


CASES = build_cases()


def reproduce_case(case_id: str, seed: int = SEED) -> Case:
    """Fixed-seed entry point used by the failure report."""
    for case in build_cases(seed):
        if case.case_id == case_id:
            return case
    raise KeyError(case_id)


def _previous_patch(full: str) -> str:
    major, minor, patch = full.split(".", 2)
    return f"{major}.{minor}.{max(int(patch) - 1, 0)}"


def failure_report(
    case: Case,
    stage: str,
    target: Target,
    expected: bool,
    actual: bool,
    written: str,
) -> str:
    """Explain a mismatch in terms of the target and the original branch."""
    lines = [
        "marker simplification regression",
        f"case_id={case.case_id}",
        f"seed={SEED}",
        f"tags={','.join(case.tags)}",
        f"stage={stage}",
        f"input={case.expression}",
        f"written={written}",
        (
            f"target=python_version={target.minor} "
            f"python_full_version={target.full} sys_platform={target.platform}"
        ),
        f"expected={expected}",
        f"actual={actual}",
        "original_branches:",
    ]
    for branch in case.branches:
        lines.append(
            f"  [{branch.label}] satisfied={branch_truth(branch, target)}: "
            f"{branch.text}"
        )

    origin = case.origin_branch
    if origin is not None:
        lines.append(f"origin_branch=[{origin.label}] {origin.text}")
        below_threshold = (
            target.platform == case.platform
            and target.minor == case.minor
            and Version(target.full) < Version(case.threshold)
        )
        if below_threshold:
            lines.extend(
                [
                    f"origin_patch_floor={case.threshold}",
                    f"target_below_floor={target.full}",
                    (
                        "diagnosis=the patch floor was widened to targets that the "
                        "original branch did not cover"
                    ),
                ]
            )

    if "minimal" in case.tags:
        selector = case.case_id.replace("-", "_")
    else:
        selector = case.case_id
    lines.append(
        f"reproduce=python -m pytest tests/marker/test_simplify_regression.py "
        f'-k "{selector}"'
    )
    return "\n".join(lines)


def check_case(case: Case, *, written_override: str | None = None) -> str | None:
    """Compare memory, write-back, and packaging against the oracle.

    Returns the first mismatch report, or None when all targets agree.  The
    first failing target is the minimal failing sample: it is the smallest
    enumerated environment, ordered by ``TARGETS`` above.
    """
    parsed = parse_marker(case.expression)
    written = str(parsed) if written_override is None else written_override
    reparsed = parse_marker(written)
    external = Marker(case.expression)

    for target in TARGETS:
        expected = case_truth(case, target)
        stages: dict[str, BaseMarker] = {
            "memory": parsed,
            "write-back": reparsed,
            "packaging": external,
        }
        for stage, marker in stages.items():
            actual = marker.evaluate(target.environment)
            if actual != expected:
                return failure_report(case, stage, target, expected, actual, written)
    return None


MINIMAL_SHORT_ATOMS = (
    Atom("python_full_version", ">=", "3.11.4"),
    Atom("sys_platform", "==", "linux"),
    Atom("python_version", "==", "3.11"),
)
MINIMAL_SHORT_VERSION = Case(
    case_id="minimal-short-version",
    expression=(
        'python_version == "3.11" and python_full_version >= "3.11.4" '
        'and sys_platform == "linux"'
    ),
    branches=(_branch("reachable", MINIMAL_SHORT_ATOMS),),
    minor="3.11",
    next_minor="3.12",
    threshold="3.11.4",
    platform="linux",
    tags=("minimal", "short-version"),
)


MINIMAL_TWO_BRANCHES = Case(
    case_id="minimal-two-branches",
    expression=(
        '(python_version == "3.10" and python_full_version >= "3.11.0" '
        'and sys_platform == "win32" and python_version <= "3.11") or '
        '(python_full_version >= "3.11.4" and sys_platform == "linux" '
        'and python_version <= "3.11" and python_full_version < "3.12.0")'
    ),
    branches=(
        _branch(
            "unreachable",
            (
                Atom("python_version", "==", "3.10"),
                Atom("python_full_version", ">=", "3.11.0"),
                Atom("sys_platform", "==", "win32"),
                Atom("python_version", "<=", "3.11"),
            ),
        ),
        _branch(
            "reachable",
            (
                Atom("python_full_version", ">=", "3.11.4"),
                Atom("sys_platform", "==", "linux"),
                Atom("python_version", "<=", "3.11"),
                Atom("python_full_version", "<", "3.12.0"),
            ),
        ),
    ),
    minor="3.11",
    next_minor="3.12",
    threshold="3.11.4",
    platform="linux",
    tags=("minimal", "two-branch"),
)


@pytest.mark.parametrize("case", CASES, ids=[case.case_id for case in CASES])
def test_simplified_marker_matches_independent_oracle(case: Case) -> None:
    report = check_case(case)
    if report is not None:
        pytest.fail(report, pytrace=False)

    parsed = parse_marker(case.expression)
    assert not parsed.is_any()
    assert not parsed.is_empty()


@pytest.mark.parametrize("case", CASES, ids=[case.case_id for case in CASES])
def test_generated_case_has_intended_reachability(case: Case) -> None:
    reachable = case.origin_branch
    assert reachable is not None
    unreachable = next(
        branch for branch in case.branches if branch.label == "unreachable"
    )

    assert len(case.branches) == 2
    for target in TARGETS:
        assert not branch_truth(unreachable, target)

    hits = [target for target in TARGETS if branch_truth(reachable, target)]
    assert hits
    assert all(target.platform == case.platform for target in hits)
    assert all(target.minor == case.minor for target in hits)
    assert all(Version(target.full) >= Version(case.threshold) for target in hits)
    assert all(Version(target.full) < Version(case.next_minor) for target in hits)

    at_floor = Target(case.minor, case.threshold, case.platform)
    assert branch_truth(reachable, at_floor)
    below_floor = Target(case.minor, _previous_patch(case.threshold), case.platform)
    assert not branch_truth(reachable, below_floor)
    other_platform = next(
        platform for platform in PLATFORMS if platform != case.platform
    )
    assert not branch_truth(
        reachable, Target(case.minor, case.threshold, other_platform)
    )


def test_generator_covers_boundaries_reversal_and_reordering() -> None:
    tags = {tag for case in CASES for tag in case.tags}
    assert {"reversed", "canonical", "reordered", "reachable-first"} <= tags
    assert set(STYLES) <= tags
    assert set(RECIPES) <= tags
    assert {case.case_id for case in CASES} == {
        f"{minor}-{platform}-{style}-v{variant}"
        for minor, _, _ in FAMILIES
        for platform in PLATFORMS
        for style in STYLES
        for variant in (0, 1)
    }


def test_fixed_seed_reproduces_case_inventory() -> None:
    rebuilt = build_cases(SEED)
    assert [(case.case_id, case.expression) for case in rebuilt] == [
        (case.case_id, case.expression) for case in CASES
    ]
    case = reproduce_case("3.11-linux-eq-v0")
    assert case.expression == reproduce_case(case.case_id).expression


def test_write_back_expression_is_stable() -> None:
    for case in CASES:
        parsed = parse_marker(case.expression)
        written = str(parsed)
        assert str(parse_marker(written)) == written, (case.case_id, written)


def test_minimal_short_version_case_keeps_patch_floor() -> None:
    case = MINIMAL_SHORT_VERSION
    assert check_case(case) is None

    parsed = parse_marker(case.expression)
    written = str(parsed)
    reparsed = parse_marker(written)
    for full, expected in (
        ("3.11.3", False),
        ("3.11.4", True),
        ("3.11.5", True),
        ("3.12.0", False),
    ):
        environment = {
            "python_version": "3.11",
            "python_full_version": full,
            "sys_platform": "linux",
        }
        assert parsed.evaluate(environment) is expected
        assert reparsed.evaluate(environment) is expected
    # The patch floor must survive the write-back, not become "all 3.11".
    assert "3.11.4" in written


def test_minimal_two_branch_case_elides_unreachable_branch() -> None:
    case = MINIMAL_TWO_BRANCHES
    assert check_case(case) is None

    parsed = parse_marker(case.expression)
    reparsed = parse_marker(str(parsed))
    for target in TARGETS:
        expected = (
            target.minor == "3.11"
            and target.full >= "3.11.4"
            and target.platform == "linux"
        )
        assert parsed.evaluate(target.environment) is expected
        assert reparsed.evaluate(target.environment) is expected

    # The impossible 3.10/win32 branch must not resurface after write-back.
    unreachable = Target("3.10", "3.10.13", "win32")
    assert not reparsed.evaluate(unreachable.environment)


def test_failure_report_names_target_and_original_branch() -> None:
    """If the patch floor is widened to every patch of the minor line, the
    report must name the affected target and the original branch."""
    widened = 'python_version == "3.11" and sys_platform == "linux"'
    report = check_case(MINIMAL_SHORT_VERSION, written_override=widened)
    assert report is not None
    assert "target=python_version=3.11 python_full_version=3.11.3" in report
    assert "sys_platform=linux" in report
    assert "expected=False" in report
    assert "actual=True" in report
    assert "origin_branch=[reachable]" in report
    assert 'python_full_version >= "3.11.4"' in report
    assert "diagnosis=" in report
