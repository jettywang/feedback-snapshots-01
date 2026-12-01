"""Fixed-seed generated regression for patch-coverage calculation.

背景
----
版本判断库（``packaging.specifiers`` 的真实版本检查与
``packaging.ranges`` 的范围计算）即将升级。本模块用一个**固定种子**的
小规模生成语料，对“已批准版本名册”上的范围覆盖计算做可重复回归，重点
覆盖同一条约束在不同表述（空白、算子展开、合取顺序、兼容发布展开）下
的覆盖空隙，以及 PEP 440 预发行边界。

三条互相独立的对照通道
----------------------
1. ``oracle``：本文件内独立构造的结构化 PEP 440 求值器，只消费生成器的
   结构化版本/AST，不调用 ``packaging`` 的匹配逻辑；
2. ``version_check``：真实 ``packaging.specifiers.SpecifierSet`` 的
   逐版本 ``contains`` 与批量 ``filter``；
3. ``range_engine``：真实 ``packaging.ranges.VersionRange``
   （由 ``SpecifierSet.to_range()`` 得到）的 ``contains``/``filter``。

所有输入版本与值域表达式都来自合法模板，并在测试中再次用
``packaging.version.Version`` / ``SpecifierSet`` 校验可解析。

最小可复跑位置
--------------
在仓库根目录（使用仓库自带 ``.venv``）：

    .venv/bin/python -m pytest -q -o addopts= tests/test_patch_coverage_regression.py
    .venv/bin/python tests/test_patch_coverage_regression.py

变异演示：临时让“替身”忽略 PEP 440 预发行缓冲这一项边界例外，回归会
以非零退出并指出被误判的已批准版本（例如 ``1.5.0a1``）：

    .venv/bin/python tests/test_patch_coverage_regression.py --mutate prerelease-boundary
    PATCH_COVERAGE_MUTATE=prerelease-boundary \
        .venv/bin/python -m pytest -q -o addopts= tests/test_patch_coverage_regression.py

固定种子为 :data:`REGRESSION_SEED`（= 58239，对应本任务 uid）。
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

# Allow ``python tests/test_patch_coverage_regression.py`` to import the
# checkout's src/ tree even when packaging is not installed editable.
_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

import pytest  # noqa: E402
from packaging.specifiers import SpecifierSet  # noqa: E402
from packaging.version import Version  # noqa: E402

REGRESSION_SEED = 58239
MUTATE_ENV_VAR = "PATCH_COVERAGE_MUTATE"
MUTATION_KIND = "prerelease-boundary"
EXPECTED_MANIFEST_DIGEST = "99c48e60a79576d7"

_PRE_TAG_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2, "c": 2, "pre": 2, "preview": 2}
_RANK_TO_TAG = {0: "a", 1: "b", 2: "rc"}


# ---------------------------------------------------------------------------
# Independent structured model + oracle (channel 1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovedVersion:
    """A legal approved version represented as structured PEP 440 fields.

    The generator owns these fields and renders the canonical string itself;
    the oracle never parses a ``packaging.version.Version`` back into a model.
    """

    text: str
    epoch: int
    release: tuple[int, ...]
    pre: tuple[int, int] | None = None  # (pre-tag rank, pre number)
    dev: int | None = None
    post: int | None = None

    @property
    def is_prerelease(self) -> bool:
        # packaging's Version.is_prerelease treats dev releases as non-final.
        return self.pre is not None or self.dev is not None

    def trimmed_release(self) -> tuple[int, ...]:
        release = list(self.release)
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        return tuple(release)

    def order_key(self) -> tuple[Any, ...]:
        """Independent PEP 440 ordering key for the generated suffix subset."""
        release_key = self.trimmed_release()
        if self.pre is None and self.post is None and self.dev is None:
            suffix: tuple[int, ...] = (3, 0, 0, 0, 1, 0)
        elif self.pre is None and self.post is None and self.dev is not None:
            # Dev-only releases sort before every alpha/beta/rc of the line.
            suffix = (-1, 0, 0, 0, 0, self.dev)
        else:
            pre_rank, pre_number = self.pre if self.pre is not None else (3, 0)
            suffix = (
                pre_rank,
                pre_number,
                1 if self.post is not None else 0,
                self.post if self.post is not None else 0,
                0 if self.dev is not None else 1,
                self.dev if self.dev is not None else 0,
            )
        return (self.epoch, release_key, suffix)


def approved_version(
    release: Sequence[int],
    *,
    pre: tuple[str, int] | None = None,
    dev: int | None = None,
    post: int | None = None,
    epoch: int = 0,
) -> ApprovedVersion:
    """Build a structured approved version and render its legal string."""
    pre_field = (_PRE_TAG_RANK[pre[0]], pre[1]) if pre is not None else None
    text = f"{epoch}!" if epoch else ""
    text += ".".join(str(component) for component in release)
    if pre_field is not None:
        text += f"{_RANK_TO_TAG[pre_field[0]]}{pre_field[1]}"
    if post is not None:
        text += f".post{post}"
    if dev is not None:
        text += f".dev{dev}"
    return ApprovedVersion(
        text=text,
        epoch=epoch,
        release=tuple(release),
        pre=pre_field,
        dev=dev,
        post=post,
    )


@dataclass(frozen=True)
class Atom:
    """One generated range atom: ``op`` + structured bound."""

    op: str
    bound: ApprovedVersion
    wildcard: bool = False

    def render(self) -> str:
        if self.wildcard:
            prefix = ".".join(str(component) for component in self.bound.release)
            return f"=={prefix}.*"
        return f"{self.op}{self.bound.text}"

    @property
    def mentions_prerelease(self) -> bool:
        return self.bound.pre is not None or self.bound.dev is not None


@dataclass(frozen=True)
class Rendering:
    """One wording of a range expression with its independent AST."""

    text: str
    atoms: tuple[Atom, ...]
    group: str
    kind: str  # base | whitespace | expansion | duplicate | reordered | curated

    @property
    def has_explicit_prerelease_condition(self) -> bool:
        return any(atom.mentions_prerelease for atom in self.atoms)


def atom_matches(atom: Atom, target: ApprovedVersion) -> bool:
    """Independent predicate for one atom over a structured version.

    The boundary rules below mirror the PEP 440 specifier semantics that the
    real engine implements (strict ``<V`` on a final release excludes the
    whole ``V`` family including its prereleases; strict ``>V`` excludes the
    V/post family; wildcard and ``~=`` use release-prefix families).
    """
    target_key = target.order_key()
    bound_key = atom.bound.order_key()
    target_line = (target_key[0], target_key[1])
    bound_line = (bound_key[0], bound_key[1])

    if atom.wildcard:
        prefix = atom.bound.release
        trimmed = target_key[1]
        return (
            target_key[0] == bound_key[0]
            and len(trimmed) >= len(prefix)
            and trimmed[: len(prefix)] == prefix
        )

    if atom.op == ">=":
        return target_key >= bound_key
    if atom.op == "<=":
        return target_key <= bound_key
    if atom.op == "==":
        return target_key == bound_key
    if atom.op == "!=":
        return target_key != bound_key

    if atom.op == ">":
        if target_line != bound_line:
            return target_key > bound_key
        # A stable final bound's own release line is excluded wholesale
        # (the engine's AFTER_POSTS lower boundary).
        return False

    if atom.op == "<":
        if atom.bound.pre is not None or atom.bound.dev is not None:
            return target_key < bound_key
        # ``<V`` for a final V is encoded as ``<V.dev0``: nothing in V's
        # release line (dev/alpha/beta/rc/final/post) is below that anchor.
        return target_line < bound_line

    if atom.op == "~=":
        # ~=A.B[.C]  <=>  >=A.B[.C]  AND  ==A.(all components but last).*
        lower_ok = target_key >= bound_key
        prefix = atom.bound.release[:-1]
        trimmed = target_key[1]
        prefix_ok = (
            target_key[0] == bound_key[0]
            and len(trimmed) >= len(prefix)
            and trimmed[: len(prefix)] == prefix
        )
        return lower_ok and prefix_ok

    raise ValueError(f"unsupported generated operator: {atom.op!r}")


def oracle_cover(
    atoms: Sequence[Atom],
    roster: Sequence[ApprovedVersion],
    policy: str,
) -> set[str]:
    """Compute the covered approved-version set with the independent oracle.

    ``policy``:
    - ``allow``: every structurally matching version (prereleases included);
    - ``deny``: matching final releases only (prereleases/dev dropped);
    - ``pep440``: corpus-default coverage — matching finals are emitted;
      matching prereleases are buffered and only returned when the matching
      stream contains no final at all (the PEP 440 boundary exception).
    """
    matches = [version for version in roster if all(atom_matches(atom, version) for atom in atoms)]
    if policy == "allow":
        return {version.text for version in matches}
    if policy == "deny":
        return {version.text for version in matches if not version.is_prerelease}
    if policy == "pep440":
        finals = [version for version in matches if not version.is_prerelease]
        if finals:
            return {version.text for version in finals}
        return {version.text for version in matches}
    raise ValueError(f"unknown coverage policy: {policy!r}")


# ---------------------------------------------------------------------------
# Fixed-seed small-scale generation
# ---------------------------------------------------------------------------

# Hand-pinned approved boundary versions (legal PEP 440), including the exact
# prerelease anchor that the mutation demonstration names.
PINNED_ROSTER: tuple[ApprovedVersion, ...] = (
    approved_version((1, 2, 0)),
    approved_version((1, 2, 1)),
    approved_version((1, 3, 0)),
    approved_version((1, 3, 1)),
    approved_version((1, 3, 2)),
    approved_version((1, 4, 0)),
    approved_version((1, 4, 1)),
    approved_version((1, 4, 2)),
    approved_version((1, 5, 0), pre=("a", 1)),   # 1.5.0a1  <-- mutation anchor
    approved_version((1, 5, 0), pre=("b", 1)),   # 1.5.0b1
    approved_version((1, 5, 0), pre=("rc", 1)),   # 1.5.0rc1
    approved_version((1, 5, 0)),
    approved_version((1, 5, 1)),
    approved_version((1, 6, 0), dev=1),           # 1.6.0.dev1
    approved_version((2, 0, 0)),
)

# Focused legal example for "an explicit prerelease condition changes the
# result": the approved prerelease candidate 1.5.0a1.
PRE_DEMO_ROSTER: tuple[ApprovedVersion, ...] = (
    approved_version((1, 4, 0)),
    approved_version((1, 5, 0), pre=("a", 1)),
    approved_version((1, 5, 0)),
)
PRE_DEMO_BASE = Rendering(
    text=">=1.4",
    atoms=(Atom(">=", approved_version((1, 4))),),
    group="curated-pre-default",
    kind="curated",
)
PRE_DEMO_EXPLICIT = Rendering(
    text=">=1.4a1",
    atoms=(Atom(">=", approved_version((1, 4), pre=("a", 1))),),
    group="curated-pre-explicit",
    kind="curated",
)

STABLE_BOUND_POOL: tuple[ApprovedVersion, ...] = (
    approved_version((0, 9)),
    approved_version((1, 0)),
    approved_version((1, 2)),
    approved_version((1, 2, 0)),
    approved_version((1, 4)),
    approved_version((1, 4, 0)),
    approved_version((1, 4, 1)),
    approved_version((1, 5)),
    approved_version((1, 5, 0)),
    approved_version((2, 0)),
    approved_version((2, 0, 0)),
)
WILDCARD_PREFIX_POOL: tuple[ApprovedVersion, ...] = (
    approved_version((1,)),
    approved_version((1, 2)),
    approved_version((1, 4)),
    approved_version((2,)),
)
COMPATIBLE_POOL: tuple[ApprovedVersion, ...] = (
    approved_version((1, 2)),
    approved_version((1, 2, 1)),
    approved_version((1, 4)),
    approved_version((1, 4, 0)),
    approved_version((1, 4, 2)),
)
LOWER_POOL = (
    approved_version((1, 0)),
    approved_version((1, 2)),
    approved_version((1, 4)),
    approved_version((1, 4, 0)),
)
UPPER_POOL = (
    approved_version((1, 3)),
    approved_version((1, 5)),
    approved_version((1, 5, 0)),
    approved_version((2, 0)),
)


def generate_roster(seed: int) -> tuple[ApprovedVersion, ...]:
    """Deterministically expand the pinned approved roster with seeded legal versions."""
    rng = random.Random(seed)
    roster = list(PINNED_ROSTER)
    seen = {version.text for version in roster}
    target_extra = 18
    while len(roster) < len(PINNED_ROSTER) + target_extra:
        major = rng.choice((0, 1, 1, 2, 3))
        minor = rng.randrange(0, 4)
        patch = rng.randrange(0, 3)
        kind = rng.choices(("stable", "pre", "dev", "post"), weights=(5, 3, 2, 1))[0]
        if kind == "stable":
            candidate = approved_version((major, minor, patch))
        elif kind == "pre":
            tag = ("a", "b", "rc")[rng.randrange(3)]
            candidate = approved_version((major, minor, patch), pre=(tag, rng.randrange(1, 4)))
        elif kind == "dev":
            candidate = approved_version((major, minor, patch), dev=rng.randrange(1, 3))
        else:
            candidate = approved_version((major, minor, patch), post=rng.randrange(1, 3))
        if candidate.text in seen:
            continue
        seen.add(candidate.text)
        roster.append(candidate)
    return tuple(roster)


def _whitespace_rendering(base: Rendering, rng: random.Random) -> Rendering:
    separator = rng.choice((",", ", ", " , ", "  ,  "))
    pieces = []
    for atom in base.atoms:
        pad_before = rng.choice(("", " ", "  "))
        pad_after = rng.choice(("", " ", "  "))
        pieces.append(f"{pad_before}{atom.render()}{pad_after}")
    text = separator.join(pieces)
    return Rendering(text=text, atoms=base.atoms, group=base.group, kind="whitespace")


def _equivalence_rewrite(base: Rendering, rng: random.Random) -> Rendering | None:
    """Build one semantics-preserving wording rewrite of a generated base."""
    for index, atom in enumerate(base.atoms):
        if atom.op == "~=":
            prefix_version = approved_version(tuple(atom.bound.release[:-1]))
            expanded = list(base.atoms)
            expanded[index] = Atom(">=", atom.bound)
            expanded.insert(index + 1, Atom("==", prefix_version, wildcard=True))
            return Rendering(
                text=",".join(item.render() for item in expanded),
                atoms=tuple(expanded),
                group=base.group,
                kind="expansion",
            )
    if len(base.atoms) > 1 and rng.random() < 0.5:
        reordered = tuple(reversed(base.atoms))
        return Rendering(
            text=",".join(atom.render() for atom in reordered),
            atoms=reordered,
            group=base.group,
            kind="reordered",
        )
    duplicate = base.atoms[0]
    doubled = base.atoms + (duplicate,)
    return Rendering(
        text=",".join(atom.render() for atom in doubled),
        atoms=doubled,
        group=base.group,
        kind="duplicate",
    )


def generate_renderings(seed: int) -> tuple[Rendering, ...]:
    """Generate the fixed small set of legal range expressions + rewrites."""
    expr_rng = random.Random(seed + 1)
    rewrite_rng = random.Random(seed + 2)
    renderings: list[Rendering] = [PRE_DEMO_BASE, PRE_DEMO_EXPLICIT]

    for index in range(14):
        group = f"gen-{index:02d}"
        shape = expr_rng.randrange(5)
        if shape == 0:
            atom = Atom(expr_rng.choice((">=", ">", "<=", "<", "==", "!=")),
                        expr_rng.choice(STABLE_BOUND_POOL))
            atoms = (atom,)
        elif shape == 1:
            atoms = (Atom("==", expr_rng.choice(WILDCARD_PREFIX_POOL), wildcard=True),)
        elif shape == 2:
            atoms = (Atom("~=", expr_rng.choice(COMPATIBLE_POOL)),)
        elif shape == 3:
            atoms = (
                Atom(expr_rng.choice((">=", ">")), expr_rng.choice(LOWER_POOL)),
                Atom(expr_rng.choice(("<", "<=")), expr_rng.choice(UPPER_POOL)),
            )
        else:
            lower = Atom(">=", expr_rng.choice((approved_version((1, 2)), approved_version((1, 4)))))
            if expr_rng.random() < 0.5:
                second = Atom("==", expr_rng.choice(WILDCARD_PREFIX_POOL), wildcard=True)
            else:
                second = Atom(expr_rng.choice(("==", "!=")), expr_rng.choice(STABLE_BOUND_POOL))
            atoms = (lower, second)

        base = Rendering(
            text=",".join(atom.render() for atom in atoms),
            atoms=atoms,
            group=group,
            kind="base",
        )
        renderings.append(base)
        renderings.append(_whitespace_rendering(base, rewrite_rng))
        rewrite = _equivalence_rewrite(base, rewrite_rng)
        if rewrite is not None:
            renderings.append(rewrite)
    return tuple(renderings)


@dataclass(frozen=True)
class RegressionSuite:
    seed: int
    roster: tuple[ApprovedVersion, ...]
    renderings: tuple[Rendering, ...]

    @property
    def roster_strings(self) -> tuple[str, ...]:
        return tuple(version.text for version in self.roster)


def build_suite(seed: int = REGRESSION_SEED) -> RegressionSuite:
    return RegressionSuite(seed=seed, roster=generate_roster(seed), renderings=generate_renderings(seed))


SUITE = build_suite()
ROSTER = SUITE.roster
ROSTER_STRINGS = SUITE.roster_strings
ALL_RENDERINGS = SUITE.renderings


# ---------------------------------------------------------------------------
# Comparison diagnostics and the boundary-ignoring stub double
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Mismatch:
    rendering: str
    group: str
    lane: str
    version: str | None
    expected: str
    actual: str
    note: str = ""


def _set_diff_mismatches(
    rendering: Rendering,
    lane: str,
    expected: set[str],
    actual: set[str],
    *,
    expected_label: str,
    actual_label: str,
) -> list[Mismatch]:
    diffs: list[Mismatch] = []
    for version in sorted(expected - actual):
        diffs.append(Mismatch(rendering.text, rendering.group, lane, version,
                              expected_label, actual_label, "version expected covered"))
    for version in sorted(actual - expected):
        diffs.append(Mismatch(rendering.text, rendering.group, lane, version,
                              expected_label, actual_label, "version unexpectedly covered"))
    return diffs


def collect_matrix_mismatches(suite: RegressionSuite = SUITE) -> list[Mismatch]:
    """Cross-check oracle vs real SpecifierSet and VersionRange on every case."""
    diffs: list[Mismatch] = []
    roster = suite.roster
    roster_strings = suite.roster_strings

    for rendering in suite.renderings:
        spec_set = SpecifierSet(rendering.text)
        version_range = spec_set.to_range()

        # Explicit policies: pure per-version boundary semantics, all lanes.
        for policy, policy_value in (("allow", True), ("deny", False)):
            expected_set = oracle_cover(rendering.atoms, roster, policy)
            spec_set_cover = set(spec_set.filter(list(roster_strings), prereleases=policy_value))
            range_cover = set(version_range.filter(list(roster_strings), prereleases=policy_value))
            diffs.extend(_set_diff_mismatches(
                rendering, f"SpecifierSet.filter[{policy}]", expected_set, spec_set_cover,
                expected_label=f"oracle:{policy}", actual_label="SpecifierSet.filter"))
            diffs.extend(_set_diff_mismatches(
                rendering, f"VersionRange.filter[{policy}]", expected_set, range_cover,
                expected_label=f"oracle:{policy}", actual_label="VersionRange.filter"))

            for version in roster:
                predicate = all(atom_matches(atom, version) for atom in rendering.atoms)
                expected_item = predicate if policy == "allow" else (predicate and not version.is_prerelease)
                spec_item = spec_set.contains(version.text, prereleases=policy_value)
                range_item = version_range.contains(version.text, prereleases=policy_value)
                if spec_item != expected_item:
                    diffs.append(Mismatch(
                        rendering.text, rendering.group, f"SpecifierSet.contains[{policy}]",
                        version.text, str(expected_item), str(spec_item)))
                if range_item != expected_item:
                    diffs.append(Mismatch(
                        rendering.text, rendering.group, f"VersionRange.contains[{policy}]",
                        version.text, str(expected_item), str(range_item)))

        # Default corpus coverage: the PEP 440 buffer contract. Expressions
        # that explicitly name a prerelease bound autodetect the opt-in region
        # and are exercised by the dedicated curated example instead.
        if not rendering.has_explicit_prerelease_condition:
            expected_default = oracle_cover(rendering.atoms, roster, "pep440")
            spec_default = set(spec_set.filter(list(roster_strings)))
            range_default = set(version_range.filter(list(roster_strings)))
            diffs.extend(_set_diff_mismatches(
                rendering, "SpecifierSet.filter[default-pep440]", expected_default, spec_default,
                expected_label="oracle:pep440", actual_label="SpecifierSet.filter(default)"))
            diffs.extend(_set_diff_mismatches(
                rendering, "VersionRange.filter[default-pep440]", expected_default, range_default,
                expected_label="oracle:pep440", actual_label="VersionRange.filter(default)"))

            # Single-item default checks answer pure bounds membership
            # (packaging 26.0+ "a single version has no alternatives" rule).
            for version in roster:
                predicate = all(atom_matches(atom, version) for atom in rendering.atoms)
                if spec_set.contains(version.text) != predicate:
                    diffs.append(Mismatch(
                        rendering.text, rendering.group, "SpecifierSet.contains[default]",
                        version.text, str(predicate), str(spec_set.contains(version.text))))
                if version_range.contains(version.text) != predicate:
                    diffs.append(Mismatch(
                        rendering.text, rendering.group, "VersionRange.contains[default]",
                        version.text, str(predicate), str(version_range.contains(version.text))))

    return diffs


def collect_rewrite_drift(suite: RegressionSuite = SUITE) -> list[Mismatch]:
    """Assert equivalent wordings keep the covered approved-version set stable."""
    diffs: list[Mismatch] = []
    groups: dict[str, list[Rendering]] = {}
    for rendering in suite.renderings:
        if rendering.kind == "curated":
            continue
        groups.setdefault(rendering.group, []).append(rendering)

    for group, renderings in sorted(groups.items()):
        if len(renderings) < 2:
            continue
        reference = renderings[0]
        reference_lanes: dict[str, set[str]] = {}
        for lane, kwargs in (("allow", {"prereleases": True}),
                             ("deny", {"prereleases": False}),
                             ("default", {})):
            reference_lanes[lane] = set(
                SpecifierSet(reference.text).filter(list(suite.roster_strings), **kwargs)
            )
        for rendering in renderings[1:]:
            for lane, kwargs in (("allow", {"prereleases": True}),
                                 ("deny", {"prereleases": False}),
                                 ("default", {})):
                actual = set(SpecifierSet(rendering.text).filter(list(suite.roster_strings), **kwargs))
                diffs.extend(_set_diff_mismatches(
                    rendering, f"rewrite-drift:{group}:{lane}",
                    reference_lanes[lane], actual,
                    expected_label=f"equivalent wording {reference.text!r}",
                    actual_label=f"rewrite {rendering.text!r}"))
            oracle_reference = {
                policy: oracle_cover(reference.atoms, suite.roster, policy)
                for policy in ("allow", "deny", "pep440")
            }
            for policy in ("allow", "deny", "pep440"):
                actual_oracle = oracle_cover(rendering.atoms, suite.roster, policy)
                diffs.extend(_set_diff_mismatches(
                    rendering, f"oracle-rewrite-drift:{group}:{policy}",
                    oracle_reference[policy], actual_oracle,
                    expected_label=f"oracle {reference.text!r}",
                    actual_label=f"oracle {rendering.text!r}"))
    return diffs


class PrereleaseBoundaryIgnoringStub:
    """Test double (替身) for a candidate upgraded version library.

    It keeps the independent structured predicate but computes roster
    coverage as unconditional per-version bounds (``policy='allow'``), so it
    ignores exactly one boundary exception: the PEP 440 prerelease buffer
    that withholds buffered prereleases when approved final versions also
    satisfy the range.
    """

    label = "boundary-ignoring-stub[pep440-prerelease-buffer-dropped]"

    def cover(self, rendering: Rendering, roster: Sequence[ApprovedVersion]) -> set[str]:
        return oracle_cover(rendering.atoms, roster, "allow")


def collect_stub_mismatches(
    renderings: Sequence[Rendering],
    roster: Sequence[ApprovedVersion],
) -> list[Mismatch]:
    """Run the boundary-ignoring double and report approved versions it misjudges."""
    stub = PrereleaseBoundaryIgnoringStub()
    diffs: list[Mismatch] = []
    for rendering in renderings:
        if rendering.has_explicit_prerelease_condition:
            # An explicit prerelease condition legitimately opts into pre
            # admission; the stub is only supposed to drop the corpus buffer.
            continue
        expected = oracle_cover(rendering.atoms, roster, "pep440")
        actual = stub.cover(rendering, roster)
        for version in sorted(actual - expected):
            diffs.append(Mismatch(
                rendering.text, rendering.group, stub.label, version,
                "excluded: PEP440 prerelease buffer (a final release is covered)",
                "covered: stub evaluated raw bounds and ignored the boundary exception",
            ))
        for version in sorted(expected - actual):
            diffs.append(Mismatch(
                rendering.text, rendering.group, stub.label, version,
                "covered by regression contract", "not covered by stub",
            ))
    return diffs


def format_mismatch_report(diffs: Sequence[Mismatch], title: str) -> str:
    lines = [title, "=" * len(title)]
    if not diffs:
        lines.append("(no mismatches)")
        return "\n".join(lines)
    named = sorted({diff.version for diff in diffs if diff.version})
    lines.append(f"misjudged approved version(s): {', '.join(named)}")
    for diff in diffs:
        lines.append(
            f"- [{diff.lane}] range {diff.rendering!r} "
            f"approved_version={diff.version!r}\n"
            f"    expected: {diff.expected}\n"
            f"    actual  : {diff.actual}"
        )
    return "\n".join(lines)


def format_prerelease_example() -> str:
    base_default = set(SpecifierSet(PRE_DEMO_BASE.text).filter([v.text for v in PRE_DEMO_ROSTER]))
    explicit_default = set(
        SpecifierSet(PRE_DEMO_EXPLICIT.text).filter([v.text for v in PRE_DEMO_ROSTER])
    )
    forced_pre = set(
        SpecifierSet(PRE_DEMO_BASE.text).filter(
            [v.text for v in PRE_DEMO_ROSTER], prereleases=True
        )
    )
    lines = [
        "Explicit prerelease condition changes patch coverage (legal example):",
        f"  approved roster        : {[v.text for v in PRE_DEMO_ROSTER]}",
        f"  range A (no pre word)  : {PRE_DEMO_BASE.text!r}",
        f"    default corpus cover  : {sorted(base_default)}",
        f"  range B (explicit pre) : {PRE_DEMO_EXPLICIT.text!r}",
        f"    default corpus cover  : {sorted(explicit_default)}",
        f"  range A + prereleases=True policy: {sorted(forced_pre)}",
        f"  changed approved version: {sorted(explicit_default - base_default)}",
    ]
    return "\n".join(lines)


def manifest_digest(suite: RegressionSuite = SUITE) -> str:
    manifest = {
        "seed": suite.seed,
        "roster": suite.roster_strings,
        "renderings": [
            {"group": item.group, "kind": item.kind, "text": item.text,
             "atoms": [atom.render() for atom in item.atoms]}
            for item in suite.renderings
        ],
    }
    blob = json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Standalone entry point (the minimal rerunnable location's CLI)
# ---------------------------------------------------------------------------


def run_normal() -> int:
    print(f"patch-coverage generated regression  seed={REGRESSION_SEED}")
    print(f"roster={len(ROSTER)} approved versions, renderings={len(ALL_RENDERINGS)}")
    print(f"manifest sha256 prefix={manifest_digest()}")
    print()
    print(format_prerelease_example())
    print()
    matrix_diffs = collect_matrix_mismatches()
    drift_diffs = collect_rewrite_drift()
    if matrix_diffs:
        print(format_mismatch_report(matrix_diffs[:50], "CROSS-CHECK MISMATCHES (oracle vs real lanes)"))
        print(f"... {len(matrix_diffs)} total mismatch(es)")
        return 1
    if drift_diffs:
        print(format_mismatch_report(drift_diffs[:50], "EQUIVALENT-REWRITE DRIFT"))
        print(f"... {len(drift_diffs)} total drift(s)")
        return 1
    print("OK: independent oracle == SpecifierSet version checks == VersionRange computation")
    print("OK: every equivalent rewrite keeps the covered approved-version set stable")
    print()
    print("mutation demo: .venv/bin/python tests/test_patch_coverage_regression.py --mutate prerelease-boundary")
    return 0


def run_mutation(kind: str) -> int:
    if kind != MUTATION_KIND:
        print(f"unknown mutation kind {kind!r}; supported: {MUTATION_KIND!r}")
        return 2
    demo_diffs = collect_stub_mismatches([PRE_DEMO_BASE], PRE_DEMO_ROSTER)
    full_diffs = collect_stub_mismatches(ALL_RENDERINGS, ROSTER)

    print(format_mismatch_report(
        demo_diffs,
        "MUTATION DEMO: the double ignores the PEP 440 prerelease buffer exception",
    ))
    print()
    unique_versions = sorted({diff.version for diff in full_diffs if diff.version})
    print(
        f"Full fixed-seed corpus: {len(full_diffs)} misjudgment(s) across "
        f"{len(unique_versions)} approved version(s):"
    )
    print("  " + ", ".join(unique_versions))
    print()
    print(format_mismatch_report(full_diffs[:12], "First full-corpus findings (detail truncated)"))

    anchor_caught = any(diff.version == "1.5.0a1" for diff in demo_diffs)
    print()
    if demo_diffs and full_diffs and anchor_caught:
        print("MUTATION DETECTED: the regression names the misjudged approved version '1.5.0a1'.")
        return 1
    print("MUTATION NOT DETECTED: the stub slipped through the regression.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--mutate" in args:
        index = args.index("--mutate")
        kind = args[index + 1] if index + 1 < len(args) else MUTATION_KIND
        return run_mutation(kind)
    return run_normal()


if __name__ == "__main__":
    raise SystemExit(main())


# ---------------------------------------------------------------------------
# pytest regression suite
# ---------------------------------------------------------------------------


def test_fixed_seed_manifest_is_repeatable() -> None:
    rebuilt = build_suite(REGRESSION_SEED)
    assert rebuilt == SUITE
    assert manifest_digest() == EXPECTED_MANIFEST_DIGEST
    assert len(ROSTER) >= 24
    assert len(ALL_RENDERINGS) >= 40


def test_all_generated_inputs_are_legal_and_oracle_order_matches_version() -> None:
    for text in ROSTER_STRINGS:
        Version(text)  # raises InvalidVersion if a generated "legal" version is not
    for rendering in ALL_RENDERINGS:
        SpecifierSet(rendering.text)  # raises InvalidSpecifier if a range is illegal
    oracle_order = [version.text for version in sorted(ROSTER, key=lambda item: item.order_key())]
    real_order = [text for text in sorted(ROSTER_STRINGS, key=Version)]
    assert oracle_order == real_order


def test_independent_oracle_matches_real_version_checks_and_range_computation() -> None:
    if os.environ.get(MUTATE_ENV_VAR) == MUTATION_KIND:
        mutation_diffs = collect_stub_mismatches(ALL_RENDERINGS, ROSTER)
        assert mutation_diffs, "boundary-ignoring stub should produce detectable misjudgments"
        named = sorted({diff.version for diff in mutation_diffs if diff.version})
        summary = (
            f"boundary-ignoring double produced {len(mutation_diffs)} misjudgment(s); "
            f"misjudged approved version(s) include: {', '.join(named[:12])}"
            + (" ..." if len(named) > 12 else "")
        )
        pytest.fail(summary + "\n" + format_mismatch_report(
            mutation_diffs[:20],
            f"env {MUTATE_ENV_VAR}={MUTATION_KIND}: regression caught the boundary-ignoring double",
        ))
    diffs = collect_matrix_mismatches()
    assert not diffs, format_mismatch_report(diffs[:80], "oracle vs SpecifierSet/VersionRange")


def test_equivalent_rewrites_keep_covered_sets_without_drift() -> None:
    diffs = collect_rewrite_drift()
    assert not diffs, format_mismatch_report(diffs[:80], "equivalent-rewrite coverage drift")


def test_explicit_prerelease_condition_changes_the_covered_approved_version() -> None:
    roster_strings = [version.text for version in PRE_DEMO_ROSTER]
    base_cover = set(SpecifierSet(PRE_DEMO_BASE.text).filter(roster_strings))
    explicit_cover = set(SpecifierSet(PRE_DEMO_EXPLICIT.text).filter(roster_strings))
    forced_pre_cover = set(
        SpecifierSet(PRE_DEMO_BASE.text).filter(roster_strings, prereleases=True)
    )

    assert base_cover == {"1.4.0", "1.5.0"}
    assert explicit_cover == {"1.4.0", "1.5.0a1", "1.5.0"}
    # An explicit prerelease condition and an explicit allow-policy agree here.
    assert explicit_cover == forced_pre_cover
    assert explicit_cover - base_cover == {"1.5.0a1"}
    # The independent oracle reproduces both corpus-default contracts.
    assert oracle_cover(PRE_DEMO_BASE.atoms, PRE_DEMO_ROSTER, "pep440") == base_cover
    assert oracle_cover(PRE_DEMO_EXPLICIT.atoms, PRE_DEMO_ROSTER, "allow") == explicit_cover
    print("\n" + format_prerelease_example())


def test_mutation_double_ignoring_prerelease_boundary_is_caught_and_names_version() -> None:
    demo_diffs = collect_stub_mismatches([PRE_DEMO_BASE], PRE_DEMO_ROSTER)
    assert demo_diffs, "the boundary-ignoring stub must disagree on the anchored case"
    misjudged = {diff.version for diff in demo_diffs}
    assert "1.5.0a1" in misjudged, format_mismatch_report(
        demo_diffs, "mutation report must name approved version 1.5.0a1"
    )
    full_diffs = collect_stub_mismatches(ALL_RENDERINGS, ROSTER)
    assert full_diffs, "the seeded generated corpus must also expose the dropped exception"
    report = format_mismatch_report(
        demo_diffs + full_diffs[:30],
        "mutation detection report (stub ignores the PEP 440 prerelease buffer exception)",
    )
    print("\n" + report)

    # The minimal CLI mutation entry point reports the named version and
    # exits non-zero, exactly as a red regression run should.
    assert main(["--mutate", MUTATION_KIND]) == 1


def test_standalone_normal_entry_point_reports_green() -> None:
    assert main([]) == 0
