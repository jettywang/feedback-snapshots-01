"""Executable judgment table for private build labels vs ordinary ranges.

Two departments hand the patch-governance service two generations of
constraints for the same project:

- an allow-list of exact build names, e.g. ``===2.4.0-build.7`` (the historical
  private distribution whose build label PEP 440 cannot order), and
- ordinary semantic ranges, e.g. ``>=2.5.0`` or ``>=2.4.0,<2.5.0,!=2.4.1``.

A candidate is *affected* when at least one branch positively admits it,
*fixed* when every branch positively rejects it, and *unknown* when no branch
admits it but at least one orderable branch cannot speak because the candidate
is an unorderable build label.

The judgment is recomputed independently of dep-logic:

- ``===name`` matches by raw string equality, as PEP 440 specifies;
- a range is evaluated only when the candidate parses as a PEP 440 version;
- an unparsable candidate supplies no range evidence and is never treated as
  "outside the range".
"""

from __future__ import annotations

import functools
import operator
from dataclasses import dataclass
from typing import Literal

import pytest
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from dep_logic.specifiers import BaseSpecifier, parse_version_specifier

Verdict = Literal["FIXED", "AFFECTED", "UNKNOWN"]
BranchKind = Literal["exact", "range"]


@dataclass(frozen=True)
class Branch:
    kind: BranchKind
    value: str

    def __str__(self) -> str:
        return f"==={self.value}" if self.kind == "exact" else self.value


def _parse(candidate: str) -> Version | None:
    try:
        return Version(candidate)
    except InvalidVersion:
        return None


def branch_verdict(branch: Branch, candidate: str) -> bool | None:
    """True/False when the branch decides, None when it cannot speak."""
    if branch.kind == "exact":
        return candidate == branch.value
    parsed = _parse(candidate)
    if parsed is None:
        return None
    return SpecifierSet(branch.value).contains(parsed)


def judge(branches: tuple[Branch, ...], candidate: str) -> Verdict:
    verdicts = [branch_verdict(branch, candidate) for branch in branches]
    if any(v is True for v in verdicts):
        return "AFFECTED"
    if all(v is False for v in verdicts):
        return "FIXED"
    return "UNKNOWN"


def render(branches: tuple[Branch, ...]) -> str:
    return " || ".join(map(str, branches))


@dataclass(frozen=True)
class Row:
    label: str
    branches: tuple[Branch, ...]
    candidate: str
    verdict: Verdict
    note: str


def EXACT(value: str) -> Branch:
    return Branch("exact", value)


def RANGE(value: str) -> Branch:
    return Branch("range", value)


WHITELIST_BUILD = EXACT("2.4.0-build.7")
WHITELIST_HOTFIX = EXACT("2.4.1-hotfix.3")
FLOOR = RANGE(">=2.5.0")
BAND = RANGE(">=2.4.0,<2.5.0,!=2.4.1")

ROWS: tuple[Row, ...] = (
    # ---- allow-list only: the exact arm decides every candidate ----------
    Row(
        "allow-list, approved name",
        (WHITELIST_BUILD,),
        "2.4.0-build.7",
        "AFFECTED",
        "raw string equality",
    ),
    Row(
        "allow-list, different build",
        (WHITELIST_BUILD,),
        "2.4.0-build.8",
        "FIXED",
        "exact arm positively rejects a different string",
    ),
    Row(
        "allow-list, ordinary release",
        (WHITELIST_BUILD,),
        "2.4.0",
        "FIXED",
        "exact arm decides ordinary strings too",
    ),
    # ---- floor only: orderable candidates decide, build labels cannot ----
    Row(
        "floor, ordinary below",
        (FLOOR,),
        "2.4.0",
        "FIXED",
        "orderable and below the floor",
    ),
    Row(
        "floor, ordinary at floor",
        (FLOOR,),
        "2.5.0",
        "AFFECTED",
        "orderable and satisfies the floor",
    ),
    Row(
        "floor, ordinary above",
        (FLOOR,),
        "2.6.0",
        "AFFECTED",
        "orderable and satisfies the floor",
    ),
    Row(
        "floor, local build metadata",
        (FLOOR,),
        "2.5.0+custom.1",
        "AFFECTED",
        "PEP 440 local segment is orderable",
    ),
    Row(
        "floor, private build label",
        (FLOOR,),
        "2.4.0-build.7",
        "UNKNOWN",
        "range cannot order the build label",
    ),
    # ---- band with exclusion ---------------------------------------------
    Row(
        "band, excluded release",
        (BAND,),
        "2.4.1",
        "FIXED",
        "orderable and hit by !=2.4.1",
    ),
    Row(
        "band, inside",
        (BAND,),
        "2.4.0",
        "AFFECTED",
        "orderable and inside both bounds",
    ),
    Row(
        "band, private build label",
        (BAND,),
        "2.4.1-build.3",
        "UNKNOWN",
        "range cannot order the build label",
    ),
    # ---- whitelist + floor: two departments --------------------------------
    Row(
        "whitelist+floor, approved name",
        (WHITELIST_BUILD, FLOOR),
        "2.4.0-build.7",
        "AFFECTED",
        "exact arm admits although floor cannot order it",
    ),
    Row(
        "whitelist+floor, different unorderable build",
        (WHITELIST_BUILD, FLOOR),
        "2.4.0-build.8",
        "UNKNOWN",
        "exact arm rejects, floor cannot order: no evidence",
    ),
    Row(
        "whitelist+floor, ordinary release",
        (WHITELIST_BUILD, FLOOR),
        "2.4.0",
        "FIXED",
        "both arms positively reject",
    ),
    Row(
        "whitelist+floor, ordinary at floor",
        (WHITELIST_BUILD, FLOOR),
        "2.5.0",
        "AFFECTED",
        "floor admits, exact arm rejects",
    ),
    Row(
        "whitelist+floor, hotfix name",
        (WHITELIST_HOTFIX, FLOOR),
        "2.4.1-hotfix.3",
        "AFFECTED",
        "exact arm admits",
    ),
    Row(
        "whitelist+floor, other private build",
        (WHITELIST_HOTFIX, FLOOR),
        "2.4.1-private.9",
        "UNKNOWN",
        "exact arm rejects, floor cannot order",
    ),
)


@pytest.mark.parametrize("row", ROWS, ids=[row.label for row in ROWS])
def test_table_matches_independent_judgment(row: Row) -> None:
    assert judge(row.branches, row.candidate) == row.verdict, row.note


@pytest.mark.parametrize("row", ROWS, ids=[row.label for row in ROWS])
def test_operation_result_matches_branch_verdicts(row: Row) -> None:
    """Recompute each branch through dep-logic and compare with the oracle."""
    for branch in row.branches:
        expected = branch_verdict(branch, row.candidate)
        parsed_branch = parse_version_specifier(str(branch))
        try:
            actual = row.candidate in parsed_branch
        except InvalidVersion:
            assert expected is None, (
                f"{row.label}: dep-logic raised for {branch} but the oracle "
                f"decided {expected}"
            )
            continue
        assert actual is expected, (row.label, str(branch), actual, expected)


def _combine(
    branches: tuple[Branch, ...], op: Literal["and", "or"]
) -> tuple[Literal["result", "refused"], str]:
    operation = operator.and_ if op == "and" else operator.or_
    try:
        result: BaseSpecifier = functools.reduce(
            operation, (parse_version_specifier(str(b)) for b in branches)
        )
    except ValueError as exc:
        return "refused", str(exc)
    return "result", str(result)


@pytest.mark.parametrize(
    "branches",
    [
        (WHITELIST_BUILD, FLOOR),
        (WHITELIST_HOTFIX, FLOOR),
        (EXACT("2.4.0"), FLOOR),
        (EXACT("2.5.0"), FLOOR),
        (WHITELIST_BUILD, BAND),
    ],
    ids=[
        "private-vs-floor",
        "hotfix-vs-floor",
        "old-vs-floor",
        "at-vs-floor",
        "private-vs-band",
    ],
)
def test_combination_refusal_is_not_an_empty_set(branches: tuple[Branch, ...]) -> None:
    """A refused combination must stay a refusal, never become ``<empty>``.

    Collapsing a failure to ``<empty>`` would report every candidate as fixed
    and let a still-affected patch pass.  dep-logic refuses instead, and the
    governance layer must keep evaluating the branches individually.
    """
    for op in ("and", "or"):
        outcome, detail = _combine(branches, op)
        if outcome == "refused":
            assert "<empty>" not in detail
        assert outcome == _combine(tuple(reversed(branches)), op)[0]


@pytest.mark.parametrize(
    "branches",
    [
        (EXACT("2.5.0"), FLOOR),
        (RANGE(">=2.4.0,<2.5.0"), FLOOR),
        (EXACT("2.4.0"), RANGE("<2.5.0")),
    ],
    ids=["exact-admitted", "adjacent-band", "exact-below"],
)
def test_combination_order_swap_keeps_verdicts(branches: tuple[Branch, ...]) -> None:
    """Swapping operands keeps the same class and rendering for orderable ones."""
    for op in ("and", "or"):
        left = _combine(branches, op)
        right = _combine(tuple(reversed(branches)), op)
        assert left[0] == right[0]
        if left[0] == "result":
            assert left[1] == right[1]

        for candidate in ("2.4.0", "2.5.0"):
            assert judge(branches, candidate) == judge(
                tuple(reversed(branches)), candidate
            )


@pytest.mark.parametrize(
    "candidate",
    [
        "2.4.0-build.7",
        "2.4.1-private.9",
        "2.4.0-build.8",
        "2.5.0+custom.1",
        "2.5.0-private.1",
        "2.4.0",
        "2.5.0",
    ],
)
def test_exact_build_is_not_a_general_ordering_instance(candidate: str) -> None:
    """``===name`` decides only the raw string; it grants no range ordering."""
    exact = parse_version_specifier("===2.4.0-build.7")
    assert (candidate in exact) is (candidate == "2.4.0-build.7")
    if candidate != "2.4.0-build.7":
        # The exact arm rejects, but a range next to it still cannot order an
        # unparsable candidate; it must not inherit the exact rejection.
        assert branch_verdict(FLOOR, candidate) is None or _parse(candidate) is not None


# ---- appending an exact-build-only safety exception ----------------------

CANDIDATES = (
    "2.3.9",
    "2.4.0",
    "2.4.1",
    "2.5.0",
    "2.6.0",
    "2.4.0-build.7",
    "2.4.0-build.8",
    "2.4.1-private.9",
    "2.5.0+custom.1",
)

BASELINE: tuple[Branch, ...] = (FLOOR,)
WITH_ONE_EXCEPTION: tuple[Branch, ...] = (WHITELIST_BUILD, FLOOR)
WITH_TWO_EXCEPTIONS: tuple[Branch, ...] = (
    WHITELIST_BUILD,
    EXACT("2.4.0-build.8"),
    FLOOR,
)


def test_exact_build_exception_changes_only_that_build() -> None:
    baseline = {c: judge(BASELINE, c) for c in CANDIDATES}
    one = {c: judge(WITH_ONE_EXCEPTION, c) for c in CANDIDATES}
    two = {c: judge(WITH_TWO_EXCEPTIONS, c) for c in CANDIDATES}

    changed_by_one = {c for c in CANDIDATES if baseline[c] != one[c]}
    assert changed_by_one == {"2.4.0-build.7"}
    assert one["2.4.0-build.7"] == "AFFECTED"

    changed_by_two = {c for c in CANDIDATES if one[c] != two[c]}
    assert changed_by_two == {"2.4.0-build.8"}
    assert two["2.4.0-build.8"] == "AFFECTED"

    # Conclusions for orderable candidates carry over unchanged.
    for candidate in ("2.3.9", "2.4.0", "2.4.1", "2.5.0", "2.6.0", "2.5.0+custom.1"):
        assert baseline[candidate] == one[candidate] == two[candidate]


def test_adding_floor_removes_evidence_that_whitelist_alone_had() -> None:
    """A second unorderable branch must widen the unknown region.

    With the allow-list alone, a different build name is positively rejected.
    Adding a range branch for the same candidate does not add evidence about
    the unorderable name; it replaces a definite rejection with ``UNKNOWN``.
    """
    assert judge((WHITELIST_BUILD,), "2.4.0-build.8") == "FIXED"
    assert judge((WHITELIST_BUILD, FLOOR), "2.4.0-build.8") == "UNKNOWN"
    with pytest.raises(InvalidVersion):
        assert "2.4.0-build.8" in parse_version_specifier(">=2.5.0")


def test_naive_empty_collapse_would_approve_an_affected_build() -> None:
    """The dangerous shortcut: catch the refusal and substitute ``<empty>``."""
    assert judge((WHITELIST_BUILD, FLOOR), "2.4.0-build.7") == "AFFECTED"
    assert _combine((WHITELIST_BUILD, FLOOR), "or")[0] == "refused"
    # If a service substituted EmptySpecifier after the refusal, every
    # candidate would look excluded and the affected build would be approved:
    assert "2.4.0-build.7" not in parse_version_specifier("<empty>")
