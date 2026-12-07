"""Generative regression for An+B rewriting across report export views.

The report exporter carries the full table's ``:nth-child()`` ordinal rules
into paginated and equidistant-sampling views.  A view renumbers its rows from
1, so the rewritten An+B parameter must select exactly the view positions whose
source rows were selected by the original rule.

The suite is self-contained and exercises the real tinycss2 contract:

* ``anb_matches`` / ``oracle_view_positions`` form an independent oracle that
  starts from the original table's real 1-based row numbers and from each view
  row's source mapping;
* ``rewrite_nth_for_view`` is the reference integration transform (the
  exporter-side adapter built on top of ``parse_nth`` / ``serialize_nth``);
* every generated sample travels through ``parse_stylesheet``, the target
  ``nth-child()`` argument tokens are parsed with the real ``parse_nth`` and
  the parameter is re-serialized with the real ``serialize_nth``;
* ``rewrite_preserve_offset`` and ``rewrite_constant_shift`` are the two wrong
  strategies the suite must be able to identify.  They are run through the
  same verification pipeline as mutation controls and must fail with a
  diagnostic that reproduces the original rule, the view mapping and the first
  over-/under-selected row.

The lexical An+B contract itself stays covered by the untouched standalone
cases in ``tests/test_tinycss2.py`` and ``tests/css-parsing-tests/An+B.json``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest

from tinycss2 import parse_stylesheet, serialize
from tinycss2.ast import (
    Declaration,
    FunctionBlock,
    LiteralToken,
    ParseError,
    QualifiedRule,
)
from tinycss2.nth import parse_nth, serialize_nth

ANB_FIXTURE = (
    Path(__file__).resolve().parent / "css-parsing-tests" / "An+B.json"
)

NTH_FUNCTION_NAMES = {
    "nth-child",
    "nth-last-child",
    "nth-of-type",
    "nth-last-of-type",
}


# ---------------------------------------------------------------------------
# Independent semantics oracle: CSS An+B evaluated on 1-based row indices.
# This code intentionally does not call tinycss2, so the expected sets are
# computed from the original table row numbers and the view source mapping.
# ---------------------------------------------------------------------------


def anb_matches(a: int, b: int, index: int) -> bool:
    """Return whether a 1-based ``index`` satisfies ``a*n + b`` (n >= 0)."""
    if a == 0:
        return index == b
    delta = index - b
    if delta % a != 0:
        return False
    return delta // a >= 0


def anb_positions(a: int, b: int, count: int) -> tuple[int, ...]:
    """Selected 1-based positions inside a list of ``count`` rows."""
    return tuple(
        position
        for position in range(1, count + 1)
        if anb_matches(a, b, position)
    )


def enumerate_anb_positions(a: int, b: int, count: int) -> tuple[int, ...]:
    """Evaluate An+B by enumerating ``n = 0, 1, 2, ...`` (the CSS definition).

    This is an algorithmically separate route from the modulo predicate in
    :func:`anb_matches`; the pipeline cross-checks that both recompute the same
    selected rows from the rewritten CSS parameters.
    """
    if a == 0:
        return (b,) if 1 <= b <= count else ()
    positions: list[int] = []
    for n in range(10_000):
        value = a * n + b
        if a > 0 and value > count:
            break
        if a < 0 and value < 1:
            break
        if 1 <= value <= count:
            positions.append(value)
    return tuple(sorted(positions))


def oracle_view_positions(
    a: int, b: int, mapping: tuple[int, ...]
) -> tuple[int, ...]:
    """Expected view positions, computed from the mapped original rows.

    ``mapping[position - 1]`` is the original 1-based table row that appears
    at view ``position``.  The original rule is evaluated against that real
    table row number, never against the renumbered view position.
    """
    return tuple(
        position
        for position, source_row in enumerate(mapping, start=1)
        if anb_matches(a, b, source_row)
    )


def format_mapping(mapping: tuple[int, ...]) -> str:
    return ", ".join(
        f"{position}->{source_row}"
        for position, source_row in enumerate(mapping, start=1)
    )


def first_divergence(
    expected: tuple[int, ...],
    actual: tuple[int, ...],
    view_size: int,
) -> tuple[str, int, int] | None:
    """First view position where expected and actual selection differ.

    Returns ``(kind, view_position, source_row)`` where ``kind`` is
    ``"missing"`` (the rewrite missed a required row, 漏选) or ``"extra"``
    (the rewrite selected a row that should stay unselected, 多选).
    """
    expected_set = set(expected)
    actual_set = set(actual)
    for position in range(1, view_size + 1):
        in_expected = position in expected_set
        in_actual = position in actual_set
        if in_expected != in_actual:
            kind = "missing" if in_expected else "extra"
            return kind, position, 0
    return None


# ---------------------------------------------------------------------------
# View geometry: pagination slices and equidistant samples are arithmetic
# progressions of original 1-based row numbers.
# ---------------------------------------------------------------------------


def page_mapping(table_size: int, start: int, length: int) -> tuple[int, ...]:
    """Contiguous page view: original rows ``start`` .. ``start+length-1``."""
    end = min(table_size, start + length - 1)
    return tuple(range(start, end + 1))


def sample_mapping(
    table_size: int, first: int, interval: int
) -> tuple[int, ...]:
    """Equidistant sampling view: ``first, first+interval, ...``."""
    rows: list[int] = []
    row = first
    while row <= table_size:
        rows.append(row)
        row += interval
    return tuple(rows)


# ---------------------------------------------------------------------------
# The integration transform under regression.
#
# A view mapping is an arithmetic progression x(j) = p0 + s*(j-1).  The
# intersection of the original An+B progression with that mapping is itself
# an arithmetic progression (or empty).  The rewrite re-anchors the matched
# view positions and chooses the representation that preserves the finite
# boundary of a negative-step original sequence:
#
# * no matched view row      -> (0, 0), serialized as ``0`` (legal An+B
#                               that matches no 1-based position);
# * a single matched row     -> (0, position), the bare-integer form;
# * positive-step original   -> ascending ``(d, first)``;
# * negative-step original   -> descending ``(-d, last)`` so the finite
#                               lower boundary is not extended past the
#                               first matched row.
# ---------------------------------------------------------------------------


def rewrite_nth_for_view(
    a: int, b: int, mapping: tuple[int, ...]
) -> tuple[int, int]:
    """Return the An+B tuple that selects the mapped rows in view numbering."""
    if not mapping:
        raise ValueError("a view must contain at least one row")
    matched = [
        position
        for position, source_row in enumerate(mapping, start=1)
        if anb_matches(a, b, source_row)
    ]
    if not matched:
        return (0, 0)
    if len(matched) == 1:
        return (0, matched[0])
    step = matched[1] - matched[0]
    if any(
        matched[index + 1] - matched[index] != step
        for index in range(len(matched) - 1)
    ):  # pragma: no cover - both input geometries are arithmetic progressions
        raise AssertionError(
            "intersection of two An+B progressions is not a progression"
        )
    if a < 0:
        # Keep the finite descending boundary anchored at the last matched
        # view position; the next generated value falls below position 1.
        return (-step, matched[-1])
    return (step, matched[0])


def rewrite_preserve_offset(
    a: int, b: int, mapping: tuple[int, ...]
) -> tuple[int, int]:
    """Wrong strategy A: keep the original full-table offset untouched."""
    return (a, b)


def rewrite_constant_shift(
    a: int, b: int, mapping: tuple[int, ...]
) -> tuple[int, int]:
    """Wrong strategy B: translate the offset by one constant, keep step.

    This is exact for a contiguous page (unit mapping slope) but ignores the
    sampling interval's step reconciliation and the finite boundary of a
    negative-step progression.
    """
    return (a, b - (mapping[0] - 1))


RewriteFunction = Callable[[int, int, tuple[int, ...]], tuple[int, int]]


# ---------------------------------------------------------------------------
# Generative corpus: curated anchor scenarios (including the golden
# -2n+9 / even-and-odd sampling counterexample) plus a deterministic grid.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ViewCase:
    case_id: str
    category: str
    table_size: int
    mapping: tuple[int, ...]
    anb: tuple[int, int]
    spellings: tuple[str, ...] = ()


def legal_spellings(a: int, b: int) -> tuple[str, ...]:
    """Different legal An+B notations denoting the same ``(a, b)`` sequence.

    Every generated spelling is asserted by the parametrized test to parse
    back to ``(a, b)`` through tinycss2's real ``parse_nth``.
    """
    canonical = serialize_nth(a, b)
    variants: list[str] = [canonical]
    if a == 0:
        variants.append(str(b))
        if b >= 0:
            variants.append(f"+{b}")
            variants.append("0" if b == 0 else f"0{b}")
        else:
            variants.append(f"-0{abs(b)}")
    else:
        variants.append(canonical.replace("n", "N", 1))
        if b > 0:
            variants.extend(
                [
                    f"{a}n + {b}",
                    f"{a}n+ {b}",
                    f"{a}n +{b}",
                    f"{a}n+0{b}",
                ]
            )
        elif b < 0:
            absolute_b = -b
            variants.extend(
                [
                    f"{a}n - {absolute_b}",
                    f"{a}n- {absolute_b}",
                    f"{a}n -{absolute_b}",
                    f"{a}n-0{absolute_b}",
                ]
            )
        else:
            variants.extend(
                [
                    f"{a}n+0",
                    f"{a}n-0",
                    f"{a}n + 0",
                ]
            )
        if a < 0:
            offset_part = f"{b:+}" if b else ""
            variants.append(f"-0{abs(a)}n{offset_part}")
        if a > 0:
            offset = f"+{b}" if b > 0 else (f"-{-b}" if b < 0 else "")
            variants.append(f"+{canonical}")
            variants.append(f"+0{a}n{offset}")
        if (a, b) == (2, 0):
            variants.extend(["even", "Even", "EVEN"])
        elif (a, b) == (2, 1):
            variants.extend(["odd", "Odd", "ODD"])
    return tuple(dict.fromkeys(variant for variant in variants if variant))


# (case id, category, table size, mapping, (a, b), extra spellings)
AnchorSpec = tuple[
    str, str, int, tuple[int, ...], tuple[int, int], tuple[str, ...]
]
ANCHOR_SPECS: tuple[AnchorSpec, ...] = (
    # Golden counterexample from the acceptance review: -2n+9 selects the
    # finite odd rows {1,3,5,7,9}.  Even sampling has no match; odd sampling
    # matches only the first five view positions even on a larger table.
    (
        "neg-golden-odd-sample-n9",
        "negative-finite",
        9,
        sample_mapping(9, 1, 2),
        (-2, 9),
        ("-2n /* source odd rows */ + 9", " -2n+9 "),
    ),
    (
        "neg-golden-odd-sample-n15-boundary",
        "negative-finite",
        15,
        sample_mapping(15, 1, 2),
        (-2, 9),
        (),
    ),
    (
        "neg-golden-even-sample-empty-n9",
        "empty-view",
        9,
        sample_mapping(9, 2, 2),
        (-2, 9),
        (),
    ),
    (
        "neg-golden-even-sample-empty-n12",
        "empty-view",
        12,
        sample_mapping(12, 2, 2),
        (-2, 9),
        (),
    ),
    (
        "neg-golden-page-full-n9",
        "negative-finite",
        9,
        page_mapping(9, 1, 9),
        (-2, 9),
        (),
    ),
    (
        "neg-golden-page-middle-cut",
        "negative-finite",
        9,
        page_mapping(9, 2, 7),
        (-2, 9),
        (),
    ),
    (
        "neg-golden-page-head-cut-n15",
        "negative-finite",
        15,
        page_mapping(15, 1, 8),
        (-2, 9),
        (),
    ),
    (
        "neg-step4-even-sample",
        "negative-finite",
        20,
        sample_mapping(20, 2, 2),
        (-4, 20),
        (),
    ),
    (
        "neg-step2-interval3-phase",
        "negative-finite",
        14,
        sample_mapping(14, 2, 3),
        (-2, 10),
        (),
    ),
    (
        "neg-step1-page-tail",
        "negative-finite",
        12,
        page_mapping(12, 3, 8),
        (-1, 5),
        (),
    ),
    (
        "neg-cross-phase-sample",
        "negative-finite",
        10,
        sample_mapping(10, 1, 3),
        (-2, 9),
        (),
    ),
    # Single-position rules (a == 0), present or absent from the view.
    (
        "single-page-present",
        "single-position",
        10,
        page_mapping(10, 5, 5),
        (0, 7),
        (),
    ),
    (
        "single-page-absent",
        "single-position",
        10,
        page_mapping(10, 4, 3),
        (0, 3),
        (),
    ),
    (
        "single-sample-present",
        "single-position",
        10,
        sample_mapping(10, 1, 2),
        (0, 5),
        (),
    ),
    (
        "single-sample-absent",
        "single-position",
        10,
        sample_mapping(10, 2, 2),
        (0, 5),
        (),
    ),
    (
        "single-page-first-row",
        "single-position",
        8,
        page_mapping(8, 1, 4),
        (0, 1),
        (),
    ),
    (
        "single-beyond-table-legal",
        "legal-no-match",
        8,
        page_mapping(8, 1, 8),
        (0, 42),
        (),
    ),
    # Positive-step progressions whose sampling interval reconciles the step
    # and phase differently from a constant offset shift.
    (
        "pos-3n1-interval2-phase",
        "positive-step",
        12,
        sample_mapping(12, 2, 2),
        (3, 1),
        (),
    ),
    (
        "pos-3n1-odd-sample",
        "positive-step",
        13,
        sample_mapping(13, 1, 2),
        (3, 1),
        (),
    ),
    (
        "pos-2n1-page-one-match",
        "positive-step",
        12,
        page_mapping(12, 4, 3),
        (2, 1),
        (),
    ),
    # Classic interval-induced empty intersections with keyword rules.
    (
        "even-rule-odd-sample-empty",
        "empty-view",
        10,
        sample_mapping(10, 1, 2),
        (2, 0),
        (),
    ),
    (
        "odd-rule-even-sample-empty",
        "empty-view",
        10,
        sample_mapping(10, 2, 2),
        (2, 1),
        (),
    ),
    (
        "pos-infinite-page-translation",
        "positive-step",
        20,
        page_mapping(20, 6, 6),
        (2, 1),
        (),
    ),
    # Legal An+B parameters that select no original row at all.
    (
        "legal-empty-original-2n99",
        "legal-no-match",
        10,
        page_mapping(10, 1, 10),
        (2, 99),
        (),
    ),
    (
        "legal-empty-original-neg-step-zero",
        "legal-no-match",
        10,
        page_mapping(10, 1, 10),
        (-2, 0),
        (),
    ),
    (
        "keyword-even-page",
        "keyword-notation",
        10,
        page_mapping(10, 2, 5),
        (2, 0),
        (),
    ),
    (
        "keyword-odd-sample",
        "keyword-notation",
        12,
        sample_mapping(12, 1, 3),
        (2, 1),
        (),
    ),
)

ANCHOR_CASES: tuple[ViewCase, ...] = tuple(
    ViewCase(
        case_id=case_id,
        category=category,
        table_size=table_size,
        mapping=mapping,
        anb=anb,
        spellings=legal_spellings(*anb) + extra_spellings,
    )
    for case_id, category, table_size, mapping, anb, extra_spellings in ANCHOR_SPECS
)
CASE_BY_ID: dict[str, ViewCase] = {
    case.case_id: case for case in ANCHOR_CASES
}

# Independently hand-computed oracle values for the flagship scenarios.
# The parametrized oracle test pins these so the oracle cannot silently drift
# into agreement with the rewrite implementation.
GOLDEN_EXPECTED: dict[str, tuple[int, ...]] = {
    "neg-golden-odd-sample-n9": (1, 2, 3, 4, 5),
    "neg-golden-odd-sample-n15-boundary": (1, 2, 3, 4, 5),
    "neg-golden-even-sample-empty-n9": (),
    "neg-golden-even-sample-empty-n12": (),
    "neg-golden-page-full-n9": (1, 3, 5, 7, 9),
    "neg-golden-page-middle-cut": (2, 4, 6),
    "neg-golden-page-head-cut-n15": (1, 3, 5, 7),
    "neg-step4-even-sample": (2, 4, 6, 8, 10),
    "neg-step2-interval3-phase": (1, 3),
    "neg-step1-page-tail": (1, 2, 3),
    "neg-cross-phase-sample": (1, 3),
    "single-page-present": (3,),
    "single-page-absent": (),
    "single-sample-present": (3,),
    "single-sample-absent": (),
    "single-page-first-row": (1,),
    "single-beyond-table-legal": (),
    "pos-3n1-interval2-phase": (2, 5),
    "pos-3n1-odd-sample": (1, 4, 7),
    "pos-2n1-page-one-match": (2,),
    "even-rule-odd-sample-empty": (),
    "odd-rule-even-sample-empty": (),
    "pos-infinite-page-translation": (2, 4, 6),
    "legal-empty-original-2n99": (),
    "legal-empty-original-neg-step-zero": (),
    "keyword-even-page": (1, 3, 5),
    "keyword-odd-sample": (1, 3),
}

_GRID_RULES: tuple[tuple[int, int], ...] = (
    (-3, 11),
    (-3, 2),
    (-2, 9),
    (-2, 10),
    (-1, 6),
    (-1, 1),
    (1, 0),
    (1, 1),
    (2, 0),
    (2, 1),
    (2, 3),
    (3, 1),
    (3, 2),
    (4, 0),
    (2, -1),
    (0, 1),
    (0, 3),
    (0, 7),
    (0, 11),
)


def build_generated_cases() -> tuple[ViewCase, ...]:
    """Deterministic broad grid over table sizes, pages and samples."""
    cases: list[ViewCase] = []
    serial = 0
    for table_size in (8, 12, 16):
        for start in (1, 2, max(1, table_size // 3)):
            for length in (1, 2, 4, 7):
                mapping = page_mapping(table_size, start, length)
                if not mapping:
                    continue
                for anb in _GRID_RULES:
                    serial += 1
                    cases.append(
                        ViewCase(
                            case_id=f"gen-page-{serial:04d}",
                            category="generated-page",
                            table_size=table_size,
                            mapping=mapping,
                            anb=anb,
                            spellings=(serialize_nth(*anb),),
                        )
                    )
        for first in (1, 2):
            for interval in (2, 3, 4):
                mapping = sample_mapping(table_size, first, interval)
                for anb in _GRID_RULES:
                    serial += 1
                    cases.append(
                        ViewCase(
                            case_id=f"gen-sample-{serial:04d}",
                            category="generated-sample",
                            table_size=table_size,
                            mapping=mapping,
                            anb=anb,
                            spellings=(serialize_nth(*anb),),
                        )
                    )
    return tuple(cases)


GENERATED_CASES: tuple[ViewCase, ...] = build_generated_cases()

CASE_SPELLING_PARAMS: list[pytest.param] = []
for anchor_case in ANCHOR_CASES:
    for spelling_index, spelling in enumerate(anchor_case.spellings):
        CASE_SPELLING_PARAMS.append(
            pytest.param(
                anchor_case,
                spelling,
                id=f"{anchor_case.case_id}[{spelling_index}]",
            )
        )
for generated_case in GENERATED_CASES:
    CASE_SPELLING_PARAMS.append(
        pytest.param(
            generated_case,
            generated_case.spellings[0],
            id=generated_case.case_id,
        )
    )


# ---------------------------------------------------------------------------
# Normal stylesheet fixture: two selector branches in the target rule and
# an unrelated An+B pseudo-class plus a plain pseudo-class that must survive
# the rewrite untouched.
# ---------------------------------------------------------------------------

STYLESHEET_TEMPLATE = """\
/* report export view: @CASE_ID@ */
.report-table > tbody > tr:nth-child(@TARGET@),
.report-table > tbody > tr.is-pinned {
  color: rgb(17, 17, 17);
}
.report-table > tbody > tr:nth-of-type(odd):hover {
  background-color: rgb(245, 245, 245);
}
"""


def render_stylesheet(target_anb_text: str, case_id: str) -> str:
    return (
        STYLESHEET_TEMPLATE.replace("@CASE_ID@", case_id)
        .replace("@TARGET@", target_anb_text)
    )


# ---------------------------------------------------------------------------
# Parsed-tree inspection helpers (all based on tinycss2's real parser).
# ---------------------------------------------------------------------------


def iter_nodes(nodes):
    """Yield every node reachable from a stylesheet / token list."""
    for node in nodes:
        yield node
        if isinstance(node, QualifiedRule):
            yield from iter_nodes(node.prelude)
            yield from iter_nodes(node.content)
        elif isinstance(node, FunctionBlock):
            yield from iter_nodes(node.arguments)
        elif isinstance(node, Declaration):
            yield from iter_nodes(node.value)
        elif hasattr(node, "content") and isinstance(node.content, list):
            yield from iter_nodes(node.content)


def collect_parse_errors(nodes) -> list[ParseError]:
    return [node for node in iter_nodes(nodes) if isinstance(node, ParseError)]


def find_nth_child_functions(tree) -> list[FunctionBlock]:
    return [
        node
        for node in iter_nodes(tree)
        if isinstance(node, FunctionBlock) and node.name == "nth-child"
    ]


def anb_inventory(tree) -> list[tuple[str, str, tuple[int, int] | None]]:
    """All An+B function parameters in document order."""
    inventory = []
    for node in iter_nodes(tree):
        if (
            isinstance(node, FunctionBlock)
            and node.lower_name in NTH_FUNCTION_NAMES
        ):
            inventory.append(
                (
                    node.name,
                    serialize(node.arguments),
                    parse_nth(node.arguments),
                )
            )
    return inventory


def split_selector_branches(prelude) -> list[list]:
    """Split a selector prelude on top-level commas (function args stay whole)."""
    branches: list[list] = []
    current: list = []
    for node in prelude:
        if isinstance(node, LiteralToken) and node.value == ",":
            branches.append(current)
            current = []
        else:
            current.append(node)
    branches.append(current)
    return branches


def structural_signature(nodes, *, mask_target_nth_child: bool = False):
    """Position-independent structural signature of a parsed CSS tree."""
    signature = []
    for node in nodes:
        if (
            mask_target_nth_child
            and isinstance(node, FunctionBlock)
            and node.name == "nth-child"
        ):
            signature.append(("masked-target-nth-child",))
            continue
        if isinstance(node, FunctionBlock):
            signature.append(
                (
                    "FunctionBlock",
                    node.name,
                    structural_signature(
                        node.arguments,
                        mask_target_nth_child=mask_target_nth_child,
                    ),
                )
            )
        elif isinstance(node, QualifiedRule):
            signature.append(
                (
                    "QualifiedRule",
                    structural_signature(
                        node.prelude,
                        mask_target_nth_child=mask_target_nth_child,
                    ),
                    structural_signature(
                        node.content,
                        mask_target_nth_child=mask_target_nth_child,
                    ),
                )
            )
        elif isinstance(node, Declaration):
            signature.append(
                (
                    "Declaration",
                    node.name,
                    node.important,
                    structural_signature(
                        node.value,
                        mask_target_nth_child=mask_target_nth_child,
                    ),
                )
            )
        elif hasattr(node, "content") and isinstance(node.content, list):
            signature.append(
                (
                    type(node).__name__,
                    structural_signature(
                        node.content,
                        mask_target_nth_child=mask_target_nth_child,
                    ),
                )
            )
        else:
            signature.append((type(node).__name__, serialize([node])))
    return tuple(signature)


def verify_only_target_changed(original_tree, rewritten_tree) -> list[str]:
    """Parse-level proof that only the target nth-child parameter changed."""
    errors: list[str] = []
    if collect_parse_errors(original_tree) or collect_parse_errors(
        rewritten_tree
    ):
        errors.append("stylesheet contains ParseError nodes")

    original_rules = [
        node for node in original_tree if isinstance(node, QualifiedRule)
    ]
    rewritten_rules = [
        node for node in rewritten_tree if isinstance(node, QualifiedRule)
    ]
    if len(original_rules) != 2 or len(rewritten_rules) != 2:
        return [*errors, "expected exactly two qualified rules in fixture"]

    if structural_signature(
        original_tree, mask_target_nth_child=True
    ) != structural_signature(rewritten_tree, mask_target_nth_child=True):
        errors.append(
            "parsed stylesheet trees differ outside the target "
            "nth-child() argument subtree"
        )

    # The rule carrying nth-of-type(odd):hover is entirely untouched.
    if serialize(original_rules[1].prelude) != serialize(
        rewritten_rules[1].prelude
    ):
        errors.append("untouched pseudo-class rule prelude was modified")

    for rule_index, (original_rule, rewritten_rule) in enumerate(
        zip(original_rules, rewritten_rules)
    ):
        if serialize(original_rule.content) != serialize(
            rewritten_rule.content
        ):
            errors.append(
                f"declaration block of rule {rule_index} was modified"
            )

    original_branches = split_selector_branches(original_rules[0].prelude)
    rewritten_branches = split_selector_branches(rewritten_rules[0].prelude)
    if len(original_branches) != 2 or len(rewritten_branches) != 2:
        errors.append("target rule must keep two selector branches")
    else:
        original_pinned = [
            branch
            for branch in original_branches
            if "is-pinned" in serialize(branch)
        ]
        rewritten_pinned = [
            branch
            for branch in rewritten_branches
            if "is-pinned" in serialize(branch)
        ]
        if len(original_pinned) != 1 or len(rewritten_pinned) != 1:
            errors.append("expected one .is-pinned selector branch")
        elif serialize(original_pinned[0]) != serialize(rewritten_pinned[0]):
            errors.append("the non-target selector branch was modified")

    original_inventory = anb_inventory(original_tree)
    rewritten_inventory = anb_inventory(rewritten_tree)
    if len(original_inventory) != 2 or len(rewritten_inventory) != 2:
        errors.append("fixture must contain exactly two An+B functions")
    else:
        # Inventory order is [target nth-child, untouched nth-of-type].
        for index in (1,):
            if original_inventory[index] != rewritten_inventory[index]:
                errors.append(
                    "the unrelated nth-of-type() parameter changed: "
                    f"{original_inventory[index]!r} -> "
                    f"{rewritten_inventory[index]!r}"
                )
        if original_inventory[1][0] != "nth-of-type" or (
            original_inventory[1][1] != "odd"
            or original_inventory[1][2] != (2, 1)
        ):
            errors.append("untouched nth-of-type(odd) fixture is not intact")
    return errors


# ---------------------------------------------------------------------------
# End-to-end pipeline: source spelling -> real parse_nth -> rewrite tuple
# -> real serialize_nth -> normal stylesheet -> real parse_stylesheet ->
# real parse_nth on the extracted function arguments -> recomputed rows.
# ---------------------------------------------------------------------------


@dataclass
class PipelineResult:
    case: ViewCase
    spelling: str
    rewriter_name: str
    original_parsed: tuple[int, int] | None
    expected: tuple[int, ...]
    rewritten_ab: tuple[int, int] | None = None
    rewritten_css: str | None = None
    original_from_css: tuple[int, int] | None = None
    rewritten_from_css: tuple[int, int] | None = None
    actual: tuple[int, ...] = ()
    divergence: tuple[str, int, int] | None = None
    diagnostic: str = ""
    structure_errors: tuple[str, ...] = ()
    chain_errors: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return (
            self.original_parsed is not None
            and self.divergence is None
            and not self.structure_errors
            and not self.chain_errors
        )


def build_diagnostic(
    *,
    case: ViewCase,
    spelling: str,
    rewriter_name: str,
    original_parsed: tuple[int, int] | None,
    rewritten_ab: tuple[int, int] | None,
    rewritten_css: str | None,
    expected: tuple[int, ...],
    actual: tuple[int, ...],
    divergence: tuple[str, int, int] | None,
) -> str:
    original_selection = anb_positions(*case.anb, case.table_size)
    lines = [
        f"An+B view rewrite mismatch [{rewriter_name}]",
        f"  case id            : {case.case_id} ({case.category})",
        f"  original rule      : {spelling!r} -> parse_nth={original_parsed}",
        f"  original table N    : {case.table_size}; full-table selection "
        f"{list(original_selection)}",
        "  view row mapping    : view_position -> original_table_row: "
        f"{format_mapping(case.mapping)}",
        f"  expected view rows  : {list(expected)} (independent oracle from "
        "the mapped source rows)",
        f"  rewritten CSS param: nth-child({rewritten_css!r}) -> "
        f"parse_nth from stylesheet={rewritten_ab}",
        f"  actual view rows    : {list(actual)} (recomputed from the "
        "rewritten CSS parameters)",
    ]
    if divergence is not None:
        kind, position, _ = divergence
        source_row = case.mapping[position - 1]
        kind_zh = "漏选" if kind == "missing" else "多选"
        lines.append(
            f"  first {kind_zh}/{kind} row: view position {position} maps "
            f"to original table row {source_row}"
        )
    else:
        lines.append("  no positional divergence")
    return "\n".join(lines)


def run_pipeline(
    case: ViewCase,
    spelling: str,
    rewriter: RewriteFunction,
    rewriter_name: str,
) -> PipelineResult:
    original_parsed = parse_nth(spelling)
    expected = oracle_view_positions(*case.anb, case.mapping)
    result = PipelineResult(
        case=case,
        spelling=spelling,
        rewriter_name=rewriter_name,
        original_parsed=original_parsed,
        expected=expected,
    )
    if original_parsed is None:
        result.diagnostic = build_diagnostic(
            case=case,
            spelling=spelling,
            rewriter_name=rewriter_name,
            original_parsed=None,
            rewritten_ab=None,
            rewritten_css=None,
            expected=expected,
            actual=(),
            divergence=None,
        )
        return result

    rewritten_ab = rewriter(original_parsed[0], original_parsed[1], case.mapping)
    rewritten_css = serialize_nth(*rewritten_ab)
    result.rewritten_ab = rewritten_ab
    result.rewritten_css = rewritten_css

    original_css = render_stylesheet(spelling, case.case_id)
    rewritten_stylesheet_css = render_stylesheet(rewritten_css, case.case_id)
    original_tree = parse_stylesheet(original_css, skip_comments=True)
    rewritten_tree = parse_stylesheet(
        rewritten_stylesheet_css, skip_comments=True
    )

    original_targets = find_nth_child_functions(original_tree)
    rewritten_targets = find_nth_child_functions(rewritten_tree)
    chain_errors: list[str] = []
    if len(original_targets) != 1 or len(rewritten_targets) != 1:
        chain_errors.append(
            "expected exactly one target nth-child() in each stylesheet"
        )
    else:
        original_from_css = parse_nth(original_targets[0].arguments)
        rewritten_from_css = parse_nth(rewritten_targets[0].arguments)
        result.original_from_css = original_from_css
        result.rewritten_from_css = rewritten_from_css
        if original_from_css != original_parsed:
            chain_errors.append(
                f"original stylesheet parameter {original_from_css} does not "
                f"match direct parse_nth({spelling!r})={original_parsed}"
            )
        if rewritten_from_css != rewritten_ab:
            chain_errors.append(
                f"rewritten stylesheet parameter {rewritten_from_css} does "
                f"not match rewriter result {rewritten_ab}"
            )
        if rewritten_from_css is not None and parse_nth(
            serialize_nth(*rewritten_from_css)
        ) != rewritten_from_css:
            chain_errors.append(
                "serialize_nth/parse_nth round-trip failed for the extracted "
                "rewritten parameter"
            )
        if rewritten_from_css is not None:
            predicate_actual = anb_positions(
                rewritten_from_css[0],
                rewritten_from_css[1],
                len(case.mapping),
            )
            enumerated_actual = enumerate_anb_positions(
                rewritten_from_css[0],
                rewritten_from_css[1],
                len(case.mapping),
            )
            if predicate_actual != enumerated_actual:
                chain_errors.append(
                    "the two independent An+B evaluators disagree for "
                    f"{rewritten_from_css}: {predicate_actual} vs "
                    f"{enumerated_actual}"
                )
            result.actual = enumerated_actual

    result.divergence = first_divergence(
        expected, result.actual, len(case.mapping)
    )
    if result.divergence is not None:
        kind, position, _ = result.divergence
        result.divergence = (kind, position, case.mapping[position - 1])

    result.structure_errors = tuple(
        verify_only_target_changed(original_tree, rewritten_tree)
    )
    result.chain_errors = tuple(chain_errors)
    result.diagnostic = build_diagnostic(
        case=case,
        spelling=spelling,
        rewriter_name=rewriter_name,
        original_parsed=original_parsed,
        rewritten_ab=result.rewritten_from_css or rewritten_ab,
        rewritten_css=rewritten_css,
        expected=expected,
        actual=result.actual,
        divergence=result.divergence,
    )
    return result


# ---------------------------------------------------------------------------
# Tests: independent golden oracle values.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "expected"),
    sorted(GOLDEN_EXPECTED.items()),
    ids=sorted(GOLDEN_EXPECTED),
)
def test_independent_oracle_golden_values(
    case_id: str, expected: tuple[int, ...]
) -> None:
    case = CASE_BY_ID[case_id]
    assert oracle_view_positions(*case.anb, case.mapping) == expected


# ---------------------------------------------------------------------------
# Tests: the generative corpus through the real parse/serialize/parse chain.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case, spelling", CASE_SPELLING_PARAMS)
def test_generated_rewrite_matches_independent_oracle(
    case: ViewCase, spelling: str
) -> None:
    # The generated notation must denote exactly the corpus sequence when
    # parsed by tinycss2's real An+B parser.
    assert parse_nth(spelling) == case.anb

    result = run_pipeline(
        case, spelling, rewrite_nth_for_view, "boundary-aware-reference"
    )
    if not result.ok:
        details = "\n".join(
            [*result.structure_errors, *result.chain_errors]
        )
        pytest.fail(f"{result.diagnostic}\n{details}")


def test_each_anchor_sequence_uses_multiple_legal_notations() -> None:
    for case in ANCHOR_CASES:
        assert len(case.spellings) >= 3, case.case_id
        parsed_variants = {parse_nth(spelling) for spelling in case.spellings}
        assert parsed_variants == {case.anb}, case.case_id


# ---------------------------------------------------------------------------
# Tests: originally invalid parameters vs legal but unmatchable parameters.
# ---------------------------------------------------------------------------


CURATED_INVALID_ANB: tuple[str, ...] = (
    "",
    "   ",
    "n+",
    "n -",
    "n +",
    "2n +",
    "3n-",
    "+",
    "+ ",
    "+ n",
    "- n",
    "3 n",
    "2 n+1",
    "3.1n",
    "3.1",
    "2n-1foo",
    "n+1x",
    "even n",
    "odd+1",
    "2n--1",
    "n++1",
    "1n2",
    "nth-child",
    "2n+1?",
    "2n−1",
    "−2n+9",
    "foo",
    "n*2",
    "2n+",
    "3n + foo",
    "+n-1foo",
)


def load_fixture_invalid_strings() -> list[str]:
    data = json.loads(ANB_FIXTURE.read_text(encoding="utf-8"))
    invalid: list[str] = []
    for css, expected in zip(data[::2], data[1::2]):
        if expected is None and css not in invalid:
            invalid.append(css)
    return invalid


INVALID_ANB_PARAMS = [
    pytest.param(spelling, id=f"curated-invalid-{index}")
    for index, spelling in enumerate(CURATED_INVALID_ANB)
] + [
    pytest.param(spelling, id=f"fixture-invalid-{index}")
    for index, spelling in enumerate(load_fixture_invalid_strings())
]


@pytest.mark.parametrize("spelling", INVALID_ANB_PARAMS)
def test_originally_invalid_anb_parameters_are_rejected(
    spelling: str,
) -> None:
    assert parse_nth(spelling) is None


LEGAL_BUT_UNMATCHABLE: tuple[tuple[str, str], ...] = (
    ("neg-golden-even-sample-empty-n9", "-2n+9"),
    ("neg-golden-even-sample-empty-n12", "-2n+9"),
    ("even-rule-odd-sample-empty", "even"),
    ("odd-rule-even-sample-empty", "odd"),
    ("single-page-absent", "3"),
    ("single-sample-absent", "5"),
    ("single-beyond-table-legal", "42"),
    ("legal-empty-original-2n99", "2n+99"),
    ("legal-empty-original-neg-step-zero", "-2n+0"),
)


@pytest.mark.parametrize(
    ("case_id", "spelling"),
    LEGAL_BUT_UNMATCHABLE,
    ids=[f"{case_id}::{spelling}" for case_id, spelling in LEGAL_BUT_UNMATCHABLE],
)
def test_legal_but_unmatchable_rewrites_to_a_valid_empty_selector(
    case_id: str, spelling: str
) -> None:
    case = CASE_BY_ID[case_id]
    original_parsed = parse_nth(spelling)
    assert original_parsed is not None  # legal An+B, unlike the invalid class

    result = run_pipeline(
        case, spelling, rewrite_nth_for_view, "boundary-aware-reference"
    )
    assert result.ok, result.diagnostic
    assert result.expected == ()
    assert result.rewritten_ab == (0, 0)
    assert result.rewritten_css == "0"
    assert parse_nth("0") == (0, 0)
    assert result.actual == ()

    # The two classes must stay distinguishable: a syntactically invalid
    # source is rejected by the real parser instead of becoming an empty rule.
    assert parse_nth("n+") is None


# ---------------------------------------------------------------------------
# Tests: the normal stylesheet shape with two branches and an uninvolved
# pseudo-class is preserved and only the target parameter changes semantics.
# ---------------------------------------------------------------------------


def test_fixture_stylesheet_has_two_branches_and_untouched_pseudo() -> None:
    case = CASE_BY_ID["neg-golden-odd-sample-n15-boundary"]
    result = run_pipeline(
        case, "-2n+9", rewrite_nth_for_view, "boundary-aware-reference"
    )
    assert result.ok, result.diagnostic

    rewritten_stylesheet = render_stylesheet(
        result.rewritten_css, case.case_id
    )
    tree = parse_stylesheet(rewritten_stylesheet, skip_comments=True)
    rules = [node for node in tree if isinstance(node, QualifiedRule)]
    assert len(rules) == 2

    branches = split_selector_branches(rules[0].prelude)
    branch_texts = [serialize(branch) for branch in branches]
    assert len(branches) == 2
    assert any("nth-child(" in text for text in branch_texts)
    assert any("is-pinned" in text for text in branch_texts)

    untouched_prelude = serialize(rules[1].prelude).strip()
    assert untouched_prelude == (
        ".report-table > tbody > tr:nth-of-type(odd):hover"
    )
    inventory = anb_inventory(tree)
    assert inventory[1] == (
        "nth-of-type",
        "odd",
        (2, 1),
    )
    assert ":hover" in untouched_prelude


# ---------------------------------------------------------------------------
# Mutation controls: the verification pipeline must identify both wrong
# rewrite strategies and emit reproducible first-mismatch diagnostics.
# ---------------------------------------------------------------------------


MUTATION_SPECS: tuple[
    tuple[str, RewriteFunction, str, str, tuple[str, int, int]],
    ...,
] = (
    (
        "offset-preserving",
        rewrite_preserve_offset,
        "preserve-original-full-table-offset",
        "neg-golden-even-sample-empty-n9",
        "-2n+9",
        ("extra", 1, 2),
    ),
    (
        "offset-preserving",
        rewrite_preserve_offset,
        "preserve-original-full-table-offset",
        "single-page-absent",
        "3",
        ("extra", 3, 6),
    ),
    (
        "offset-preserving",
        rewrite_preserve_offset,
        "preserve-original-full-table-offset",
        "neg-golden-odd-sample-n15-boundary",
        "-2n+9",
        ("missing", 2, 3),
    ),
    (
        "constant-shift",
        rewrite_constant_shift,
        "constant-offset-shift-without-boundary",
        "pos-3n1-interval2-phase",
        "3n+1",
        ("missing", 2, 4),
    ),
    (
        "constant-shift",
        rewrite_constant_shift,
        "constant-offset-shift-without-boundary",
        "neg-golden-even-sample-empty-n9",
        "-2n+9",
        ("extra", 2, 4),
    ),
    (
        "constant-shift",
        rewrite_constant_shift,
        "constant-offset-shift-without-boundary",
        "neg-golden-odd-sample-n15-boundary",
        "-2n+9",
        ("missing", 2, 3),
    ),
)

MUTATION_PARAMS = [
    pytest.param(rewriter, rewriter_name, case_id, spelling, expected,
                 id=f"{family}-{case_id}")
    for family, rewriter, rewriter_name, case_id, spelling, expected
    in MUTATION_SPECS
]


@pytest.mark.parametrize(
    "rewriter, rewriter_name, case_id, spelling, expected_divergence",
    MUTATION_PARAMS,
)
def test_wrong_rewrites_are_caught_with_reproduction(
    rewriter: RewriteFunction,
    rewriter_name: str,
    case_id: str,
    spelling: str,
    expected_divergence: tuple[str, int, int],
) -> None:
    case = CASE_BY_ID[case_id]
    result = run_pipeline(case, spelling, rewriter, rewriter_name)

    assert result.divergence == expected_divergence
    assert not result.ok
    # The stylesheet integration itself stays valid and only the target
    # parameter subtree differs; the discrimination is semantic.
    assert result.structure_errors == ()
    assert result.chain_errors == ()

    diagnostic = result.diagnostic
    kind, position, source_row = expected_divergence
    kind_zh = "漏选" if kind == "missing" else "多选"
    assert spelling in diagnostic
    assert parse_nth(spelling) == case.anb
    assert format_mapping(case.mapping) in diagnostic
    row_reproduction = (
        f"view position {position} maps to original table row {source_row}"
    )
    assert row_reproduction in diagnostic
    assert kind_zh in diagnostic
    assert "expected view rows" in diagnostic
    assert "actual view rows" in diagnostic


@pytest.mark.parametrize(
    (
        "rewriter",
        "rewriter_name",
        "minimum_failures",
        "flagship_case_id",
    ),
    [
        (
            rewrite_preserve_offset,
            "preserve-original-full-table-offset",
            15,
            "neg-golden-even-sample-empty-n9",
        ),
        (
            rewrite_constant_shift,
            "constant-offset-shift-without-boundary",
            8,
            "pos-3n1-interval2-phase",
        ),
    ],
)
def test_wrong_strategies_fail_broadly_across_anchor_corpus(
    rewriter: RewriteFunction,
    rewriter_name: str,
    minimum_failures: int,
    flagship_case_id: str,
) -> None:
    failing_ids = []
    for case in ANCHOR_CASES:
        result = run_pipeline(
            case, case.spellings[0], rewriter, rewriter_name
        )
        if result.divergence is not None:
            failing_ids.append(case.case_id)
    assert len(failing_ids) >= minimum_failures, (
        rewriter_name,
        failing_ids,
    )
    assert flagship_case_id in failing_ids
