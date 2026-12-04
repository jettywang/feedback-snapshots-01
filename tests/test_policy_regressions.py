#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/license-expression for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#
"""
Small, deterministic policy-expression regressions for normalization.

The cases are generated from a fixed seed and only cover combinations that are
legal in the symbol table: canonical keys and aliases of the declared licenses,
AND/OR combinations of those, and the same WITH exception attached to two
different base licenses. Expected policy decisions are evaluated from an
independent truth-table over the leaf licenses of each expression, not from
``simplify()``; the tests then verify that normalization keeps the same
decision for every assignment.
"""

import random
from collections import namedtuple
from itertools import product
from unittest import TestCase

from license_expression import LicenseSymbol
from license_expression import LicenseWithExceptionSymbol
from license_expression import Licensing

# Fixed seed: keep generated entries short and reportable in isolation.
POLICY_SEED = 20261205

POLICY_SYMBOLS = (
    LicenseSymbol("GPL-2.0-only", aliases=("GPL-2.0", "GPLv2")),
    LicenseSymbol("MIT", aliases=("MIT license", "Expat")),
    LicenseSymbol("Apache-2.0", aliases=("Apache 2.0", "ASL-2.0")),
    LicenseSymbol(
        "Classpath-exception-2.0",
        aliases=("Classpath exception", "Classpath-2.0"),
        is_exception=True,
    ),
)

PolicyCase = namedtuple("PolicyCase", "kind raw canonical")
TruthRow = namedtuple("TruthRow", "assignment left right same")


def policy_licensing():
    return Licensing(POLICY_SYMBOLS)


def leaf_identity(leaf):
    """Return a stable identity for a boolean leaf of a parsed policy."""
    if isinstance(leaf, LicenseWithExceptionSymbol):
        return leaf.license_symbol.key, leaf.exception_symbol.key
    return leaf.key, None


def leaf_identities(expression):
    """
    Return the sorted set of leaf identities used by ``expression``.

    WITH sub-expressions stay a single atomic leaf, as a license policy such as
    "MIT WITH Classpath exception" is granted or not as a whole in boolean
    analysis.
    """
    return sorted({leaf_identity(leaf) for leaf in expression.get_literals()}, key=repr)


def evaluate_policy(expression, assignment):
    """
    Evaluate ``expression`` under ``assignment`` without looking at its
    normalized rendering or at ``simplify()``.
    """
    if isinstance(expression, LicenseWithExceptionSymbol):
        return assignment[leaf_identity(expression)]

    if isinstance(expression, LicenseSymbol):
        return assignment[leaf_identity(expression)]

    values = [evaluate_policy(arg, assignment) for arg in expression.args]
    operator = expression.__class__.__name__
    if operator == "AND":
        return all(values)
    if operator == "OR":
        return any(values)
    raise AssertionError(f"Unsupported policy operator: {operator!r}")


def truth_rows(*expressions):
    """
    Return TruthRow entries for all assignments of the union of leaves.

    Rows are paired by identity so that a decision can be compared before and
    after a change of expression, including a change of WITH ownership.
    """
    identities = sorted(
        {identity for expression in expressions for identity in leaf_identities(expression)},
        key=repr,
    )
    rows = []
    for values in product((False, True), repeat=len(identities)):
        assignment = dict(zip(identities, values))
        decisions = [evaluate_policy(expression, assignment) for expression in expressions]
        first = decisions[0]
        rows.append(
            TruthRow(
                assignment=assignment,
                left=first,
                right=decisions[1] if len(decisions) > 1 else None,
                same=all(decision == first for decision in decisions),
            )
        )
    return rows


def generate_policy_cases(seed=POLICY_SEED):
    """
    Yield PolicyCase entries from a fixed ``seed``.

    Each entry holds the source ``raw`` spelled with keys and aliases and a
    ``canonical`` twin that re-expresses the same policy using a different alias
    ordering. Only legal combinations are produced: known licenses or exception
    aliases, AND/OR combinations, and the same WITH exception on two base licenses.
    """
    rng = random.Random(seed)
    licenses = [symbol for symbol in POLICY_SYMBOLS if not symbol.is_exception]
    exceptions = [symbol for symbol in POLICY_SYMBOLS if symbol.is_exception]

    def spell(symbol):
        return rng.choice((symbol.key,) + tuple(symbol.aliases))

    for relation in ("AND", "OR"):
        for size in (2, 3):
            leaves = rng.sample(licenses, size)
            raw = f" {relation} ".join(spell(symbol) for symbol in leaves)
            canonical = f" {relation} ".join(symbol.key for symbol in reversed(leaves))
            yield PolicyCase("plain", raw, canonical)

    for base in rng.sample(licenses, 2):
        exception = exceptions[0]
        yield PolicyCase(
            "with",
            f"{spell(base)} WITH {spell(exception)}",
            f"{base.key} WITH {exception.key}",
        )
        other = rng.choice([symbol for symbol in licenses if symbol is not base])
        relation = rng.choice(("AND", "OR"))
        yield PolicyCase(
            "with-combo",
            f"{spell(base)} WITH {spell(exception)} {relation} {spell(other)}",
            f"{other.key} {relation} {base.key} WITH {exception.key}",
        )


class GeneratedPolicyNormalizationTest(TestCase):
    """Regression: seeded legal combinations keep their decisions after normalization."""

    def test_generated_policy_cases_keep_same_decision_after_normalization(self):
        licensing = policy_licensing()
        cases = list(generate_policy_cases(seed=POLICY_SEED))

        # Keep the fixture short and independently reviewable.
        assert len(cases) == 8
        assert {case.kind for case in cases} == {"plain", "with", "with-combo"}

        for case in cases:
            with self.subTest(case=case):
                parsed = licensing.parse(case.raw, strict=True)
                twin = licensing.parse(case.canonical, strict=True)

                # Normalization (simplify) must agree with the twin rendering.
                normalized = parsed.simplify()
                assert str(normalized) == str(twin.simplify())

                # Independent truth tables must agree for every assignment.
                rows = truth_rows(parsed, twin)
                assert all(row.same for row in rows)

                # Re-parsing the normalized text must not change the policy.
                reparsed = licensing.parse(str(normalized), strict=True)
                assert str(reparsed.simplify()) == str(normalized)
                assert all(row.same for row in truth_rows(parsed, reparsed))

    def test_alias_reordering_is_accepted_because_keys_and_decision_stay_same(self):
        """Explain why a reordered alias spelling is still granted the same policy."""
        licensing = policy_licensing()
        raw = "GPLv2 OR Expat"
        canonical = "MIT OR GPL-2.0-only"

        parsed = licensing.parse(raw, strict=True)
        twin = licensing.parse(canonical, strict=True)

        # Before normalization, the two parse trees differ only in operand order.
        assert str(parsed) != str(twin)
        assert str(parsed) == "GPL-2.0-only OR MIT"
        assert str(twin) == "MIT OR GPL-2.0-only"

        # The leaves are already the same canonical keys: aliases are resolved
        # during parsing, so reordering does not change which licenses are used.
        assert leaf_identities(parsed) == [
            ("GPL-2.0-only", None),
            ("MIT", None),
        ]

        # Normalization sorts commutative operands, so both spellings converge.
        assert str(parsed.simplify()) == str(twin.simplify())
        assert str(parsed.simplify()) == "GPL-2.0-only OR MIT"

        # The independent decision is identical on every assignment.
        assert all(row.same for row in truth_rows(parsed, twin))

    def test_with_ownership_change_branches_apart_from_the_real_and_or_tree(self):
        """Locate the first actual truth row where moving WITH changes the decision."""
        licensing = policy_licensing()
        left = licensing.parse("MIT WITH Classpath exception OR GPL-2.0", strict=True)
        right = licensing.parse("MIT OR GPL-2.0 WITH Classpath-2.0", strict=True)

        # Changing the owner keeps the same three leaves but builds a different tree.
        assert leaf_identities(left) == [
            ("GPL-2.0-only", None),
            ("MIT", "Classpath-exception-2.0"),
        ]
        assert leaf_identities(right) == [
            ("GPL-2.0-only", "Classpath-exception-2.0"),
            ("MIT", None),
        ]
        assert str(left.simplify()) == "GPL-2.0-only OR MIT WITH Classpath-exception-2.0"
        assert str(right.simplify()) == "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"

        rows = truth_rows(left, right)
        differing = [row for row in rows if not row.same]
        assert differing, "Expected the two WITH owners to disagree on some branch"

        # The first actual branch that changes evaluates only MIT as granted:
        # left = (MIT WITH exception) OR GPL-2.0
        # right = MIT OR (GPL-2.0 WITH exception)
        first = differing[0]
        assert first.assignment == {
            ("GPL-2.0-only", "Classpath-exception-2.0"): False,
            ("GPL-2.0-only", None): False,
            ("MIT", "Classpath-exception-2.0"): False,
            ("MIT", None): True,
        }
        assert first.left is False
        assert first.right is True

        # The independent policy decision, not the rendering, is what differs.
        assert evaluate_policy(left, first.assignment) is False
        assert evaluate_policy(right, first.assignment) is True

    def test_minimum_samples_are_reviewable_in_isolation(self):
        """Each generated sample must render and re-parse on its own."""
        licensing = policy_licensing()
        for case in generate_policy_cases(seed=POLICY_SEED):
            with self.subTest(case=case):
                normalized = str(licensing.parse(case.raw, strict=True).simplify())
                reparsed = licensing.parse(normalized, strict=True)
                assert str(reparsed.simplify()) == normalized
