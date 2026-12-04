#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/license-expression for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#
"""
Regression suite for the two-list supply-chain license review.

The suite has three layers:

1. ``HandComputedBooleanTableTest`` checks a table of small boolean expressions
   whose results were computed by hand.  Each row is evaluated by:
   - the hand-written expected constant in the table (the independent result),
   - a tiny recursive-descent evaluator implemented in this test module that
     does NOT import the boolean engine,
   - the library parser/evaluator via the merged catalog.
   All three must agree.

2. ``TwoListBranchWitnessTest`` drives the reference two-list catalog through
   the headline scenarios.  The same canonical ``MIT`` name is an OR
   alternative in ``LIST-CHOICE`` and a required AND conjunct in
   ``LIST-JOINT``; the report must keep the selected branch and the referenced
   list/rule for every choice, including after expansion and rearrangement.

3. ``ReportPersistenceAndRecheckTest`` and
   ``OrdinarySymbolEquivalenceTest`` lock report round-tripping, re-audit
   stability, independent re-check of every witness from the verbatim
   originals, and the unchanged ordinary symbol equivalence behavior.
"""

import contextlib
import io
import json
import os
import re
import tempfile
from collections import namedtuple
from unittest import TestCase

from license_expression import ExpressionError
from license_expression import Licensing
from license_expression import LicenseSymbol

from license_expression.supply_chain import MATCH_COVERS
from license_expression.supply_chain import SupplyChainReviewError
from license_expression.supply_chain import AuditReport
from license_expression.supply_chain import LicenseList
from license_expression.supply_chain import MergedReviewCatalog
from license_expression.supply_chain import build_reference_catalog
from license_expression.supply_chain import read_report
from license_expression.supply_chain import write_report


# Canonical atom labels used by the hand-computed table.
MIT = "MIT"
APACHE = "Apache-2.0"
GPL = "GPL-2.0"
LGPL = "LGPL-2.1"
BSD = "BSD-3-Clause"
GPL_WITH_CE = "GPL-2.0 WITH Classpath-exception"

# Case-insensitive spelling -> canonical label for the independent oracle.
TABLE_ALIASES = {
    "mit": MIT,
    "apache-2.0": APACHE,
    "gpl-2.0": GPL,
    "lgpl-2.1": LGPL,
    "bsd-3-clause": BSD,
    "classpath-exception": "Classpath-exception",
}


# ---------------------------------------------------------------------------
# Independent boolean evaluator (deliberately separate from license_expression)
# ---------------------------------------------------------------------------

_BOOLEAN_TOKEN_RE = re.compile(r"[()]|[^\s()]+")


def boolean_tokens(expression):
    """Tokenize a license boolean expression into keywords/parens/leaves."""
    return _BOOLEAN_TOKEN_RE.findall(expression)


def independent_eval(expression, values, aliases=None):
    """
    Evaluate ``expression`` under a ``label -> bool`` assignment with a small
    hand-written recursive-descent parser.

    Precedence is AND before OR (matching the license-expression parser).
    ``LICENSE WITH EXCEPTION`` is folded into one atomic leaf label.  This
    evaluator is intentionally independent of the ``boolean``/
    ``license_expression`` engines so it can serve as the hand-checkable oracle.
    Missing assignment labels default to False.
    """
    tokens = boolean_tokens(expression)
    alias_map = {key.lower(): value for key, value in (aliases or TABLE_ALIASES).items()}
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def advance():
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def is_keyword(token, word):
        return token is not None and token.lower() == word

    def canonical_leaf(raw):
        return alias_map.get(raw.lower(), raw)

    def parse_leaf_label(first_token):
        parts = [first_token]
        if is_keyword(peek(), "with"):
            advance()  # consume WITH
            exception_token = advance()
            if exception_token is None or exception_token.lower() in (
                "and",
                "or",
                "with",
                "(",
                ")",
            ):
                raise AssertionError(f"Malformed WITH sub-expression in: {expression!r}")
            parts.append(exception_token)
        if len(parts) == 2:
            license_label = canonical_leaf(parts[0])
            exception_label = canonical_leaf(parts[1])
            return f"{license_label} WITH {exception_label}"
        return canonical_leaf(parts[0])

    def parse_factor():
        token = advance()
        if token is None:
            raise AssertionError(f"Unexpected end of expression: {expression!r}")
        if token == "(":
            value = parse_or()
            closing = advance()
            if closing != ")":
                raise AssertionError(f"Missing closing parenthesis in: {expression!r}")
            return value
        if token == ")" or token.lower() in ("and", "or", "with"):
            raise AssertionError(f"Unexpected token {token!r} in: {expression!r}")
        label = parse_leaf_label(token)
        return bool(values.get(label, False))

    def parse_and():
        result = parse_factor()
        while is_keyword(peek(), "and"):
            advance()
            rhs = parse_factor()
            # Both sides are already parsed; combine values without the
            # short-circuit skipping the parser on a falsy/true left result.
            result = bool(result) and bool(rhs)
        return result

    def parse_or():
        result = parse_and()
        while is_keyword(peek(), "or"):
            advance()
            rhs = parse_and()
            result = bool(result) or bool(rhs)
        return result

    result = parse_or()
    if position != len(tokens):
        raise AssertionError(f"Unparsed trailing tokens {tokens[position:]} in: {expression!r}")
    return result


def library_eval(catalog, expression, assignment):
    """Evaluate ``expression`` with the library boolean engine under assignment."""
    parsed = catalog.parse(expression)
    leaves = catalog.licensing.license_symbols(parsed, unique=False, decompose=False)
    kwargs = {str(leaf): bool(assignment.get(str(leaf), False)) for leaf in leaves}
    return bool(parsed(**kwargs))


# ---------------------------------------------------------------------------
# Hand-computed table: every expected value was worked out on paper.
# ---------------------------------------------------------------------------

HandCase = namedtuple("HandCase", "case_id expression assignment expected hand_check")


HAND_COMPUTED_BOOLEAN_CASES = [
    HandCase(
        "T01-bare-mit-true",
        "MIT",
        {MIT: True},
        True,
        "A single true atom is true.",
    ),
    HandCase(
        "T02-bare-mit-false",
        "MIT",
        {MIT: False},
        False,
        "A single false atom is false.",
    ),
    HandCase(
        "T03-or-picks-mit",
        "MIT OR Apache-2.0",
        {MIT: True, APACHE: False},
        True,
        "OR: the MIT alternative is true, so the choice rule is satisfied by MIT.",
    ),
    HandCase(
        "T04-or-picks-apache",
        "MIT OR Apache-2.0",
        {MIT: False, APACHE: True},
        True,
        "OR: the Apache-2.0 alternative is true.",
    ),
    HandCase(
        "T05-or-both-false",
        "MIT OR Apache-2.0",
        {MIT: False, APACHE: False},
        False,
        "OR with neither branch true is false.",
    ),
    HandCase(
        "T06-and-both-true",
        "MIT AND GPL-2.0",
        {MIT: True, GPL: True},
        True,
        "AND: both jointly required licenses are present.",
    ),
    HandCase(
        "T07-and-mit-only",
        "MIT AND GPL-2.0",
        {MIT: True, GPL: False},
        False,
        "AND: MIT alone does not meet the mandatory GPL-2.0 conjunct.",
    ),
    HandCase(
        "T08-and-gpl-only",
        "MIT AND GPL-2.0",
        {MIT: False, GPL: True},
        False,
        "AND: GPL alone does not meet the mandatory MIT conjunct.",
    ),
    HandCase(
        "T09-nested-mit-gpl",
        "(MIT OR Apache-2.0) AND GPL-2.0",
        {MIT: True, APACHE: False, GPL: True},
        True,
        "Distributed path MIT AND GPL-2.0 is fully true.",
    ),
    HandCase(
        "T10-nested-apache-gpl",
        "(MIT OR Apache-2.0) AND GPL-2.0",
        {MIT: False, APACHE: True, GPL: True},
        True,
        "Distributed path Apache-2.0 AND GPL-2.0 is fully true.",
    ),
    HandCase(
        "T11-nested-gpl-missing",
        "(MIT OR Apache-2.0) AND GPL-2.0",
        {MIT: True, APACHE: True, GPL: False},
        False,
        "The shared GPL-2.0 conjunct is false regardless of the OR choice.",
    ),
    HandCase(
        "T12-nested-no-or-branch",
        "(MIT OR Apache-2.0) AND GPL-2.0",
        {MIT: False, APACHE: False, GPL: True},
        False,
        "GPL is present but neither OR alternative is.",
    ),
    HandCase(
        "T13-or-with-joint-right",
        "MIT OR (Apache-2.0 AND GPL-2.0)",
        {MIT: False, APACHE: True, GPL: True},
        True,
        "The right-hand joint branch Apache AND GPL is true.",
    ),
    HandCase(
        "T14-or-joint-right-incomplete",
        "MIT OR (Apache-2.0 AND GPL-2.0)",
        {MIT: False, APACHE: True, GPL: False},
        False,
        "The right joint branch lacks GPL and the MIT branch is false.",
    ),
    HandCase(
        "T15-or-left-alone",
        "MIT OR (Apache-2.0 AND GPL-2.0)",
        {MIT: True, APACHE: False, GPL: False},
        True,
        "The left MIT alternative is true even though the right joint branch is false.",
    ),
    HandCase(
        "T16-dnf-second-term",
        "(MIT AND GPL-2.0) OR (Apache-2.0 AND GPL-2.0)",
        {MIT: False, APACHE: True, GPL: True},
        True,
        "The second DNF term (Apache AND GPL) matches; this is the expanded "
        "form of T10's nested rule.",
    ),
    HandCase(
        "T17-dnf-first-term",
        "(MIT AND GPL-2.0) OR (Apache-2.0 AND GPL-2.0)",
        {MIT: True, APACHE: False, GPL: True},
        True,
        "The first DNF term (MIT AND GPL) matches; expansion of T09.",
    ),
    HandCase(
        "T18-dnf-gpl-missing",
        "(MIT AND GPL-2.0) OR (Apache-2.0 AND GPL-2.0)",
        {MIT: True, APACHE: True, GPL: False},
        False,
        "Every DNF term needs GPL; it is false.",
    ),
    HandCase(
        "T19-with-composite-branch",
        "GPL-2.0 WITH Classpath-exception OR MIT",
        {GPL_WITH_CE: True, MIT: False},
        True,
        "The WITH composite is one atomic branch and is true.",
    ),
    HandCase(
        "T20-with-other-or-branch",
        "GPL-2.0 WITH Classpath-exception OR MIT",
        {GPL_WITH_CE: False, MIT: True},
        True,
        "The plain MIT OR branch is true while the WITH composite is absent.",
    ),
    HandCase(
        "T21-with-or-both-absent",
        "GPL-2.0 WITH Classpath-exception OR MIT",
        {GPL_WITH_CE: False, MIT: False},
        False,
        "Neither the WITH branch nor MIT is true.",
    ),
    HandCase(
        "T22-with-and-mit-joint",
        "GPL-2.0 WITH Classpath-exception AND MIT",
        {GPL_WITH_CE: True, MIT: True},
        True,
        "The WITH composite and MIT are jointly satisfied.",
    ),
    HandCase(
        "T23-bare-gpl-does-not-satisfy-with",
        "GPL-2.0 WITH Classpath-exception AND MIT",
        {GPL_WITH_CE: False, MIT: True},
        False,
        "A bare GPL-2.0 presence does not make the WITH composite atom true; "
        "the exception clause is mandatory.",
    ),
    HandCase(
        "T24-rearranged-alias-choice",
        "apache-2.0 OR mit",
        {APACHE: True, MIT: False},
        True,
        "Lowercase alias spelling and swapped order still select Apache; "
        "canonicalization and commutativity preserve the hand result.",
    ),
    HandCase(
        "T25-rearranged-nested",
        "GPL-2.0 AND (Apache-2.0 OR MIT)",
        {GPL: True, APACHE: False, MIT: True},
        True,
        "Reordered/parenthesized form of T09: GPL plus the MIT OR alternative.",
    ),
    HandCase(
        "T26-dnf-precedence-rearrange",
        "MIT AND GPL-2.0 OR Apache-2.0 AND GPL-2.0",
        {MIT: False, APACHE: True, GPL: True},
        True,
        "AND binds tighter than OR, so this is the DNF of the nested rule; "
        "the Apache/GPL term is true.",
    ),
    HandCase(
        "T27-bsd-with-nested-choice",
        "BSD-3-Clause AND (MIT OR LGPL-2.1)",
        {BSD: True, MIT: False, LGPL: True},
        True,
        "BSD is mandatory and the LGPL OR alternative is selected.",
    ),
    HandCase(
        "T28-bsd-mandatory-missing",
        "BSD-3-Clause AND (MIT OR LGPL-2.1)",
        {BSD: False, MIT: True, LGPL: False},
        False,
        "The BSD conjunct is false even though the MIT alternative is true.",
    ),
]


class HandComputedBooleanTableTest(TestCase):
    """The hand-computed table must agree with both independent evaluators."""

    @classmethod
    def setUpClass(cls):
        cls.catalog = build_reference_catalog()

    def test_table_ids_are_unique_and_complete(self):
        ids = [case.case_id for case in HAND_COMPUTED_BOOLEAN_CASES]
        self.assertEqual(len(ids), len(set(ids)))
        # The two role scenarios and the WITH/expansion edge cases are covered.
        joined = "\n".join(case.expression for case in HAND_COMPUTED_BOOLEAN_CASES)
        self.assertIn("MIT OR Apache-2.0", joined)
        self.assertIn("MIT AND GPL-2.0", joined)
        self.assertIn("WITH Classpath-exception", joined)

    def test_each_row_hand_result_matches_oracle_and_library(self):
        for case in HAND_COMPUTED_BOOLEAN_CASES:
            with self.subTest(case=case.case_id, expression=case.expression):
                oracle_result = independent_eval(case.expression, case.assignment)
                library_result = library_eval(self.catalog, case.expression, case.assignment)
                self.assertEqual(
                    oracle_result,
                    case.expected,
                    msg=(
                        f"Independent oracle disagrees with hand result for {case.case_id}: "
                        f"{case.hand_check}"
                    ),
                )
                self.assertEqual(
                    library_result,
                    case.expected,
                    msg=f"Library engine disagrees with hand result for {case.case_id}",
                )
                self.assertEqual(
                    oracle_result,
                    library_result,
                    msg=f"Independent oracle and library engine disagree for {case.case_id}",
                )


def selection_keys(report):
    """Return comparable witness keys: (list, rule, term index, labels)."""
    return [
        (match.list_id, match.rule_id, match.rule_term_index, match.condition_labels)
        for match in report.selected_paths
    ]


def build_scenario_reports(catalog):
    """Run the headline declarations and return {scenario_id: report}."""
    declarations = {
        "mit-choice": "MIT",
        "apache-choice": "Apache-2.0",
        "mit-and-gpl-joint": "MIT AND GPL-2.0",
        "lgpl-and-gpl-expanded": "LGPL-2.1 AND GPL-2.0",
        "with-ce-and-mit": "GPL-2.0 WITH Classpath-exception AND MIT",
        "gpl-and-mit-no-exception": "GPL-2.0 AND MIT",
        "declaration-or-choice": "MIT OR Apache-2.0",
    }
    return {
        scenario_id: catalog.audit(declaration) for scenario_id, declaration in declarations.items()
    }


class TwoListBranchWitnessTest(TestCase):
    """Same-name MIT: OR choice in one list vs AND requirement in the other."""

    @classmethod
    def setUpClass(cls):
        cls.catalog = build_reference_catalog()
        cls.reports = build_scenario_reports(cls.catalog)

    def test_catalog_merges_two_lists_with_one_canonical_mit(self):
        self.assertEqual(
            [lst.list_ref.list_id for lst in self.catalog.lists],
            ["LIST-CHOICE", "LIST-JOINT"],
        )
        # Both lists declare MIT; the merged vocabulary keeps exactly one
        # canonical MIT symbol while rules keep their separate provenance.
        self.assertEqual(len(self.catalog.licensing.known_symbols), 5)
        mit_symbol = self.catalog.licensing.known_symbols["MIT"]
        self.assertIn("mit", mit_symbol.aliases)
        self.assertEqual(
            [rule.rule_id for lst in self.catalog.lists for rule in lst.rules],
            [
                "CHOICE-MIT-APACHE",
                "CHOICE-REARRANGED",
                "JOINT-MIT-GPL",
                "JOINT-REARRANGED",
                "EXPAND-MITORLGPL-AND-GPL",
                "WITH-GPLCE-AND-MIT",
            ],
        )

    def test_same_name_mit_as_or_choice_selects_exact_choice_branches(self):
        report = self.reports["mit-choice"]
        self.assertTrue(report.approved)
        self.assertEqual(report.approved_list_ids, ["LIST-CHOICE"])
        self.assertEqual(
            selection_keys(report),
            [
                ("LIST-CHOICE", "CHOICE-MIT-APACHE", 0, ("MIT",)),
                ("LIST-CHOICE", "CHOICE-REARRANGED", 1, ("MIT",)),
            ],
        )

        first, rearranged = report.selected_paths
        # The selected branch and its source list/rule are preserved verbatim.
        self.assertEqual(first.list_name, "OSPO 开源任选清单")
        self.assertEqual(first.rule_expression, "MIT OR Apache-2.0")
        self.assertEqual(first.selected_branch, "MIT")
        self.assertEqual(first.conditions[0].tree_path, (0,))
        self.assertEqual(first.declaration_expression, "MIT")

        # After rearrangement (Apache first, lowercase alias mit), the same
        # logical MIT branch is now at original-tree coordinate 1 and the
        # reference still points at the current original text.
        self.assertEqual(rearranged.rule_expression, "Apache-2.0 OR mit")
        self.assertEqual(rearranged.selected_branch, "MIT")
        self.assertEqual(rearranged.conditions[0].tree_path, (1,))
        self.assertEqual(rearranged.conditions[0].label, MIT)

        # The joint list does NOT approve a bare MIT: its AND rule names the
        # missing GPL-2.0 conjunct, so flat symbol presence cannot over-approve.
        joint_audit = report.list_audits[1]
        self.assertEqual(joint_audit.list_ref.list_id, "LIST-JOINT")
        self.assertFalse(joint_audit.matched)
        joint_rule = next(
            rule_audit
            for rule_audit in joint_audit.rule_audits
            if rule_audit.rule.rule_id == "JOINT-MIT-GPL"
        )
        self.assertEqual(joint_rule.status, "unmet")
        self.assertEqual(joint_rule.gaps[0].missing, ("GPL-2.0",))
        self.assertEqual(joint_rule.gaps[0].branch_expression, "MIT AND GPL-2.0")

    def test_apache_choice_swap_coordinates(self):
        report = self.reports["apache-choice"]
        self.assertEqual(report.approved_list_ids, ["LIST-CHOICE"])
        self.assertEqual(
            selection_keys(report),
            [
                ("LIST-CHOICE", "CHOICE-MIT-APACHE", 1, (APACHE,)),
                ("LIST-CHOICE", "CHOICE-REARRANGED", 0, (APACHE,)),
            ],
        )
        self.assertEqual(report.selected_paths[0].conditions[0].tree_path, (1,))
        self.assertEqual(report.selected_paths[1].conditions[0].tree_path, (0,))

    def test_same_name_mit_as_and_requirement_selects_joint_paths(self):
        report = self.reports["mit-and-gpl-joint"]
        self.assertTrue(report.approved)
        # Only the joint list corresponds to the declared conjunction; the
        # OR-choice list must not claim the MIT alternative.
        self.assertEqual(report.approved_list_ids, ["LIST-JOINT"])
        self.assertEqual(
            selection_keys(report),
            [
                ("LIST-JOINT", "JOINT-MIT-GPL", 0, ("MIT", "GPL-2.0")),
                ("LIST-JOINT", "JOINT-REARRANGED", 0, ("GPL-2.0", "MIT")),
                ("LIST-JOINT", "EXPAND-MITORLGPL-AND-GPL", 0, ("MIT", "GPL-2.0")),
            ],
        )

        canonical, rearranged, expanded = report.selected_paths
        self.assertEqual(canonical.selected_branch, "MIT AND GPL-2.0")
        self.assertEqual(
            [condition.tree_path for condition in canonical.conditions],
            [(0,), (1,)],
        )
        self.assertEqual(canonical.rule_expression, "MIT AND GPL-2.0")

        # Rearranged rule keeps its own original condition order and coords.
        self.assertEqual(rearranged.selected_branch, "GPL-2.0 AND MIT")
        self.assertEqual(
            [condition.label for condition in rearranged.conditions],
            [GPL, MIT],
        )
        self.assertEqual(
            [condition.tree_path for condition in rearranged.conditions],
            [(0,), (1,)],
        )

        # Expansion of (MIT OR LGPL) AND GPL yields the MIT AND GPL path with
        # coordinates reaching into the nested OR branch.
        self.assertEqual(expanded.rule_expression, "(MIT OR LGPL-2.1) AND GPL-2.0")
        self.assertEqual(expanded.selected_branch, "MIT AND GPL-2.0")
        self.assertEqual(
            [condition.tree_path for condition in expanded.conditions],
            [(0, 0), (1,)],
        )

        # The choice list sees MIT but records GPL as an EXTRA declared
        # conjunct: the MIT here is jointly bound, not an OR selection.
        choice_audit = report.list_audits[0]
        self.assertFalse(choice_audit.matched)
        mit_choice_rule = next(
            rule_audit
            for rule_audit in choice_audit.rule_audits
            if rule_audit.rule.rule_id == "CHOICE-MIT-APACHE"
        )
        mit_gap = next(gap for gap in mit_choice_rule.gaps if gap.branch_expression == "MIT")
        self.assertEqual(mit_gap.missing, ())
        self.assertEqual(mit_gap.extra, ("GPL-2.0",))

    def test_expansion_alternative_lgpl_path(self):
        report = self.reports["lgpl-and-gpl-expanded"]
        self.assertEqual(
            selection_keys(report),
            [("LIST-JOINT", "EXPAND-MITORLGPL-AND-GPL", 1, ("LGPL-2.1", "GPL-2.0"))],
        )
        match = report.selected_paths[0]
        self.assertEqual(match.selected_branch, "LGPL-2.1 AND GPL-2.0")
        self.assertEqual(
            [condition.tree_path for condition in match.conditions],
            [(0, 1), (1,)],
        )

    def test_with_exception_is_one_atomic_condition(self):
        report = self.reports["with-ce-and-mit"]
        self.assertEqual(
            selection_keys(report),
            [("LIST-JOINT", "WITH-GPLCE-AND-MIT", 0, (GPL_WITH_CE, MIT))],
        )
        match = report.selected_paths[0]
        self.assertEqual(match.conditions[0].kind, "with")
        self.assertEqual(match.conditions[0].license_key, GPL)
        self.assertEqual(match.conditions[0].exception_key, "Classpath-exception")

        # The same declaration without the exception clause selects the plain
        # joint rules but NOT the WITH rule; the composite is not flattened.
        plain_report = self.reports["gpl-and-mit-no-exception"]
        self.assertNotIn(
            "WITH-GPLCE-AND-MIT",
            [key[1] for key in selection_keys(plain_report)],
        )
        with_rule = next(
            rule_audit
            for list_audit in plain_report.list_audits
            for rule_audit in list_audit.rule_audits
            if rule_audit.rule.rule_id == "WITH-GPLCE-AND-MIT"
        )
        self.assertEqual(with_rule.status, "unmet")
        self.assertEqual(with_rule.gaps[0].missing, (GPL_WITH_CE,))

    def test_or_declaration_maps_each_alternative_to_an_approved_branch(self):
        report = self.reports["declaration-or-choice"]
        self.assertEqual(report.approved_list_ids, ["LIST-CHOICE"])
        self.assertEqual(len(report.selected_paths), 4)
        keys = selection_keys(report)
        self.assertIn(("LIST-CHOICE", "CHOICE-MIT-APACHE", 0, (MIT,)), keys)
        self.assertIn(("LIST-CHOICE", "CHOICE-MIT-APACHE", 1, (APACHE,)), keys)
        self.assertIn(("LIST-CHOICE", "CHOICE-REARRANGED", 0, (APACHE,)), keys)
        self.assertIn(("LIST-CHOICE", "CHOICE-REARRANGED", 1, (MIT,)), keys)

    def test_covers_mode_allows_superset_declaration(self):
        exact_report = self.catalog.audit("MIT AND LGPL-2.1", mode="exact")
        self.assertFalse(exact_report.approved)
        covers_report = self.catalog.audit("MIT AND LGPL-2.1", mode=MATCH_COVERS)
        self.assertTrue(covers_report.approved)
        self.assertEqual(
            [key[1:] for key in selection_keys(covers_report)],
            [
                ("CHOICE-MIT-APACHE", 0, (MIT,)),
                ("CHOICE-REARRANGED", 1, (MIT,)),
            ],
        )

    def test_invalid_arguments_raise(self):
        with self.assertRaises(SupplyChainReviewError):
            self.catalog.audit("MIT", mode="bogus")
        with self.assertRaises(SupplyChainReviewError):
            self.catalog.audit("   ")
        with self.assertRaises(ExpressionError):
            self.catalog.audit("MIT AND")
        with self.assertRaises(SupplyChainReviewError):
            LicenseList("", "no id", ["MIT"])
        with self.assertRaises(SupplyChainReviewError):
            MergedReviewCatalog([])
        with self.assertRaises(SupplyChainReviewError):
            LicenseList("L", "L", [("R1", "MIT", "note", "too many")])


class ExpansionRearrangementTest(TestCase):
    """Expansion and rearrangement preserve per-rule path expectations."""

    @classmethod
    def setUpClass(cls):
        cls.catalog = build_reference_catalog()

    def path_label_sets(self, expression):
        return {term.labels for term in self.catalog.expand_paths(expression)}

    def test_or_rule_rearrangement_and_alias_share_paths(self):
        variants = [
            "MIT OR Apache-2.0",
            "Apache-2.0 OR MIT",
            "Apache-2.0 OR mit",
            "(MIT OR Apache-2.0)",
        ]
        expected = {frozenset({MIT}), frozenset({APACHE})}
        for expression in variants:
            with self.subTest(expression=expression):
                self.assertEqual(self.path_label_sets(expression), expected)

    def test_nested_rule_expansion_rearrangement_and_dnf_agree(self):
        variants = [
            "(MIT OR Apache-2.0) AND GPL-2.0",
            "GPL-2.0 AND (Apache-2.0 OR MIT)",
            "MIT AND GPL-2.0 OR Apache-2.0 AND GPL-2.0",
            "(GPL-2.0 AND MIT) OR (GPL-2.0 AND Apache-2.0)",
        ]
        expected = {frozenset({MIT, GPL}), frozenset({APACHE, GPL})}
        for expression in variants:
            with self.subTest(expression=expression):
                self.assertEqual(self.path_label_sets(expression), expected)

    def test_rearrangement_moves_tree_coordinates(self):
        original = self.catalog.expand_paths("(MIT OR Apache-2.0) AND GPL-2.0")
        rearranged = self.catalog.expand_paths("GPL-2.0 AND (Apache-2.0 OR MIT)")

        def mit_coordinate(paths):
            for term in paths:
                for condition in term.conditions:
                    if condition.label == MIT:
                        return condition.tree_path
            self.fail("MIT condition not found")

        self.assertEqual(mit_coordinate(original), (0, 0))
        self.assertEqual(mit_coordinate(rearranged), (1, 1))


class ReportPersistenceAndRecheckTest(TestCase):
    """The report must keep branch + list references through write/read."""

    @classmethod
    def setUpClass(cls):
        cls.catalog = build_reference_catalog()
        cls.report = cls.catalog.audit("MIT AND GPL-2.0")

    def test_json_roundtrip_preserves_selected_branches_and_lists(self):
        payload = json.loads(json.dumps(self.report.to_dict(), ensure_ascii=False))
        restored = AuditReport.from_dict(payload)
        self.assertEqual(restored.selected_signature, self.report.selected_signature)
        self.assertEqual(restored.declaration_original, "MIT AND GPL-2.0")
        # Chinese list names and verbatim rule text survive JSON transport.
        raw_json = json.dumps(self.report.to_dict(), ensure_ascii=False)
        self.assertIn("法务共担清单", raw_json)
        self.assertIn("(MIT OR LGPL-2.1) AND GPL-2.0", raw_json)
        for original, restored_match in zip(self.report.selected_paths, restored.selected_paths):
            self.assertEqual(restored_match.list_id, original.list_id)
            self.assertEqual(restored_match.list_name, original.list_name)
            self.assertEqual(restored_match.rule_id, original.rule_id)
            self.assertEqual(restored_match.selected_branch, original.selected_branch)
            self.assertEqual(restored_match.condition_labels, original.condition_labels)
            self.assertEqual(
                [c.tree_path for c in restored_match.conditions],
                [c.tree_path for c in original.conditions],
            )

    def test_write_and_read_report_file(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            report_path = os.path.join(tmp_dir, "supply-chain-audit.json")
            write_report(report_path, self.report)
            reread = read_report(report_path)
            self.assertEqual(reread.selected_signature, self.report.selected_signature)
            self.assertTrue(os.path.getsize(report_path) > 0)

    def test_reaudit_from_originals_is_stable(self):
        reaudited = self.catalog.reaudit(self.report)
        self.assertEqual(reaudited.selected_signature, self.report.selected_signature)
        self.assertEqual(reaudited.match_mode, self.report.match_mode)

    def test_every_witness_rechecks_with_independent_oracle_on_originals(self):
        reports = build_scenario_reports(self.catalog)
        for scenario_id, report in reports.items():
            for match in report.selected_paths:
                assignment = {condition.label: True for condition in match.conditions}
                with self.subTest(scenario=scenario_id, rule=match.rule_id):
                    # The combination conditions re-evaluate the VERBATIM rule
                    # and declaration originals with the independent oracle.
                    self.assertTrue(
                        independent_eval(match.rule_expression, assignment, TABLE_ALIASES),
                        msg=(
                            f"Rule original {match.rule_expression!r} does not evaluate "
                            f"true under selected conditions {assignment}"
                        ),
                    )
                    self.assertTrue(
                        independent_eval(match.declaration_expression, assignment, TABLE_ALIASES),
                        msg=(
                            f"Declaration original {match.declaration_expression!r} does "
                            f"not evaluate true under selected conditions {assignment}"
                        ),
                    )
                    # And the library engine agrees on the same originals.
                    self.assertTrue(self.catalog.evaluate(match.rule_expression, assignment))
                    self.assertTrue(self.catalog.evaluate(match.declaration_expression, assignment))

    def test_demo_entry_renders_headline_report(self):
        from license_expression.supply_chain import _main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            _main()
        text = output.getvalue()
        self.assertIn("Supply-chain license audit", text)
        self.assertIn("APPROVED via 2 selected path(s)", text)
        self.assertIn("LIST-CHOICE", text)
        self.assertIn("LIST-JOINT", text)
        self.assertIn("法务共担清单", text)
        self.assertIn("CHOICE-REARRANGED", text)


class OrdinarySymbolEquivalenceTest(TestCase):
    """Ordinary symbol equivalence stays exactly as the upstream library defines."""

    def test_commutative_equivalence_after_simplify(self):
        licensing = Licensing()
        self.assertTrue(licensing.is_equivalent("MIT OR Apache-2.0", "Apache-2.0 OR MIT"))
        self.assertTrue(
            licensing.is_equivalent(
                "(MIT OR Apache-2.0) AND GPL-2.0",
                "GPL-2.0 AND (Apache-2.0 OR MIT)",
            )
        )

    def test_case_sensitive_keys_without_alias_table_are_distinct(self):
        licensing = Licensing()
        # Lock the ordinary behavior: bare symbols compare on their key text;
        # case normalization only happens through registered keys/aliases.
        self.assertFalse(licensing.is_equivalent("MIT", "mit"))

    def test_registered_alias_canonicalizes_equivalence(self):
        licensing = Licensing([LicenseSymbol("MIT", aliases=("mit",))])
        self.assertTrue(licensing.is_equivalent("mit", "MIT"))

    def test_structural_contains_behavior_unchanged(self):
        licensing = Licensing()
        expression = "(MIT OR Apache-2.0) AND GPL-2.0"
        self.assertTrue(licensing.contains(expression, "GPL-2.0"))
        self.assertTrue(licensing.contains(expression, "MIT OR Apache-2.0"))
        self.assertFalse(licensing.contains(expression, "MIT"))

    def test_existing_core_suite_api_still_imports(self):
        # The review module builds only on the public Licensing API.
        licensing = Licensing(symbols=["MIT", "Apache-2.0"])
        parsed = licensing.parse("MIT OR Apache-2.0")
        self.assertEqual(parsed.render(template="{symbol.key}"), "MIT OR Apache-2.0")
        self.assertEqual(licensing.license_keys(parsed), ["MIT", "Apache-2.0"])
