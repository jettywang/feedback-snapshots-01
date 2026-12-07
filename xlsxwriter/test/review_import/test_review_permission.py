###############################################################################
#
# Permission regression tests for the review service import path: from real
# generated XlsxWriter artifacts to the import judgment that decides which
# partner backfill edits may enter the application write.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import unittest

from .review_permission_kit import (
    APPROVED_ONLY_CHANGES,
    CONSISTENT,
    INHERITED,
    MERGE_REF,
    OVERWIDE,
    REVIEW_TOUCHING_CHANGES,
    VARIANTS,
    PackageInspector,
    SheetProtectionStandIn,
    build_workbook,
    diff_cell_values,
    expand_sqref,
    judge_import,
)

BACKFILLS = {
    "approved_only": APPROVED_ONLY_CHANGES,
    "with_review": REVIEW_TOUCHING_CHANGES,
}

# Pinned expectations: (admitted, rejected) per generated artifact and
# backfill. They are anchored to the saved package records by
# test_expectations_are_anchored_to_saved_package.
EXPECTED_DECISIONS = {
    # Consistent marks: approved edits pass, review edits are rejected.
    (CONSISTENT, "approved_only"): ({"B4", "C6", "B10"}, set()),
    # E4 is locked and unregistered; E10 carries the merge's unlocked style
    # but lies outside the registered ranges.
    (CONSISTENT, "with_review"): ({"B4"}, {"E4", "E10"}),
    (OVERWIDE, "approved_only"): ({"B4", "C6", "B10"}, set()),
    # The over-wide range cannot unlock the locked review style of E4, but
    # it wrongly admits E10, which inherits the merge's unlocked style.
    (OVERWIDE, "with_review"): ({"B4", "E10"}, {"E4"}),
    # Inherited plain style: the editable bit is lost, so even approved
    # cells fail closed. The merged remark keeps its explicit mark.
    (INHERITED, "approved_only"): ({"B10"}, {"B4", "C6"}),
    (INHERITED, "with_review"): (set(), {"B4", "E4", "E10"}),
}


def apply_to_application(template_values, changes, admitted):
    """Simulate the application write: only admitted fields are stored."""
    state = dict(template_values)
    for cell in admitted:
        state[cell] = changes[cell][1]

    return state


class TestReviewPermissionRegression(unittest.TestCase):
    """End to end permission regression over real generated packages."""

    def _generate(self, variant, changes=None, protect=True):
        template_bytes = build_workbook(variant, protect=protect)
        backfill_bytes = build_workbook(variant, overrides=changes, protect=protect)
        inspector = PackageInspector(template_bytes)
        diff = diff_cell_values(template_bytes, backfill_bytes)

        return inspector, diff

    def test_package_records_match_generation(self):
        """The saved packages carry the intended protection signals."""
        for variant in VARIANTS:
            inspector, _ = self._generate(variant)

            # Sheet protection is on for every artifact, as a UI hint.
            self.assertTrue(inspector.sheet_protected)

            # The registered editable ranges are recorded in the package.
            expected = ["B3:C8", "B10:C10"]
            if variant == OVERWIDE:
                expected = ["B3:F8", "B10:F10"]
            self.assertEqual(inspector.registered_ranges, expected)

            # The merged remark cell spans from the detail area (column B)
            # into the review area (column E).
            self.assertIn(MERGE_REF, inspector.merged_refs)
            merged_cells = expand_sqref(MERGE_REF)
            self.assertIn("B10", merged_cells)
            self.assertIn("E10", merged_cells)

            # The style editable bit: explicit on the detail cells unless
            # the plain style is inherited, never on the review cells, and
            # inherited by the merge-covered cells from the merge format.
            if variant == INHERITED:
                self.assertNotIn("B4", inspector.unlocked_cells)
            else:
                self.assertIn("B4", inspector.unlocked_cells)
            self.assertNotIn("E4", inspector.unlocked_cells)
            self.assertIn("E10", inspector.unlocked_cells)

    def test_backfill_diff_is_exact(self):
        """The local backfills only change the intended cells."""
        for variant in VARIANTS:
            for name, payload in BACKFILLS.items():
                inspector, diff = self._generate(variant, changes=payload)
                self.assertEqual(
                    set(diff),
                    set(payload),
                    f"{variant}/{name}: unexpected backfill diff",
                )
                # Every changed field has a cell record in the template.
                for cell in diff:
                    self.assertIn(
                        cell, inspector.cell_values, f"{variant}/{name}: {cell}"
                    )

    def test_expectations_are_anchored_to_saved_package(self):
        """The pinned expectations follow from the actual style and range
        records saved in each package, not from the generator's intent."""
        for variant in VARIANTS:
            for name, payload in BACKFILLS.items():
                inspector, diff = self._generate(variant, changes=payload)
                admitted, rejected = EXPECTED_DECISIONS[(variant, name)]

                for cell in admitted:
                    self.assertIn(cell, diff)
                    self.assertIn(
                        cell,
                        inspector.editable_cells,
                        f"{variant}/{name}: {cell} not editable per package",
                    )
                for cell in rejected:
                    self.assertIn(cell, diff)
                    self.assertNotIn(
                        cell,
                        inspector.editable_cells,
                        f"{variant}/{name}: {cell} editable per package",
                    )

    def test_import_judgment_admits_and_rejects(self):
        """The import judgment admits and rejects the expected fields."""
        for variant in VARIANTS:
            for name, payload in BACKFILLS.items():
                inspector, diff = self._generate(variant, changes=payload)
                admitted, rejected = judge_import(inspector, set(diff))
                expected_admitted, expected_rejected = EXPECTED_DECISIONS[
                    (variant, name)
                ]

                self.assertEqual(
                    admitted, expected_admitted, f"{variant}/{name}: admitted"
                )
                self.assertEqual(
                    rejected, expected_rejected, f"{variant}/{name}: rejected"
                )

    def test_application_write_contains_only_admitted_fields(self):
        """Only admitted fields enter the application write."""
        for variant in VARIANTS:
            for name, payload in BACKFILLS.items():
                inspector, diff = self._generate(variant, changes=payload)
                admitted, rejected = judge_import(inspector, set(diff))

                state = apply_to_application(inspector.cell_values, diff, admitted)

                for cell in admitted:
                    self.assertEqual(state[cell], diff[cell][1])
                for cell in rejected:
                    self.assertEqual(state[cell], diff[cell][0])

    def test_sheet_protection_switch_is_only_a_hint(self):
        """Every artifact is sheet protected, yet approved edits pass."""
        for variant in (CONSISTENT, OVERWIDE):
            inspector, diff = self._generate(variant, changes=APPROVED_ONLY_CHANGES)
            self.assertTrue(inspector.sheet_protected)

            admitted, _ = judge_import(inspector, set(diff))
            self.assertTrue(admitted, f"{variant}: protection decided the sheet")

    def test_sheet_protection_stand_in_is_detected(self):
        """A stand-in judging whole sheets by the protection switch alone
        disagrees with the package records and is caught by this regression."""
        # On a protected sheet the stand-in rejects everything, including
        # approved edits that the package records mark as editable.
        for variant in VARIANTS:
            inspector, diff = self._generate(variant, changes=APPROVED_ONLY_CHANGES)
            expected_admitted, _ = EXPECTED_DECISIONS[(variant, "approved_only")]

            stand_in_admitted, _ = SheetProtectionStandIn.judge_import(
                inspector, set(diff)
            )

            self.assertNotEqual(stand_in_admitted, expected_admitted)
            self.assertTrue(expected_admitted - stand_in_admitted)

        # On an unprotected sheet the stand-in admits everything, including
        # review cells that the package records mark as not editable.
        inspector, diff = self._generate(
            CONSISTENT, changes=REVIEW_TOUCHING_CHANGES, protect=False
        )
        self.assertFalse(inspector.sheet_protected)

        stand_in_admitted, _ = SheetProtectionStandIn.judge_import(inspector, set(diff))

        self.assertEqual(stand_in_admitted, set(diff))
        self.assertIn("E4", stand_in_admitted)
        self.assertNotIn("E4", inspector.editable_cells)


if __name__ == "__main__":
    unittest.main()
