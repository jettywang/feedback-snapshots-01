"""Closed-loop tests for the defined-name scope samples.

The tests import the sample builder and the audit module directly, so they
can run under ``unittest discover`` and ``pytest`` from the repository root
with only the standard library and XlsxWriter itself.
"""
from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from . import audit, contract, decision


class TestScopeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        contract.build(cls.root / "scope_default.xlsx")
        contract.build(cls.root / "scope_reordered.xlsx", contract.REORDERED)
        contract.build_mutated(cls.root / "scope_mutated.xlsx")
        contract.reorder_sheet_list(
            cls.root / "scope_default.xlsx",
            cls.root / "scope_sheetlist_reordered.xlsx",
            contract.REORDERED,
        )
        contract.build(
            cls.root / "scope_added_sheet.xlsx",
            contract.DEFAULT_ORDER,
            extra_sheets=("Archive",),
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _audit(self, name, probes):
        return audit.audit(str(self.root / name), probes)

    def test_sheet_positions_and_parts_track_order(self):
        default = self._audit("scope_default.xlsx", [])
        reordered = self._audit("scope_reordered.xlsx", [])
        self.assertEqual(
            [sheet.name for sheet in default.sheets],
            ["Operations", "Experiments", "Reference"],
        )
        self.assertEqual(
            [sheet.name for sheet in reordered.sheets],
            ["Reference", "Operations", "Experiments"],
        )
        # localSheetId is positional: the position of a named sheet changes
        # even though its part is still present under a new path.
        local_ids = {}
        for result in (default, reordered):
            for entry in result.names:
                if entry.local_sheet_id is not None:
                    local_ids.setdefault(entry.name, set()).add(
                        (result.sheets[entry.local_sheet_id].name, entry.text)
                    )
        self.assertEqual(
            local_ids["DataClass"],
            {
                ("Experiments", "Experiments!$A$2:$C$40"),
                ("Operations", "Operations!$A$2:$C$24"),
            },
        )
        self.assertEqual(default.problems, [])
        self.assertEqual(reordered.problems, [])

    def test_resolution_uses_local_scope_then_global_fallback(self):
        probes = [
            ("DataClass", "Operations"),
            ("DataClass", "Experiments"),
            ("DataClass", "Reference"),
        ]
        for filename in ("scope_default.xlsx", "scope_reordered.xlsx"):
            result = self._audit(filename, probes)
            resolved = {
                item.probe_sheet: (
                    item.entry.local_sheet_id,
                    item.entry.text,
                )
                for item in result.alignment
            }
            offset = 0 if filename == "scope_default.xlsx" else 1
            self.assertEqual(
                resolved,
                {
                    "Operations": (offset, "Operations!$A$2:$C$24"),
                    "Experiments": (offset + 1, "Experiments!$A$2:$C$40"),
                    "Reference": (None, "Reference!$A$2:$C$12"),
                },
            )

    def test_stale_index_is_detected(self):
        for filename, scope_position, range_sheet in (
            ("scope_mutated.xlsx", 2, "Reference"),
            ("scope_sheetlist_reordered.xlsx", 1, "Experiments"),
        ):
            result = self._audit(filename, [("DataClass", "Operations")])
            self.assertEqual(result.problems, [])
            self.assertEqual(len(result.alignment), 1)
            item = result.alignment[0]
            self.assertEqual(item.entry.local_sheet_id, scope_position)
            self.assertEqual(result.sheets[scope_position].name, "Operations")
            self.assertEqual(item.range_sheet, range_sheet)
        argv = [
            str(self.root / "scope_mutated.xlsx"),
            "--probe",
            "DataClass:Operations",
            "--require-alignment",
        ]
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(audit.main(argv), 1)
        self.assertIn("ALIGNMENT", captured.getvalue())

    def test_global_name_covers_sheets_without_local_definition(self):
        result = self._audit(
            "scope_added_sheet.xlsx", [("DataClass", "Archive")]
        )
        self.assertEqual(result.problems, [])
        self.assertEqual(len(result.alignment), 1)
        item = result.alignment[0]
        self.assertIsNone(item.entry.local_sheet_id)
        self.assertEqual(item.entry.text, "Reference!$A$2:$C$12")
        self.assertEqual(item.range_sheet, "Reference")

    def test_decision_table_distinguishes_carry_reconfirm_revoke(self):
        prior = [
            decision.Approval(
                "DataClass", "Operations", "Operations!$A$2:$C$24", "local"
            ),
            decision.Approval(
                "DataClass", "Experiments", "Experiments!$A$2:$C$40", "local"
            ),
            decision.Approval(
                "DataClass", "Reference", "Reference!$A$2:$C$12", "global"
            ),
        ]
        probes = [(a.name, a.sheet) for a in prior]
        reordered = self._audit("scope_reordered.xlsx", probes)
        carried = decision.decide(reordered, prior)
        self.assertEqual({d.status for d in carried.values()}, {decision.CARRY})

        stale = self._audit("scope_sheetlist_reordered.xlsx", probes)
        changed = decision.decide(stale, prior)
        for sheet in ("Reference", "Operations", "Experiments"):
            self.assertEqual(
                changed[("DataClass", sheet)].status, decision.RECONFIRM
            )

        removed = self._audit("scope_default.xlsx", [])
        revoked = decision.decide(
            removed,
            [decision.Approval("DataClass", "Archive", "Archive!$A$1", "local")],
        )
        self.assertEqual(revoked[("DataClass", "Archive")].status, decision.REVOKE)

    def test_added_sheet_keeps_global_fallback_but_not_a_prior_local_approval(self):
        result = self._audit(
            "scope_added_sheet.xlsx",
            [
                ("DataClass", "Operations"),
                ("DataClass", "Experiments"),
                ("DataClass", "Reference"),
                ("DataClass", "Archive"),
            ],
        )
        self.assertEqual(result.problems, [])
        prior = [
            decision.Approval(
                "DataClass", "Operations", "Operations!$A$2:$C$24", "local"
            ),
            decision.Approval(
                "DataClass", "Experiments", "Experiments!$A$2:$C$40", "local"
            ),
            decision.Approval(
                "DataClass", "Reference", "Reference!$A$2:$C$12", "global"
            ),
            decision.Approval(
                "DataClass", "Archive", "Archive!$A$1:$C$8", "local"
            ),
        ]
        decisions = decision.decide(result, prior)
        for sheet in ("Operations", "Experiments", "Reference"):
            self.assertEqual(decisions[("DataClass", sheet)].status, decision.CARRY)
        archive = decisions[("DataClass", "Archive")]
        self.assertEqual(archive.status, decision.RECONFIRM)
        self.assertEqual(archive.effective_scope, "global")
        self.assertEqual(archive.effective_range, "Reference!$A$2:$C$12")

    def test_samples_are_byte_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.xlsx"
            second = Path(tmp) / "b.xlsx"
            contract.build(first)
            contract.build(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_outputs_are_normal_zip_packages(self):
        for name in ("scope_default.xlsx", "scope_reordered.xlsx"):
            with zipfile.ZipFile(self.root / name) as zf:
                names = zf.namelist()
                self.assertIn("xl/workbook.xml", names)
                self.assertIn("xl/_rels/workbook.xml.rels", names)
                self.assertIn("[Content_Types].xml", names)
                self.assertNotIn("docProps/custom.xml", names)


if __name__ == "__main__":
    unittest.main()
