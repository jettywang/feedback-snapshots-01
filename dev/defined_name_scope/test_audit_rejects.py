"""Tests that the audit refuses ambiguous or unsafe packages.

Each case starts from the clean sample and rewrites one part, so a failure
names a single contract rule rather than a hand-built package.
"""
from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from . import audit, contract


def rewrite_package(source: Path, target: Path, part: str, transform) -> None:
    with zipfile.ZipFile(source) as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.filename == part:
                data = transform(data)
            new_info = zipfile.ZipInfo(info.filename, info.date_time)
            new_info.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(new_info, data)


def drop_part(source: Path, target: Path, part: str) -> None:
    with zipfile.ZipFile(source) as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.filename == part:
                continue
            new_info = zipfile.ZipInfo(info.filename, info.date_time)
            new_info.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(new_info, data)


class TestAuditRejects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        cls.clean = cls.root / "clean.xlsx"
        contract.build(cls.clean)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _mutated(self, part, transform, name="mutated.xlsx"):
        target = self.root / name
        rewrite_package(self.clean, target, part, transform)
        return target

    def _check(self, result, fragment):
        self.assertTrue(
            any(fragment in problem for problem in result.problems),
            msg=f"expected {fragment!r} in {result.problems!r}",
        )

    def test_out_of_range_local_sheet_id(self):
        def bump(data):
            return data.replace(b'localSheetId="1"', b'localSheetId="9"')

        result = audit.audit(str(self._mutated("xl/workbook.xml", bump)))
        self._check(result, "outside")

    def test_duplicate_local_definition(self):
        def duplicate(data):
            marker = b'<definedName name="DataClass" localSheetId="0">'
            index = data.index(marker)
            end = data.index(b"</definedName>", index) + len(b"</definedName>")
            extra = data[index:end]
            return data.replace(marker, extra + marker, 1)

        result = audit.audit(str(self._mutated("xl/workbook.xml", duplicate)))
        self._check(result, "duplicate definition")

    def test_duplicate_sheet_name_is_case_insensitive(self):
        def rename(data):
            return data.replace(b'name="Experiments"', b'name="operations"', 1)

        result = audit.audit(str(self._mutated("xl/workbook.xml", rename)))
        self._check(result, "case-insensitive")

    def test_duplicate_sheet_id(self):
        def rename(data):
            return data.replace(b'sheetId="2"', b'sheetId="1"', 1)

        result = audit.audit(str(self._mutated("xl/workbook.xml", rename)))
        self._check(result, "sheetId")

    def test_missing_sheet_part(self):
        target = self.root / "missing.xlsx"
        drop_part(self.clean, target, "xl/worksheets/sheet2.xml")
        result = audit.audit(str(target))
        self._check(result, "missing")

    def test_dtd_is_refused(self):
        def inject(data):
            return data.replace(
                b"<definedNames>",
                b'<!DOCTYPE x [<!ENTITY e "boom">]><definedNames>',
                1,
            )

        with self.assertRaises(audit.AuditError) as caught:
            audit.audit(str(self._mutated("xl/workbook.xml", inject)))
        self.assertIn("DTD", str(caught.exception))

    def test_hidden_user_name_is_flagged(self):
        def hide(data):
            return data.replace(
                b'<definedName name="DataClass" localSheetId="0">',
                b'<definedName name="DataClass" localSheetId="0" hidden="1">',
                1,
            )

        result = audit.audit(str(self._mutated("xl/workbook.xml", hide)))
        self._check(result, "hidden")

    def test_cli_exit_codes(self):
        def bump(data):
            return data.replace(b'localSheetId="1"', b'localSheetId="9"')

        bad = self._mutated("xl/workbook.xml", bump)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main([str(bad)]), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main([str(self.clean)]), 0)


if __name__ == "__main__":
    unittest.main()
