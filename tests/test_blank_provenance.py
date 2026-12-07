"""Regression tests for distinguishing formatted blanks, merge interiors and
layout padding. See also ``scripts/blank_provenance.py``.
"""
import os
import shutil
import tempfile
from unittest import TestCase

import xlrd

from .blank_provenance_fixture import build_bytes


class TestBlankProvenance(TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.mkdtemp()
        cls.path = os.path.join(cls.tempdir, 'blank_provenance.xls')
        with open(cls.path, 'wb') as f:
            f.write(build_bytes())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tempdir)

    def open(self, formatting_info=False, ragged_rows=False):
        return xlrd.open_workbook(
            self.path,
            formatting_info=formatting_info,
            ragged_rows=ragged_rows,
        ).sheet_by_index(0)

    def test_equal_width_hides_all_three_as_empty(self):
        sheet = self.open()
        # Without formatting_info, merged-cell records are skipped and
        # BLANK records are ignored; every "blank" is padded as EMPTY.
        self.assertEqual(sheet.merged_cells, [])
        self.assertEqual(
            [sheet.row_len(r) for r in range(sheet.nrows)], [4, 4, 4],
        )
        for rowx, colx in [(0, 1), (0, 3), (2, 2), (2, 3)]:
            self.assertEqual(sheet.cell_type(rowx, colx), xlrd.XL_CELL_EMPTY)
            self.assertEqual(sheet.cell_value(rowx, colx), '')
            self.assertIsNone(sheet.cell(rowx, colx).xf_index)

    def test_ragged_rows_remove_padding_but_keep_real_blanks(self):
        sheet = self.open(ragged_rows=True)
        self.assertEqual(
            [sheet.row_len(r) for r in range(sheet.nrows)], [1, 4, 2],
        )
        # Row 0 has no records beyond A1, so B1/C1/D1 are simply absent,
        # even though they are inside or beside a merge.
        self.assertEqual(sheet.row_values(0), ['2026 Q4 Finance Summary'])
        # Row 2 is genuinely missing C3/D3.
        self.assertEqual(sheet.row_values(2), ['Travel', 1200.5])
        with self.assertRaises(IndexError):
            sheet.cell(2, 2)

    def test_formatting_info_recovers_record_level_blanks(self):
        sheet = self.open(formatting_info=True, ragged_rows=True)
        self.assertEqual(sheet.merged_cells, [(0, 1, 0, 3)])
        # Row 0 records B1/C1/D1 as BLANK, so even ragged row 0 stays length 4.
        self.assertEqual([sheet.row_len(r) for r in range(sheet.nrows)], [4, 4, 2])
        for colx in (1, 2):
            self.assertEqual(sheet.cell_type(0, colx), xlrd.XL_CELL_BLANK)
            self.assertEqual(sheet.cell_value(0, colx), '')
            self.assertEqual(sheet.cell_xf_index(0, colx), 1)
        # D1 is a styled blank outside the merge.
        self.assertEqual(sheet.cell_type(0, 3), xlrd.XL_CELL_BLANK)
        self.assertEqual(sheet.cell_xf_index(0, 3), 2)
        # C3/D3 are still absent: this row has no records for them, and
        # accessing a coordinate past row_len raises IndexError.
        self.assertEqual(sheet.row_len(2), 2)
        with self.assertRaises(IndexError):
            sheet.cell_type(2, 2)

    def test_padded_cells_get_a_default_xf_but_no_record(self):
        sheet = self.open(formatting_info=True)
        self.assertEqual(sheet.cell_type(2, 2), xlrd.XL_CELL_EMPTY)
        self.assertEqual(sheet._cell_xf_indexes[2][2], -1)
        # cell_xf_index falls back to the hard-coded global default (15).
        self.assertEqual(sheet.cell_xf_index(2, 2), 15)
        # The padding sentinel is distinct from a recorded BLANK.
        self.assertEqual(sheet._cell_xf_indexes[0][1], 1)
        self.assertEqual(sheet.cell_xf_index(0, 1), 1)
