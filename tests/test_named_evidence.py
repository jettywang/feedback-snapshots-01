# -*- coding: utf-8 -*-
"""Tests for defined-name evidence reconstruction and anchor handling."""

import os
from unittest import TestCase

import xlrd

from xlrd.named_evidence import (
    ANCHOR_MANIFEST,
    ANCHOR_WINDOW2,
    NEEDS_REVIEW,
    RESOLVED_ABSOLUTE,
    RESOLVED_RELATIVE,
    build_evidence_report,
    cell_a1,
    parse_name_references,
    read_view_positions,
    resolve_ref3d,
    _open_stream,
)
from .helpers import from_sample

EVIDENCE_DIR = os.path.join("named_evidence")


def _evidence_sample(name):
    return from_sample(os.path.join(EVIDENCE_DIR, name))


def _row(rows, name):
    matches = [row for row in rows if row["name"] == name]
    assert len(matches) == 1, "expected one row for %r" % name
    return matches[0]


class ViewPositionTests(TestCase):
    def test_window2_active_cell_per_sheet(self):
        stream = _open_stream(from_sample("namesdemo.xls"))
        positions = read_view_positions(stream)
        # Four worksheets, each saved with the cursor on A1.
        self.assertEqual(sorted(positions), [0, 1, 2, 3])
        for view in positions.values():
            self.assertEqual(view["active_cell"], (0, 0))


class RelativeFlagTests(TestCase):
    def test_row_and_column_relative_flags_follow_biff_layout(self):
        book = xlrd.open_workbook(_evidence_sample("survey_anchor_alpha.xls"))
        ref = parse_name_references(
            book, book.name_map["relativepos"][0].raw_formula)[0]
        # Rows are absolute (bit 15 clear); columns relative (bit 14 set).
        self.assertEqual((ref.row_rel_lo, ref.row_rel_hi), (0, 0))
        self.assertEqual((ref.col_rel_lo, ref.col_rel_hi), (1, 1))
        self.assertTrue(ref.is_relative)

    def test_partial_relative_reference(self):
        book = xlrd.open_workbook(_evidence_sample("survey_anchor_bravo.xls"))
        ref = parse_name_references(
            book, book.name_map["a1z10"][0].raw_formula)[0]
        # Only the bottom row is relative; top row and columns are absolute.
        self.assertEqual(ref.row_rel_lo, 0)
        self.assertEqual(ref.row_rel_hi, 1)
        self.assertEqual((ref.col_rel_lo, ref.col_rel_hi), (0, 0))

    def test_absolute_reference_has_no_relative_components(self):
        book = xlrd.open_workbook(from_sample("namesdemo.xls"))
        ref = parse_name_references(
            book, book.name_map["sales"][0].raw_formula)[0]
        self.assertFalse(ref.is_relative)


class ResolvedAnchorTests(TestCase):
    def test_manifest_anchor_resolves_to_real_cell_alpha(self):
        path = _evidence_sample("survey_anchor_alpha.xls")
        book = xlrd.open_workbook(path)
        anchors = {
            ("Sheet1", "relativepos"): {
                "sheet": "Sheet1", "rowx": 10, "colx": 10,
                "note": "documented check position K11",
            },
        }
        rows = build_evidence_report(
            book, anchors=anchors, path=path, use_window2=False)
        row = _row(rows, "RelativePos")
        self.assertEqual(row["outcome"], RESOLVED_RELATIVE)
        self.assertEqual(row["anchor_source"], ANCHOR_MANIFEST)
        self.assertEqual(row["resolved"][0]["real_location"], "Sheet1!A11")
        self.assertFalse(row["review"])

    def test_manifest_anchor_resolves_to_data_box_bravo(self):
        path = _evidence_sample("survey_anchor_bravo.xls")
        book = xlrd.open_workbook(path)
        anchors = {
            ("Sheet3", "a1z10"): {
                "sheet": "Sheet3", "rowx": 26, "colx": 0,
                "note": "documented check position A27",
            },
        }
        rows = build_evidence_report(
            book, anchors=anchors, path=path, use_window2=False)
        row = _row(rows, "A1Z10")
        self.assertEqual(row["outcome"], RESOLVED_RELATIVE)
        self.assertEqual(row["resolved"][0]["real_location"],
                         "Sheet3!A9:H11")
        # The resolved box covers the populated powers-of-two evidence.
        self.assertEqual(
            book.sheet_by_name("Sheet3").cell_value(8, 0), 1.0)

    def test_window2_used_when_no_manifest_entry(self):
        path = _evidence_sample("survey_anchor_alpha.xls")
        book = xlrd.open_workbook(path)
        rows = build_evidence_report(
            book, anchors={}, path=path, use_window2=True)
        row = _row(rows, "A1Z10")
        self.assertEqual(row["anchor_source"], ANCHOR_WINDOW2)
        self.assertEqual(row["anchor"], (2, 0, 0))
        self.assertEqual(row["outcome"], RESOLVED_RELATIVE)


class MissingAnchorTests(TestCase):
    def test_relative_name_without_anchor_goes_to_review(self):
        path = _evidence_sample("survey_no_anchor.xls")
        book = xlrd.open_workbook(path)
        rows = build_evidence_report(
            book, anchors={}, path=path, use_window2=False)
        for name in ("RelativeNeg", "RelativePos", "A1Z10"):
            row = _row(rows, name)
            self.assertEqual(row["outcome"], NEEDS_REVIEW)
            self.assertTrue(row["review"])
            self.assertIsNotNone(row["review_reason"])
            self.assertIsNone(row["resolved"][0]["real_location"])

    def test_absolute_reference_still_read_without_anchor(self):
        path = _evidence_sample("survey_no_anchor.xls")
        book = xlrd.open_workbook(path)
        rows = build_evidence_report(
            book, anchors={}, path=path, use_window2=False)
        row = _row(rows, "Sales")
        self.assertEqual(row["outcome"], RESOLVED_ABSOLUTE)
        self.assertEqual(row["resolved"][0]["real_location"],
                         "Sheet3!B2:N2")
        self.assertFalse(row["review"])


class ResolveHelperTests(TestCase):
    def test_resolve_ref3d_mixes_absolute_and_relative_components(self):
        book = xlrd.open_workbook(_evidence_sample("survey_anchor_bravo.xls"))
        ref = parse_name_references(
            book, book.name_map["a1z10"][0].raw_formula)[0]
        box = resolve_ref3d(ref, 2, 26, 0)  # anchor Sheet3!A27
        self.assertEqual(box, (2, 3, 8, 11, 0, 8))  # A9:H11 half-open

    def test_cell_a1_zero_based(self):
        self.assertEqual(cell_a1(0, 0), "A1")
        self.assertEqual(cell_a1(26, 10), "K27")
