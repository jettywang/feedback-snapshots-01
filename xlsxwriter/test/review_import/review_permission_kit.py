###############################################################################
#
# Helpers to generate real review-template workbooks and to inspect the
# permission signals saved in their packages. Used by the import permission
# regression tests in test_review_permission.py.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import io
import zipfile
import xml.etree.ElementTree as ET

import xlsxwriter
from xlsxwriter.utility import xl_cell_to_rowcol, xl_rowcol_to_cell

MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

# The three generated artifacts of the same template.
CONSISTENT = "consistent"  # Style marks and registered ranges agree.
OVERWIDE = "overwide"  # Registered ranges spill into the review area.
INHERITED = "inherited"  # Data cells use a plain format, editable bit lost.
VARIANTS = (CONSISTENT, OVERWIDE, INHERITED)

# The shared template layout: a detail block, a review block and one merged
# remark cell that spans from the detail area into the review area.
DETAIL_ROWS = range(2, 8)  # Rows 3-8, zero indexed.
DETAIL_COLS = (1, 2)  # Columns B-C.
REVIEW_COLS = (4, 5)  # Columns E-F.
MERGE_REF = "B10:F10"

# Local backfill payloads: one only touches approved cells, the other also
# touches review cells.
APPROVED_ONLY_CHANGES = {"B4": 111, "C6": 222, "B10": "updated remark"}
REVIEW_TOUCHING_CHANGES = {"B4": 111, "E4": 999, "E10": 555}


def registered_ranges(variant):
    """The editable ranges registered at generation time for each variant."""
    if variant == OVERWIDE:
        # Generation defect: the registered ranges spill into the review area.
        return (("B3:F8", "DetailEdit"), ("B10:F10", "RemarkEdit"))

    return (("B3:C8", "DetailEdit"), ("B10:C10", "RemarkEdit"))


def build_workbook(variant, overrides=None, protect=True):
    """Generate a real template or backfill workbook and return its bytes."""
    buffer = io.BytesIO()
    workbook = xlsxwriter.Workbook(buffer, {"in_memory": True})
    worksheet = workbook.add_worksheet("Sheet1")

    # Override styles. Only an explicit locked=0 survives in the saved
    # package as an editable mark. Everything else inherits locked=true.
    unlocked = workbook.add_format({"locked": 0})
    review = workbook.add_format({"bold": True, "bg_color": "#D9D9D9"})
    if variant == INHERITED:
        # Generation defect: a plain format, the editable bit is lost to
        # style inheritance.
        data = workbook.add_format({"num_format": "0.00"})
    else:
        data = workbook.add_format({"num_format": "0.00", "locked": 0})

    # Title in the workbook default format.
    worksheet.write("A1", "Review backfill template")

    # Detail block, editable by the partner.
    for row in DETAIL_ROWS:
        for col in DETAIL_COLS:
            worksheet.write_number(row, col, row * 10 + col, data)

    # Review block, reserved for the reviewer.
    for row in DETAIL_ROWS:
        for col in REVIEW_COLS:
            worksheet.write_number(row, col, row * 10 + col, review)

    # Merged remark cell crossing from the detail area into the review area.
    worksheet.merge_range(MERGE_REF, "remark", unlocked)

    # The editable ranges approved at generation time.
    for sqref, name in registered_ranges(variant):
        worksheet.unprotect_range(sqref, name)

    # The worksheet lock is only a UI hint for the import judgment.
    if protect:
        worksheet.protect()

    # Local backfill edits, applied after the template content.
    for cell, value in (overrides or {}).items():
        worksheet.write(cell, value)

    workbook.close()

    return buffer.getvalue()


def expand_sqref(sqref):
    """Expand an sqref such as 'B3:C8 B10:C10' to a set of cell references."""
    cells = set()
    for part in sqref.split():
        if ":" in part:
            start, end = part.split(":")
            row1, col1 = xl_cell_to_rowcol(start)
            row2, col2 = xl_cell_to_rowcol(end)
            for row in range(min(row1, row2), max(row1, row2) + 1):
                for col in range(min(col1, col2), max(col1, col2) + 1):
                    cells.add(xl_rowcol_to_cell(row, col))
        else:
            cells.add(part)

    return cells


class PackageInspector:
    """Extract the permission signals saved in a generated xlsx package."""

    def __init__(self, xlsx_bytes):
        archive = zipfile.ZipFile(io.BytesIO(xlsx_bytes))
        sheet_xml = ET.fromstring(archive.read("xl/worksheets/sheet1.xml"))
        styles_xml = ET.fromstring(archive.read("xl/styles.xml"))
        shared_strings = self._read_shared_strings(archive)

        # Sheet level protection: a UI hint only.
        self.sheet_protected = sheet_xml.find(f"{MAIN_NS}sheetProtection") is not None

        # The editable ranges registered at generation time.
        self.registered_ranges = [
            element.get("sqref")
            for element in sheet_xml.iter(f"{MAIN_NS}protectedRange")
        ]

        # Merged cells, including the one crossing into the review area.
        self.merged_refs = [
            element.get("ref") for element in sheet_xml.iter(f"{MAIN_NS}mergeCell")
        ]

        # Cell values and the style index of each saved cell.
        self.cell_values = {}
        cell_xf_ids = {}
        for cell in sheet_xml.iter(f"{MAIN_NS}c"):
            ref = cell.get("r")
            cell_xf_ids[ref] = int(cell.get("s", 0))
            self.cell_values[ref] = self._cell_value(cell, shared_strings)

        # Style records: an xf only marks a cell editable when it carries an
        # explicit locked=0 protection element.
        unlocked_xf_ids = set()
        cell_xfs = styles_xml.find(f"{MAIN_NS}cellXfs")
        for xf_id, xf in enumerate(cell_xfs.findall(f"{MAIN_NS}xf")):
            protection = xf.find(f"{MAIN_NS}protection")
            if protection is not None and protection.get("locked") == "0":
                unlocked_xf_ids.add(xf_id)

        self.unlocked_cells = {
            ref for ref, xf_id in cell_xf_ids.items() if xf_id in unlocked_xf_ids
        }

    @property
    def registered_cells(self):
        """All cells covered by the registered editable ranges."""
        cells = set()
        for sqref in self.registered_ranges:
            cells.update(expand_sqref(sqref))

        return cells

    @property
    def editable_cells(self):
        """Cells where the range record and the style editable bit agree."""
        return self.registered_cells & self.unlocked_cells

    @staticmethod
    def _read_shared_strings(archive):
        try:
            root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        except KeyError:
            return []

        return [
            "".join(text.text or "" for text in si.iter(f"{MAIN_NS}t"))
            for si in root.findall(f"{MAIN_NS}si")
        ]

    @staticmethod
    def _cell_value(cell, shared_strings):
        value = cell.find(f"{MAIN_NS}v")
        if value is None:
            return None
        if cell.get("t") == "s":
            return shared_strings[int(value.text)]

        return value.text


def diff_cell_values(template_bytes, backfill_bytes):
    """Diff two generated packages, returning {cell: (old, new)} changes."""
    template = PackageInspector(template_bytes)
    backfill = PackageInspector(backfill_bytes)

    changes = {}
    refs = set(template.cell_values) | set(backfill.cell_values)
    for ref in sorted(refs):
        old = template.cell_values.get(ref)
        new = backfill.cell_values.get(ref)
        if old != new:
            changes[ref] = (old, new)

    return changes


def judge_import(inspector, changed_cells):
    """Reference import judgment for a backfilled template.

    The worksheet lock is only a UI hint. A changed field enters the
    application write only where the registered editable ranges and the
    cell style's editable bit agree in the saved template package.
    """
    admitted = set()
    rejected = set()
    for cell in changed_cells:
        if cell in inspector.editable_cells:
            admitted.add(cell)
        else:
            rejected.add(cell)

    return admitted, rejected


class SheetProtectionStandIn:
    """A naive stand-in that decides the whole sheet from the sheet
    protection switch alone. The regression tests must identify it."""

    @staticmethod
    def judge_import(inspector, changed_cells):
        if inspector.sheet_protected:
            return set(), set(changed_cells)

        return set(changed_cells), set()
