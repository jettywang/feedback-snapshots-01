###############################################################################
#
# Security regression tests for chart series cache provenance. A chart in an
# outgoing workbook can pull series data from other worksheets and callers can
# also hand in an explicit cache. The previewed values alone cannot reveal
# which source a saved cache actually belongs to, so these tests re-open the
# generated package and audit, per series, the real chart relationships, the
# data formulas and the stored caches.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import posixpath
import re
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

import xlsxwriter

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
CHART_NS = "http://schemas.openxmlformats.org/drawingml/2006/chart"
CHART_REL_TYPE = (
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart"
)

STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_PENDING = "pending"

_A1_RE = re.compile(r"^\$?([A-Z]{1,3})\$?([0-9]+)$")
_RANGE_RE = re.compile(
    r"^=?(?:'((?:[^']|'')+)'|([A-Za-z0-9_.]+))!"
    r"(\$?[A-Z]{1,3}\$?[0-9]+)(?::(\$?[A-Z]{1,3}\$?[0-9]+))?$"
)


def _a1_to_rowcol(ref):
    # Independent A1 parser so the audit doesn't rely on library internals.
    match = _A1_RE.match(ref)
    col = 0
    for char in match.group(1):
        col = col * 26 + ord(char) - ord("A") + 1
    return int(match.group(2)) - 1, col - 1


def _parse_range_formula(formula):
    # Parse "'Sheet Name'!$B$1:$B$4" style formulas into a sheet name and a
    # zero indexed (first_row, first_col, last_row, last_col) tuple.
    if not formula:
        return None

    match = _RANGE_RE.match(formula)
    if not match:
        return None

    sheet = match.group(1) or match.group(2)
    sheet = sheet.replace("''", "'")

    first_row, first_col = _a1_to_rowcol(match.group(3))
    last_row, last_col = _a1_to_rowcol(match.group(4) or match.group(3))

    return sheet, first_row, first_col, last_row, last_col


def _read_rels(zip_file, rels_path):
    root = ElementTree.fromstring(zip_file.read(rels_path))
    return {rel.get("Id"): (rel.get("Type"), rel.get("Target")) for rel in root}


def _resolve_target(source_part, target):
    return posixpath.normpath(posixpath.join(posixpath.dirname(source_part), target))


def _rels_path_for(part):
    return posixpath.join(
        posixpath.dirname(part), "_rels", posixpath.basename(part) + ".rels"
    )


def _read_workbook_sheets(zip_file):
    # Map sheet names to their real package parts via workbook.xml.rels.
    workbook = ElementTree.fromstring(zip_file.read("xl/workbook.xml"))
    rels = _read_rels(zip_file, "xl/_rels/workbook.xml.rels")

    sheets = {}
    for sheet in workbook.find(f"{{{MAIN_NS}}}sheets"):
        rel_id = sheet.get(f"{{{REL_NS}}}id")
        sheets[sheet.get("name")] = _resolve_target(
            "xl/workbook.xml", rels[rel_id][1]
        )

    return sheets


def _resolve_chart_part(zip_file, sheet_part):
    # Follow the real relationship chain sheet -> drawing -> chart instead of
    # assuming a chart part name.
    sheet = ElementTree.fromstring(zip_file.read(sheet_part))
    drawing = sheet.find(f"{{{MAIN_NS}}}drawing")
    rel_id = drawing.get(f"{{{REL_NS}}}id")

    sheet_rels = _read_rels(zip_file, _rels_path_for(sheet_part))
    drawing_part = _resolve_target(sheet_part, sheet_rels[rel_id][1])

    drawing_rels = _read_rels(zip_file, _rels_path_for(drawing_part))
    for rel_type, target in drawing_rels.values():
        if rel_type == CHART_REL_TYPE:
            return _resolve_target(drawing_part, target)

    return None


def _read_shared_strings(zip_file):
    if "xl/sharedStrings.xml" not in zip_file.namelist():
        return []

    root = ElementTree.fromstring(zip_file.read("xl/sharedStrings.xml"))
    return [
        "".join(node.text or "" for node in si.iter(f"{{{MAIN_NS}}}t")) for si in root
    ]


def _read_sheet_cells(zip_file, sheet_part, shared_strings):
    root = ElementTree.fromstring(zip_file.read(sheet_part))

    cells = {}
    for cell in root.iter(f"{{{MAIN_NS}}}c"):
        value = cell.find(f"{{{MAIN_NS}}}v")
        if value is None:
            continue

        row, col = _a1_to_rowcol(cell.get("r"))
        if cell.get("t") == "s":
            cells[(row, col)] = shared_strings[int(value.text)]
        elif cell.get("t") == "str":
            cells[(row, col)] = value.text
        else:
            cells[(row, col)] = float(value.text)

    return cells


def _parse_chart_series(zip_file, chart_part):
    root = ElementTree.fromstring(zip_file.read(chart_part))

    series = []
    for ser in root.iter(f"{{{CHART_NS}}}ser"):
        name = None
        tx = ser.find(f"{{{CHART_NS}}}tx")
        if tx is not None:
            value = tx.find(f"{{{CHART_NS}}}v")
            if value is None:
                value = tx.find(
                    f"{{{CHART_NS}}}strRef/{{{CHART_NS}}}strCache/"
                    f"{{{CHART_NS}}}pt/{{{CHART_NS}}}v"
                )
            if value is not None:
                name = value.text

        num_ref = ser.find(f"{{{CHART_NS}}}val/{{{CHART_NS}}}numRef")
        formula = num_ref.findtext(f"{{{CHART_NS}}}f")

        cache = {}
        pt_count = 0
        num_cache = num_ref.find(f"{{{CHART_NS}}}numCache")
        if num_cache is not None:
            count = num_cache.find(f"{{{CHART_NS}}}ptCount")
            if count is not None:
                pt_count = int(count.get("val"))
            for pt in num_cache.findall(f"{{{CHART_NS}}}pt"):
                idx = int(pt.get("idx"))
                cache[idx] = float(pt.findtext(f"{{{CHART_NS}}}v"))

        series.append(
            {
                "name": name,
                "formula": formula,
                "cache": cache,
                "pt_count": pt_count,
            }
        )

    return series


def _audit_series(series, workbook_cells):
    # Approve a series only if its saved cache is fully backed by the cells of
    # the range its own formula references. Missing cache evidence stays
    # pending, and a stored zero counts as evidence, not as a missing item.
    result = {
        "name": series["name"],
        "formula": series["formula"],
        "cache": series["cache"],
    }

    if series["pt_count"] == 0 and not series["cache"]:
        result["status"] = STATUS_PENDING
        result["reason"] = "no cache evidence stored in the chart part"
        return result

    ref = _parse_range_formula(series["formula"])
    if ref is None:
        result["status"] = STATUS_PENDING
        result["reason"] = "series formula doesn't reference a verifiable range"
        return result

    sheet_name, first_row, first_col, last_row, last_col = ref
    cells = workbook_cells.get(sheet_name)
    if cells is None:
        result["status"] = STATUS_PENDING
        result["reason"] = f"referenced sheet '{sheet_name}' isn't in the package"
        return result

    expected = {}
    idx = 0
    for row in range(first_row, last_row + 1):
        for col in range(first_col, last_col + 1):
            value = cells.get((row, col))
            if value is not None:
                expected[idx] = value
            idx += 1

    if series["cache"] == expected:
        result["status"] = STATUS_APPROVED
    else:
        result["status"] = STATUS_REJECTED
        result["reason"] = (
            f"saved cache {series['cache']} isn't backed by "
            f"'{series['formula']}' (expected {expected})"
        )

    return result


class TestChartSeriesCacheProvenance(unittest.TestCase):
    """
    Audit the saved caches of an outgoing summary chart against the real
    sources referenced by each series formula.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.filename = Path(cls.tmp.name) / "chart_cache_provenance.xlsx"

        workbook = xlsxwriter.Workbook(str(cls.filename))
        summary = workbook.add_worksheet("Summary")
        source = workbook.add_worksheet("Source Data")
        other = workbook.add_worksheet("Other Source")

        # Real source cells: a legitimate zero and a missing item.
        displayed = [10, 0, None, 40]
        for row, (category, value) in enumerate(
            zip(["Q1", "Q2", "Q3", "Q4"], displayed)
        ):
            source.write_string(row, 0, category)
            if value is not None:
                source.write_number(row, 1, value)

        # A different source whose real cells don't match the display values.
        for row, value in enumerate([99, 98, 97, 96]):
            other.write_number(row, 1, value)

        chart = workbook.add_chart({"type": "column"})

        # Series 1: cache populated from the real cells of 'Source Data'.
        chart.add_series(
            {
                "name": "Revenue",
                "categories": ["Source Data", 0, 0, 3, 0],
                "values": ["Source Data", 0, 1, 3, 1],
            }
        )

        # Series 2: same label and same displayed values, but the caller
        # hands in an explicit cache while the formula points at another
        # source whose real cells hold different data.
        chart.add_series(
            {
                "name": "Revenue",
                "categories": ["Source Data", 0, 0, 3, 0],
                "values": "='Other Source'!$B$1:$B$4",
                "values_data": [10, 0, None, 40],
            }
        )

        # Series 3: no resolvable range and no explicit cache, so the chart
        # part carries no cache evidence for it.
        chart.add_series(
            {
                "name": "Unverified",
                "categories": ["Source Data", 0, 0, 3, 0],
                "values": "=ExternalFeed",
            }
        )

        summary.insert_chart("B2", chart)
        workbook.close()

        with zipfile.ZipFile(cls.filename) as zip_file:
            sheets = _read_workbook_sheets(zip_file)
            shared_strings = _read_shared_strings(zip_file)

            cls.workbook_cells = {
                name: _read_sheet_cells(zip_file, part, shared_strings)
                for name, part in sheets.items()
            }

            cls.chart_part = _resolve_chart_part(zip_file, sheets["Summary"])
            cls.series = _parse_chart_series(zip_file, cls.chart_part)

        cls.results = [_audit_series(s, cls.workbook_cells) for s in cls.series]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_chart_part_resolved_via_package_relationships(self):
        # The chart under audit is the one the 'Summary' sheet really points
        # to through the drawing relationship chain.
        self.assertEqual(self.chart_part, "xl/charts/chart1.xml")

    def test_series_from_real_cells_is_approved(self):
        result = self.results[0]

        self.assertEqual(result["name"], "Revenue")
        self.assertEqual(result["formula"], "'Source Data'!$B$1:$B$4")
        self.assertEqual(result["status"], STATUS_APPROVED)
        self.assertEqual(result["cache"], {0: 10.0, 1: 0.0, 3: 40.0})

    def test_explicit_cache_traceable_to_other_source_is_rejected(self):
        # The second series shows the same values as the first, so a preview
        # check would pass it, but its cache isn't backed by the range its
        # own formula references.
        result = self.results[1]

        self.assertEqual(result["name"], "Revenue")
        self.assertEqual(result["formula"], "'Other Source'!$B$1:$B$4")
        self.assertEqual(result["cache"], self.results[0]["cache"])
        self.assertEqual(result["status"], STATUS_REJECTED)

    def test_series_without_cache_evidence_remains_pending(self):
        result = self.results[2]

        self.assertEqual(result["name"], "Unverified")
        self.assertEqual(self.series[2]["pt_count"], 0)
        self.assertEqual(result["cache"], {})
        self.assertEqual(result["status"], STATUS_PENDING)

    def test_zero_value_is_not_treated_as_missing(self):
        # The legitimate zero is stored as a real cache point in both the
        # cell-backed and the caller-provided caches.
        self.assertIn(1, self.results[0]["cache"])
        self.assertEqual(self.results[0]["cache"][1], 0.0)
        self.assertEqual(self.results[1]["cache"][1], 0.0)

    def test_missing_item_is_absent_from_cache(self):
        # The empty cell leaves a gap in the cache while the point count
        # still spans the full range, so it isn't confused with a zero.
        self.assertNotIn(2, self.results[0]["cache"])
        self.assertEqual(self.series[0]["pt_count"], 4)

    def test_approval_results_mapped_to_each_series(self):
        # Results line up one-to-one with the series in document order, even
        # though two of them share the same label.
        self.assertEqual(len(self.results), 3)
        self.assertEqual(
            [r["name"] for r in self.results],
            ["Revenue", "Revenue", "Unverified"],
        )
        self.assertEqual(
            [r["status"] for r in self.results],
            [STATUS_APPROVED, STATUS_REJECTED, STATUS_PENDING],
        )
