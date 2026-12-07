"""
Tests for the optional link check on released review workbooks.

The generated .xlsx files are unpacked directly so the assertions inspect the
real worksheet ``<hyperlink>`` nodes, the worksheet relationship targets and
the internal ``location`` attributes rather than any in-memory structure.
"""

import tempfile
import unittest
import zipfile
from xml.etree import ElementTree as ET

from xlsxwriter.release_entry.builder import Entry, build_entry_sheet
from xlsxwriter.release_entry.link_policy import HyperlinkPolicy
from xlsxwriter.workbook import Workbook

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"

APPROVED_URL = "https://docs.approved.example.com/guide"
INTERNAL_ONLY_URL = "https://intranet.example.com/audit-only"
DISPLAY_TEXT = "参考资料"
PURPOSE = "external-reference"
DATA_SHEET = "Data Sheet"


def _q(ns, tag):
    return f"{{{ns}}}{tag}"


class XlsxPackage:
    """Parsed view of the hyperlink-relevant parts of an .xlsx package."""

    def __init__(self, path, sheet_name="Entry"):
        with zipfile.ZipFile(path) as archive:
            self.names = archive.namelist()
            sheet_part = self._sheet_part(archive, sheet_name)
            self.sheet_xml = archive.read(sheet_part)
            rels_name = self._rels_part(sheet_part)
            self.rels_xml = (
                archive.read(rels_name) if rels_name in self.names else None
            )
            self.shared = self._read_shared_strings(archive)

    @staticmethod
    def _sheet_part(archive, sheet_name):
        # Map the sheet name to its worksheet part through workbook.xml and
        # its relationships so the lookup survives a worksheet reorder.
        wb_root = ET.fromstring(archive.read("xl/workbook.xml"))
        rid_to_name = {}
        for sheet in wb_root.iter(_q(NS_MAIN, "sheet")):
            rid_to_name[sheet.get(_q(NS_REL, "id"))] = sheet.get("name")

        rels_root = ET.fromstring(
            archive.read("xl/_rels/workbook.xml.rels")
        )
        for rel in rels_root.findall(_q(NS_PKG, "Relationship")):
            if rid_to_name.get(rel.get("Id")) == sheet_name:
                target = rel.get("Target")
                if target.startswith("/"):
                    return target.lstrip("/")
                return "xl/" + target
        raise AssertionError(f"Worksheet {sheet_name} not found in package")

    @staticmethod
    def _rels_part(sheet_part):
        # xl/worksheets/sheet2.xml -> xl/worksheets/_rels/sheet2.xml.rels
        directory, filename = sheet_part.rsplit("/", 1)
        return f"{directory}/_rels/{filename}.rels"

    @staticmethod
    def _read_shared_strings(archive):
        if "xl/sharedStrings.xml" not in archive.namelist():
            return []
        root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        strings = []
        for si in root.findall(_q(NS_MAIN, "si")):
            text = "".join(
                node.text or "" for node in si.iter(_q(NS_MAIN, "t"))
            )
            strings.append(text)
        return strings

    def cell_text(self, ref):
        root = ET.fromstring(self.sheet_xml)
        for cell in root.iter(_q(NS_MAIN, "c")):
            if cell.get("r") != ref:
                continue
            if cell.get("t") != "s":
                value = cell.find(_q(NS_MAIN, "v"))
                return value.text if value is not None else ""
            value = cell.find(_q(NS_MAIN, "v"))
            return self.shared[int(value.text)]
        raise AssertionError(f"Cell {ref} not found")

    def hyperlinks(self):
        """Map cell ref -> attributes of every real <hyperlink> node."""
        root = ET.fromstring(self.sheet_xml)
        result = {}
        for link in root.iter(_q(NS_MAIN, "hyperlink")):
            result[link.get("ref")] = {
                "rid": link.get(_q(NS_REL, "id")),
                "location": link.get("location"),
                "display": link.get("display"),
            }
        return result

    def relationships(self):
        """Map relationship Id -> (Target, TargetMode)."""
        if self.rels_xml is None:
            return {}
        root = ET.fromstring(self.rels_xml)
        result = {}
        for rel in root.findall(_q(NS_PKG, "Relationship")):
            result[rel.get("Id")] = (rel.get("Target"), rel.get("TargetMode"))
        return result

    def external_targets(self):
        return [target for target, _ in self.relationships().values()]


def _make_workbook(entries, policy, ordered_sheets=None):
    handle = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
    handle.close()
    workbook = Workbook(handle.name)
    # Keep cells as plain text styling so the display text is unambiguous.
    workbook.default_url_format = None
    build_entry_sheet(workbook, entries, policy, name="Entry")
    for sheet_name in ordered_sheets or [DATA_SHEET]:
        target = workbook.add_worksheet(sheet_name)
        target.write("D5", "internal target")
    workbook.close()
    return XlsxPackage(handle.name)


class TestLinkReview(unittest.TestCase):
    def _entries(self, explicit):
        # Two entries display identical text but point at different targets.
        return [
            Entry(
                text=DISPLAY_TEXT,
                target=APPROVED_URL,
                row=0,
                col=0,
                purpose=PURPOSE,
                explicit=explicit,
            ),
            Entry(
                text=DISPLAY_TEXT,
                target=INTERNAL_ONLY_URL,
                row=1,
                col=0,
                purpose=PURPOSE,
                explicit=explicit,
            ),
            Entry(
                text="打开带空格的表",
                target=f"internal:'{DATA_SHEET}'!D5",
                row=2,
                col=0,
                explicit=explicit,
            ),
        ]

    def _policy(self, include_internal_only):
        allowed = {("A1", "docs.approved.example.com", PURPOSE)}
        if include_internal_only:
            allowed.add(("A2", "intranet.example.com", PURPOSE))
        return HyperlinkPolicy(allowed_external=allowed)

    # Scenario 1: explicit write_url() entries.
    def test_explicit_write_approval(self):
        package = _make_workbook(
            self._entries(explicit=True), self._policy(False)
        )

        links = package.hyperlinks()
        rels = package.relationships()

        # The approved external entry keeps its node and relationship.
        self.assertIn("A1", links)
        self.assertEqual(rels[links["A1"]["rid"]][0], APPROVED_URL)
        self.assertEqual(rels[links["A1"]["rid"]][1], "External")

        # The unapproved entry keeps text but has no link node/relationship.
        self.assertNotIn("A2", links)
        self.assertEqual(package.cell_text("A2"), DISPLAY_TEXT)
        self.assertNotIn(INTERNAL_ONLY_URL, package.external_targets())

        # The internal jump keeps its location to the spaced sheet name.
        self.assertIn("A3", links)
        self.assertEqual(links["A3"]["location"], f"'{DATA_SHEET}'!D5")
        self.assertIsNone(links["A3"]["rid"])

    # Scenario 2: write() auto-detection entries.
    def test_auto_detected_write_approval(self):
        package = _make_workbook(
            self._entries(explicit=False), self._policy(False)
        )

        links = package.hyperlinks()
        rels = package.relationships()

        # Auto-detected approved link survives and points at the real target.
        self.assertIn("A1", links)
        self.assertEqual(rels[links["A1"]["rid"]][0], APPROVED_URL)

        # The auto-detected but unapproved link is downgraded to plain text.
        # It still shows the entry text and leaves no residual relationship.
        self.assertNotIn("A2", links)
        self.assertEqual(package.cell_text("A2"), DISPLAY_TEXT)
        self.assertNotIn(INTERNAL_ONLY_URL, package.external_targets())

        self.assertEqual(
            links["A3"]["location"], f"'{DATA_SHEET}'!D5"
        )

    # Scenario 3: reordering worksheets must not move the internal target.
    def test_internal_jump_survives_sheet_reorder(self):
        handle = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
        handle.close()
        workbook = Workbook(handle.name)
        workbook.default_url_format = None
        build_entry_sheet(
            workbook,
            self._entries(explicit=True),
            self._policy(False),
            name="Entry",
        )
        # Add the target before an extra sheet, then reorder so the target is
        # no longer adjacent to the entry sheet.
        data_sheet = workbook.add_worksheet(DATA_SHEET)
        data_sheet.write("D5", "internal target")
        workbook.add_worksheet("Other Sheet")
        original_order = [sheet.name for sheet in workbook.worksheets()]

        # Move the last sheet to the front so the target shifts position.
        workbook.worksheets_objs.insert(
            0, workbook.worksheets_objs.pop()
        )
        reordered = [sheet.name for sheet in workbook.worksheets()]
        workbook.close()

        package = XlsxPackage(handle.name)
        links = package.hyperlinks()

        # Reordering changed the tab order but the location is name based.
        self.assertNotEqual(original_order, reordered)
        self.assertIn("A3", links)
        self.assertEqual(
            links["A3"]["location"], f"'{DATA_SHEET}'!D5"
        )

    # Narrowing the approval removes the relationship rather than leaving it.
    def test_narrowing_approval_leaves_no_residual_relationship(self):
        broad = _make_workbook(
            self._entries(explicit=True), self._policy(True)
        )
        narrow = _make_workbook(
            self._entries(explicit=True), self._policy(False)
        )

        # Under the broad policy both external targets are present.
        self.assertIn(APPROVED_URL, broad.external_targets())
        self.assertIn(INTERNAL_ONLY_URL, broad.external_targets())
        self.assertIn("A2", broad.hyperlinks())

        # After narrowing, the revoked relationship/node is gone entirely.
        self.assertNotIn(INTERNAL_ONLY_URL, narrow.external_targets())
        self.assertNotIn("A2", narrow.hyperlinks())
        # The still-approved link and the internal jump are unaffected.
        self.assertIn(APPROVED_URL, narrow.external_targets())
        self.assertEqual(
            narrow.hyperlinks()["A3"]["location"],
            f"'{DATA_SHEET}'!D5",
        )
        self.assertEqual(narrow.cell_text("A2"), DISPLAY_TEXT)

    def test_no_relationship_part_when_all_external_denied(self):
        # Only the internal jump remains, so no worksheet .rels part exists.
        policy = HyperlinkPolicy(allowed_external=set())
        package = _make_workbook(self._entries(explicit=True), policy)

        self.assertEqual(package.relationships(), {})
        self.assertIsNone(package.rels_xml)
        self.assertEqual(
            package.hyperlinks()["A3"]["location"],
            f"'{DATA_SHEET}'!D5",
        )
        self.assertEqual(package.cell_text("A1"), DISPLAY_TEXT)
        self.assertEqual(package.cell_text("A2"), DISPLAY_TEXT)

    def test_policy_matches_cell_target_and_purpose(self):
        from xlsxwriter.url import Url

        policy = HyperlinkPolicy(
            allowed_external={("$A$1", "Docs.Approved.Example.com", PURPOSE)}
        )
        approved = Url(APPROVED_URL)
        other_host = Url("https://elsewhere.example.com/guide")

        # Cell and host normalisation make the match case insensitive.
        self.assertTrue(policy.is_approved("a1", approved, PURPOSE))
        # Wrong purpose, wrong cell or wrong target each reject the link.
        self.assertFalse(policy.is_approved("A1", approved, "other-purpose"))
        self.assertFalse(policy.is_approved("B1", approved, PURPOSE))
        self.assertFalse(policy.is_approved("A1", other_host, PURPOSE))

    def test_disabled_policy_keeps_internal_but_drops_external(self):
        disabled = HyperlinkPolicy(enabled=False)
        package = _make_workbook(self._entries(explicit=True), disabled)

        links = package.hyperlinks()
        self.assertNotIn("A1", links)
        self.assertNotIn("A2", links)
        self.assertIn("A3", links)
        self.assertEqual(package.external_targets(), [])
        self.assertEqual(package.cell_text("A1"), DISPLAY_TEXT)


if __name__ == "__main__":
    unittest.main()
