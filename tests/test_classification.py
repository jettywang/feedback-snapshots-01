import io
import unittest

import pdfplumber
from pdfplumber._synthetic import build_synthetic_report
from pdfplumber.classification import (
    FieldFinding,
    classify_page,
    classify_pdf,
    synthetic_report_pdf_bytes,
)


class TestSyntheticReport(unittest.TestCase):
    def setUp(self):
        self.pdf = pdfplumber.open(io.BytesIO(synthetic_report_pdf_bytes()))
        self.result = classify_pdf(self.pdf)

    def tearDown(self):
        self.pdf.close()

    def test_two_pages_and_evidence_kinds(self):
        self.assertEqual(len(self.pdf.pages), 2)
        self.assertTrue(self.pdf.pages[0].chars[0].get("tag"))
        self.assertFalse(any(c.get("tag") for c in self.pdf.pages[1].chars))

    def test_shared_and_detail_tiers(self):
        titles = [f for f in self.result.fields if f.scope["kind"] == "heading"]
        details = [f for f in self.result.fields if f.scope["kind"] == "table_cell"]
        self.assertTrue(any(f.tier == "public" for f in titles))
        self.assertTrue(all(f.tier == "restricted" for f in details))
        self.assertNotEqual(titles[0].tier, details[0].tier)

    def test_tagged_page_uses_tag_evidence(self):
        page_one = [f for f in self.result.fields if f.page_number == 1]
        cell = next(f for f in page_one if f.scope["kind"] == "table_cell")
        sources = {e["source"] for e in cell.evidence}
        self.assertIn("tag", sources)
        self.assertIn("table_cell", sources)

    def test_untagged_page_inherits_schema_and_scope(self):
        page_two = [f for f in self.result.fields if f.page_number == 2]
        cells = [f for f in page_two if f.scope["kind"] == "table_cell"]
        self.assertEqual(len(cells), 9)
        self.assertTrue(all(f.tier == "restricted" for f in cells))
        self.assertTrue(all(f.scope["header"] for f in cells))
        self.assertEqual(self.result.tables[0].segments[1]["header_source_page"], 1)

    def test_missing_labels_across_page_break(self):
        page_two = [f for f in self.result.fields if f.page_number == 2]
        titles = [f for f in page_two if f.scope["kind"] == "heading"]
        self.assertEqual(
            sorted(f.field_name for f in titles),
            ["document_title", "section_heading"],
        )
        self.assertTrue(all(f.scope["layout_only"] for f in titles))
        self.assertTrue(all(1 in f.scope["applies_to_pages"] for f in titles))

    def test_unresolved_fields_are_explicit(self):
        pending = {item["text"] for item in self.result.unresolved}
        self.assertIn("Prepared by: J. Rivera", pending)
        self.assertIn("Approved by: M. Chen", pending)
        self.assertIn("Report ID: AR-2026-114", pending)
        self.assertTrue(all(item["bbox"] for item in self.result.unresolved))

    def test_table_cell_bboxes_are_page_coordinates(self):
        cells = [f for f in self.result.fields if f.scope["kind"] == "table_cell"]
        for field in cells:
            self.assertEqual(len(field.bbox), 4)
            self.assertLess(field.bbox[0], field.bbox[2])
            self.assertLess(field.bbox[1], field.bbox[3])
            self.assertGreaterEqual(field.bbox[0], 0)

    def test_json_is_round_trippable(self):
        data = self.result.to_dict()
        self.assertEqual(data["summary"]["resolved_fields"], len(self.result.fields))
        self.assertIn("evidence", data["fields"][0])
        self.assertIn("locator", data["fields"][0]["evidence"][0])


class TestUntaggedReport(unittest.TestCase):
    def setUp(self):
        self.pdf = pdfplumber.open(io.BytesIO(build_synthetic_report(tagged=False)))
        self.result = classify_pdf(self.pdf)

    def tearDown(self):
        self.pdf.close()

    def test_layout_only_report(self):
        self.assertFalse(any(c.get("tag") for p in self.pdf.pages for c in p.chars))
        self.assertTrue(self.result.fields)
        sources = {e["source"] for f in self.result.fields for e in f.evidence}
        self.assertIn("typography", sources)
        self.assertIn("table_header", sources)
        self.assertNotIn("tag", sources)

    def test_same_shared_vs_detail_split(self):
        headings = [f for f in self.result.fields if f.scope["kind"] == "heading"]
        cells = [f for f in self.result.fields if f.scope["kind"] == "table_cell"]
        self.assertTrue(headings and cells)
        self.assertTrue(all(f.tier != cells[0].tier for f in headings))

    def test_page_two_heading_scope(self):
        page_two = [f for f in self.result.fields if f.page_number == 2]
        heading = next(f for f in page_two if f.field_name == "document_title")
        self.assertEqual(heading.scope["applies_to_pages"], [1, 2])
        self.assertTrue(heading.scope["layout_only"])


class TestSinglePageAndConfig(unittest.TestCase):
    def test_classify_single_page(self):
        with pdfplumber.open(io.BytesIO(synthetic_report_pdf_bytes())) as pdf:
            result = classify_page(pdf.pages[0])
        self.assertTrue(result.fields)
        self.assertFalse(any(f.page_number == 2 for f in result.fields))

    def test_config_override(self):
        config = [
            {
                "name": "access_metrics",
                "match": ["metrics"],
                "role": "shared",
                "tier": "internal",
                "reason": "Override for a low-sensitivity dashboard.",
            }
        ]
        with pdfplumber.open(io.BytesIO(synthetic_report_pdf_bytes())) as pdf:
            result = classify_pdf(pdf, field_config=config)
        self.assertTrue(
            all(
                f.tier == "internal"
                for f in result.fields
                if f.field_name.startswith("access_metrics")
            )
        )

    def test_structured_field(self):
        with pdfplumber.open(io.BytesIO(synthetic_report_pdf_bytes())) as pdf:
            result = classify_pdf(pdf)
        first = result.fields[0]
        self.assertIsInstance(first, FieldFinding)
        self.assertEqual(first.field_id, "f001")
        self.assertTrue(first.reason)
        self.assertTrue(first.evidence)


class TestRealFixtures(unittest.TestCase):
    def test_tagged_fixture(self):
        with pdfplumber.open("tests/pdfs/pdf_structure.pdf") as pdf:
            result = classify_pdf(pdf)
        names = {f.field_name for f in result.fields}
        self.assertIn("document_title", names)
        self.assertIn("section_heading", names)

    def test_layout_only_fixture(self):
        with pdfplumber.open("tests/pdfs/nics-background-checks-2015-11.pdf") as pdf:
            result = classify_pdf(pdf)
        self.assertTrue(result.unresolved)
        self.assertFalse(result.fields)


if __name__ == "__main__":
    unittest.main()
