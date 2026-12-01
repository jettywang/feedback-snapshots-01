#!/usr/bin/env python
"""
Tests for Page.redact: a temporary redaction view that hides restricted
regions (in page coordinates) consistently across text, word, and table
extraction, composing correctly with .crop, while preserving table
geometry so visible cells keep their assignments.
"""
import logging
import os
import sys
from io import BytesIO

import pytest

import pdfplumber

logging.disable(logging.ERROR)

HERE = os.path.abspath(os.path.dirname(__file__))
sys.path.insert(0, HERE)

SECRET = "SECRET-1"

# Cell contents, in PDF user coordinates (origin: bottom-left).
# Two 2x2 tables, each spanning x 50-250; table 1 at y 400-500,
# table 2 at y 200-300.
TABLE_CELLS = [
    # (text, x, y)
    ("alpha", 60, 470),
    (SECRET, 160, 470),
    ("beta", 60, 420),
    ("gamma", 160, 420),
    ("delta", 60, 270),
    ("epsilon", 160, 270),
    ("zeta", 60, 220),
    ("eta", 160, 220),
]

GRID_LINES = []
for y_bounds in [(400, 500), (200, 300)]:
    y0, y1 = y_bounds
    ymid = (y0 + y1) // 2
    for x in (50, 150, 250):
        GRID_LINES.append(f"{x} {y0} m {x} {y1} l S")
    for y in (y0, ymid, y1):
        GRID_LINES.append(f"50 {y} m 250 {y} l S")


def build_two_table_pdf() -> BytesIO:
    """Hand-craft a minimal one-page PDF containing two 2x2 tables."""
    parts = ["0.5 w"]
    parts += GRID_LINES
    for text, x, y in TABLE_CELLS:
        parts.append(f"BT /F1 10 Tf {x} {y} Td ({text}) Tj ET")
    stream = ("\n".join(parts) + "\n").encode("ascii")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 600] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream",
    ]

    out = BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i)
        out.write(body)
        out.write(b"\nendobj\n")
    xref_pos = out.tell()
    out.write(b"xref\n0 %d\n" % (len(objects) + 1))
    out.write(b"0000000000 65535 f \n")
    for offset in offsets:
        out.write(b"%010d 00000 n \n" % offset)
    out.write(
        b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
        % (len(objects) + 1, xref_pos)
    )
    out.seek(0)
    return out


@pytest.fixture()
def pdf():
    with pdfplumber.open(build_two_table_pdf()) as pdf:
        yield pdf


def secret_bbox(page, pad=2):
    """Locate the restricted word and return its (padded) page-coord bbox."""
    words = [w for w in page.extract_words() if w["text"] == SECRET]
    assert len(words) == 1
    w = words[0]
    return (w["x0"] - pad, w["top"] - pad, w["x1"] + pad, w["bottom"] + pad)


def find_cell(page, bbox):
    """Trace a bbox back to the (table_index, row, col) cell containing it."""
    cx = (bbox[0] + bbox[2]) / 2
    cy = (bbox[1] + bbox[3]) / 2
    for t_idx, table in enumerate(page.find_tables()):
        for r_idx, row in enumerate(table.rows):
            for c_idx, cell in enumerate(row.cells):
                if cell is None:
                    continue
                x0, top, x1, bottom = cell
                if x0 <= cx <= x1 and top <= cy <= bottom:
                    return t_idx, r_idx, c_idx
    raise AssertionError("bbox not inside any table cell")


class TestRedact:
    def test_baseline_tables_and_secret(self, pdf):
        page = pdf.pages[0]
        assert SECRET in page.extract_text()
        tables = page.extract_tables()
        assert len(tables) == 2
        assert tables[0] == [["alpha", SECRET], ["beta", "gamma"]]
        assert tables[1] == [["delta", "epsilon"], ["zeta", "eta"]]

    def test_restricted_text_traceable_to_cell(self, pdf):
        page = pdf.pages[0]
        bbox = secret_bbox(page)
        # The restricted word belongs to table 0, row 0, column 1
        assert find_cell(page, bbox) == (0, 0, 1)

        redacted = page.redact(bbox)
        # Same cell still exists in the redacted view, but is now empty,
        # while every other cell keeps its original assignment.
        tables = redacted.find_tables()
        assert len(tables) == 2
        assert find_cell(redacted, bbox) == (0, 0, 1)
        extracted = [t.extract() for t in tables]
        assert extracted[0] == [["alpha", ""], ["beta", "gamma"]]
        assert extracted[1] == [["delta", "epsilon"], ["zeta", "eta"]]

    def test_redact_hides_text_words_and_tables(self, pdf):
        page = pdf.pages[0]
        redacted = page.redact(secret_bbox(page))

        assert SECRET not in redacted.extract_text()
        assert SECRET not in [w["text"] for w in redacted.extract_words()]
        flat = [cell for t in redacted.extract_tables() for row in t for cell in row]
        assert SECRET not in flat
        # Unrestricted content remains visible
        for word in ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"]:
            assert word in redacted.extract_text()

    def test_redact_accepts_multiple_bboxes(self, pdf):
        page = pdf.pages[0]
        redacted = page.redact([secret_bbox(page), (50, 320, 250, 350)])
        assert SECRET not in redacted.extract_text()
        assert "delta" not in redacted.extract_text()
        assert "epsilon" not in redacted.extract_text()
        assert "zeta" in redacted.extract_text()

    def test_redact_composes_with_crop(self, pdf):
        page = pdf.pages[0]
        bbox = secret_bbox(page)

        # Redact-then-crop and crop-then-redact both use page coordinates
        # and must hide the restricted text.
        for view in (
            page.redact(bbox).crop((40, 90, 260, 210)),
            page.crop((40, 90, 260, 210)).redact(bbox),
        ):
            assert SECRET not in view.extract_text()
            assert "alpha" in view.extract_text()
            tables = view.extract_tables()
            assert tables == [[["alpha", ""], ["beta", "gamma"]]]

        # Cropping to the second table leaves it fully intact.
        lower = page.redact(bbox).crop((40, 290, 260, 410))
        assert lower.extract_tables() == [[["delta", "epsilon"], ["zeta", "eta"]]]

    def test_redact_relative_coordinates(self, pdf):
        page = pdf.pages[0]
        bbox = secret_bbox(page)
        cropped = page.crop((40, 90, 260, 210))
        rel_bbox = (
            bbox[0] - cropped.bbox[0],
            bbox[1] - cropped.bbox[1],
            bbox[2] - cropped.bbox[0],
            bbox[3] - cropped.bbox[1],
        )
        redacted = cropped.redact(rel_bbox, relative=True)
        assert SECRET not in redacted.extract_text()
        assert "alpha" in redacted.extract_text()

    def test_invalid_bbox_raises(self, pdf):
        page = pdf.pages[0]
        with pytest.raises(ValueError):
            page.redact((100, 100, 50, 200))
