#!/usr/bin/env python3
"""Build the minimal, deterministic forensic-review fixture (stdlib only).

The fixture is a single-page PDF whose page dictionary carries ``/Rotate 90``
with a portrait raw MediaBox ``[0 0 612 792]``.  The table is authored in the
*displayed* (pdfplumber / raster) coordinate frame -- landscape 792 x 612,
origin top-left -- and the helper emits the rotated content-stream operators
that make it render upright after the page rotation.

Two PDFs are produced:

* ``rotated_repeated_headers.pdf``        -- the complete rotated page.
* ``rotated_repeated_headers_crop.pdf``   -- a standalone, physically trimmed
  page containing exactly the same logical table region (a "cropped edge"
  view of the same artifact).

``manifest.json`` records the authoring grid, the expected cell strings and
the coordinate mapping between the crop file's local frame and the full
page's original frame.  The diagnostic must still re-derive every fact from
the PDF page objects; the manifest is only the construction-side anchor.

Run:  .venv/bin/python forensic_diag/make_fixture.py
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Tuple

HERE = Path(__file__).resolve().parent
FIXTURE_DIR = HERE / "fixture"

# ---------------------------------------------------------------------------
# Authoring geometry in the displayed / pdfplumber logical frame
# (points, origin top-left, landscape page 792 x 612).
# ---------------------------------------------------------------------------
FULL_PAGE_W = 792.0
FULL_PAGE_H = 612.0
ROTATION = 90

# Six vertical rules -> five columns.  Eight horizontal rules -> seven bands
# (one header band + six data rows; the first column repeats three labels
# twice each, i.e. "repeated row headers").
COL_X: List[float] = [60.0, 200.0, 300.0, 500.0, 600.0, 732.0]
ROW_TOP: List[float] = [110.0, 150.0, 215.0, 280.0, 345.0, 410.0, 475.0, 540.0]

CELLS: List[List[str]] = [
    ["ROW-TITLE", "CODE", "CHECK-ITEM", "QTY", "VERDICT"],
    ["ROW-HDR-A", "A-01", "LINE-EDGE-PROVEN", "3", "MATCH"],
    ["ROW-HDR-A", "A-02", "TEXT-ALIGN-ONLY", "7", "MATCH"],
    ["ROW-HDR-B", "B-01", "CROP-ROTATE-XFORM", "2", "HOLD"],
    ["ROW-HDR-B", "B-02", "REPEATED-LABEL", "9", "MATCH"],
    ["ROW-HDR-C", "C-01", "COORD-MAP-CHECK", "4", "REVIEW"],
    ["ROW-HDR-C", "C-02", "UNPROVEN-EDGE", "6", "HOLD"],
]

PAD_X = 11.0
HEADER_SIZE = 14.0
DATA_SIZE = 14.0
HEADER_BASELINE_OFFSET = 27.0
DATA_BASELINE_OFFSET = 38.0

TITLE_TEXT = "FORENSIC TABLE DIAGNOSTIC"
TITLE_X = 60.0
TITLE_BASELINE_TOP = 64.0
TITLE_SIZE = 19.0

FOOTER_TEXT = "FIXTURE: ROTATE-90 + REPEATED ROW HEADERS | LINES vs TEXT"
FOOTER_X = 60.0
FOOTER_BASELINE_TOP = 588.0
FOOTER_SIZE = 10.0

# Same logical region used for the in-memory pdfplumber crop and for the
# standalone trimmed crop PDF: (x0, top, x1, bottom) in full logical frame.
CROP_BBOX: Tuple[float, float, float, float] = (48.0, 102.0, 744.0, 548.0)


def escape_pdf_text(text: str) -> str:
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


class LogicalCanvas:
    """Accumulate content-stream operators in logical displayed coordinates.

    For a ``/Rotate 90`` page whose raw MediaBox is ``[0 0 H W]`` (raw x
    extent = logical height ``H``, raw y extent = logical width ``W``), the
    pdfminer/pdfplumber observable frame satisfies, for zero-origin boxes::

        (logical_x, logical_top) == (raw_y, raw_x)

    so a logical point ``(lx, lt)`` is emitted at raw user-space ``(lt, lx)``.
    Horizontal logical text is produced with a rotated text matrix
    ``Tm = [0 1 -1 0 baseline_top x]`` so glyph advance runs along logical
    +x and glyph up runs toward smaller logical top.
    """

    def __init__(self, width: float, height: float):
        self.width = width
        self.height = height
        self.ops: List[str] = ["0.9 w 0 0 0 RG 0 J\n"]

    def hline(self, x0: float, top: float, x1: float, width: float = 0.9) -> None:
        # Logical horizontal rule at constant ``top`` -> raw vertical segment.
        self.ops.append(
            f"{width:.2f} w {top:.2f} {x0:.2f} m {top:.2f} {x1:.2f} l S\n"
        )

    def vline(self, x: float, top0: float, top1: float, width: float = 0.9) -> None:
        # Logical vertical rule at constant ``x`` -> raw horizontal segment.
        self.ops.append(
            f"{width:.2f} w {top0:.2f} {x:.2f} m {top1:.2f} {x:.2f} l S\n"
        )

    def text(self, text: str, x: float, baseline_top: float, size: float) -> None:
        self.ops.append(
            f"BT /F1 {size:.1f} Tf 0 1 -1 0 "
            f"{baseline_top:.2f} {x:.2f} Tm ({escape_pdf_text(text)}) Tj ET\n"
        )

    def stream_bytes(self) -> bytes:
        return "".join(self.ops).encode("ascii")


def draw_table(canvas: LogicalCanvas, dx: float = 0.0, dt: float = 0.0) -> None:
    """Draw the ruled grid and cell texts, translating by ``(dx, dt)``.

    The translation shifts full-page logical coordinates into a crop-local
    frame (``dx = CROP_BBOX[0]``, ``dt = CROP_BBOX[1]`` for the crop file).
    """
    top_first = ROW_TOP[0] - dt
    top_last = ROW_TOP[-1] - dt
    x_first = COL_X[0] - dx
    x_last = COL_X[-1] - dx
    for x in COL_X:
        canvas.vline(x - dx, top_first, top_last)
    for top in ROW_TOP:
        canvas.hline(x_first, top - dt, x_last)

    for row_index, row in enumerate(CELLS):
        row_top = ROW_TOP[row_index]
        baseline_offset = HEADER_BASELINE_OFFSET if row_index == 0 else DATA_BASELINE_OFFSET
        baseline_top = row_top + baseline_offset - dt
        size = HEADER_SIZE if row_index == 0 else DATA_SIZE
        for col_index, value in enumerate(row):
            text_x = COL_X[col_index] + PAD_X - dx
            canvas.text(value, text_x, baseline_top, size)


def build_full_canvas() -> LogicalCanvas:
    canvas = LogicalCanvas(FULL_PAGE_W, FULL_PAGE_H)
    canvas.text(TITLE_TEXT, TITLE_X, TITLE_BASELINE_TOP, TITLE_SIZE)
    draw_table(canvas)
    canvas.text(FOOTER_TEXT, FOOTER_X, FOOTER_BASELINE_TOP, FOOTER_SIZE)
    return canvas


def build_crop_canvas() -> LogicalCanvas:
    x0, top0, x1, bottom = CROP_BBOX
    canvas = LogicalCanvas(x1 - x0, bottom - top0)
    draw_table(canvas, dx=x0, dt=top0)
    return canvas


class PdfBuilder:
    """Tiny deterministic PDF 1.4 writer (uncompressed streams, Helvetica)."""

    def __init__(self) -> None:
        self.objects: List[bytes] = []

    def add_object(self, body: bytes) -> int:
        self.objects.append(body)
        return len(self.objects)

    def serialize(self) -> bytes:
        out = bytearray(b"%PDF-1.4\n")
        offsets: List[int] = []
        for number, body in enumerate(self.objects, start=1):
            offsets.append(len(out))
            out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
        xref_offset = len(out)
        object_count = len(self.objects) + 1
        out += f"xref\n0 {object_count}\n".encode("ascii")
        out += b"0000000000 65535 f \n"
        for offset in offsets:
            out += f"{offset:010d} 00000 n \n".encode("ascii")
        out += (
            f"trailer\n<< /Size {object_count} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
        return bytes(out)


def write_pdf(path: Path, canvas: LogicalCanvas, logical_w: float, logical_h: float) -> None:
    builder = PdfBuilder()
    builder.add_object(b"<< /Type /Catalog /Pages 2 0 R >>")
    builder.add_object(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    # /Rotate 90 swaps the raw axes: raw MediaBox x-extent = logical height.
    page_body = (
        b"<< /Type /Page /Parent 2 0 R "
        + f"/MediaBox [0 0 {logical_h:.1f} {logical_w:.1f}] ".encode("ascii")
        + f"/Rotate {ROTATION} ".encode("ascii")
        + b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
    )
    builder.add_object(page_body)
    builder.add_object(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    stream = canvas.stream_bytes()
    content_body = (
        b"<< /Length "
        + str(len(stream)).encode("ascii")
        + b" >>\nstream\n"
        + stream
        + b"endstream"
    )
    builder.add_object(content_body)
    path.write_bytes(builder.serialize())


def build_line_inventory() -> List[Dict[str, object]]:
    inventory: List[Dict[str, object]] = []
    for index, top in enumerate(ROW_TOP):
        inventory.append(
            {
                "id": f"H{index}",
                "orientation": "h",
                "logical_bbox": [COL_X[0], top, COL_X[-1], top],
                "raw_endpoints": [[top, COL_X[0]], [top, COL_X[-1]]],
            }
        )
    for index, x in enumerate(COL_X):
        inventory.append(
            {
                "id": f"V{index}",
                "orientation": "v",
                "logical_bbox": [x, ROW_TOP[0], x, ROW_TOP[-1]],
                "raw_endpoints": [[ROW_TOP[0], x], [ROW_TOP[-1], x]],
            }
        )
    return inventory


def build_manifest(full_pdf: Path, crop_pdf: Path) -> Dict[str, object]:
    cx0, ct0, cx1, cb = CROP_BBOX
    return {
        "generator": "forensic_diag/make_fixture.py",
        "note": "Construction-side intent only; diagnose.py re-verifies from page objects.",
        "rotation_degrees": ROTATION,
        "coordinate_convention": {
            "frame": "pdfplumber logical frame: origin top-left, points",
            "bridge_rotate90_zero_origin": "(logical_x, logical_top) = (raw_pdf_y, raw_pdf_x)",
            "verified_by": "forensic_diag/diagnose.py against pdfplumber + pypdfium2",
        },
        "pdfs": {
            "full": {
                "path": full_pdf.name,
                "raw_mediabox": [0, 0, FULL_PAGE_H, FULL_PAGE_W],
                "logical_page": {"width": FULL_PAGE_W, "height": FULL_PAGE_H},
            },
            "crop_file": {
                "path": crop_pdf.name,
                "raw_mediabox": [0, 0, cb - ct0, cx1 - cx0],
                "logical_page": {"width": cx1 - cx0, "height": cb - ct0},
                "crop_region_in_full_logical": {
                    "x0": cx0,
                    "top": ct0,
                    "x1": cx1,
                    "bottom": cb,
                },
                "local_to_full_logical": {
                    "full_x": "local_x + 48.0",
                    "full_top": "local_top + 102.0",
                },
            },
        },
        "in_memory_crop_bbox_full_logical": list(CROP_BBOX),
        "grid": {"col_x": COL_X, "row_top": ROW_TOP},
        "cells": CELLS,
        "text_layout": {
            "font": "Helvetica (PDF standard Type1)",
            "font_size_header": HEADER_SIZE,
            "font_size_data": DATA_SIZE,
            "pad_x": PAD_X,
            "header_baseline_offset": HEADER_BASELINE_OFFSET,
            "data_baseline_offset": DATA_BASELINE_OFFSET,
        },
        "drawn_lines": build_line_inventory(),
        "selected_cells": [
            {"row": 0, "col": 0, "label": "header-row-title"},
            {"row": 0, "col": 4, "label": "header-verdict"},
            {"row": 1, "col": 0, "label": "repeat-A-first"},
            {"row": 2, "col": 0, "label": "repeat-A-second"},
            {"row": 1, "col": 1, "label": "code-A01"},
            {"row": 2, "col": 1, "label": "code-A02"},
            {"row": 3, "col": 2, "label": "long-item-B01"},
            {"row": 4, "col": 2, "label": "repeat-label-B02"},
            {"row": 5, "col": 3, "label": "qty-C01"},
            {"row": 6, "col": 4, "label": "verdict-C02"},
            {"row": 6, "col": 0, "label": "repeat-C-last"},
        ],
    }


def build_all(out_dir: Path = FIXTURE_DIR) -> Dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    full_pdf = out_dir / "rotated_repeated_headers.pdf"
    crop_pdf = out_dir / "rotated_repeated_headers_crop.pdf"
    write_pdf(full_pdf, build_full_canvas(), FULL_PAGE_W, FULL_PAGE_H)
    cx0, ct0, cx1, cb = CROP_BBOX
    write_pdf(crop_pdf, build_crop_canvas(), cx1 - cx0, cb - ct0)
    manifest = build_manifest(full_pdf, crop_pdf)
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> None:
    manifest = build_all()
    print(f"wrote {FIXTURE_DIR / 'rotated_repeated_headers.pdf'}")
    print(f"wrote {FIXTURE_DIR / 'rotated_repeated_headers_crop.pdf'}")
    print(f"wrote {FIXTURE_DIR / 'manifest.json'}")
    print(f"grid lines: {len(manifest['drawn_lines'])} "
          f"({len(COL_X)} vertical + {len(ROW_TOP)} horizontal)")


if __name__ == "__main__":
    main()
