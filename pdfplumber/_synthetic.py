"""Deterministic two-page tagged/untagged report builder.

This is intentionally a tiny hand-written PDF writer rather than a dependency
on a PDF creation library.  It keeps the fixture reproducible and lets tests
exercise the exact features the classifier cares about:

* a tagged page with H1/table cell marked content,
* a second page with the same visual title and a continuation of the same
  table, but no structure tree or marked-content tags,
* table rules that cross a page break,
* two label/value candidates with no configured category (for the pending
  bucket).
"""

from typing import Dict, List, Sequence

WIDTH, HEIGHT = 612, 792


def _pdf_name(name: str) -> str:
    out = []
    for ch in name:
        if ch.isalnum() or ch in "-_":
            out.append(ch)
        else:
            out.append("#%02x" % ord(ch))
    return "".join(out)


def _text(x: float, y: float, size: float, font: str, text: str) -> bytes:
    esc = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return f"BT /{font} {size} Tf {x} {y} Td ({esc}) Tj ET".encode("ascii")


def _tagged(tag: str, mcid: int, body: bytes) -> bytes:
    return (
        f"/{_pdf_name(tag)} << /MCID {mcid} >> BDC\n".encode("ascii")
        + body
        + b"\nEMC\n"
    )


def _hline(x0: float, x1: float, y: float, width: float = 0.7) -> bytes:
    return f"{width} w {x0} {y} m {x1} {y} l S\n".encode("ascii")


def _vline(x: float, y0: float, y1: float, width: float = 0.7) -> bytes:
    return f"{width} w {x} {y0} m {x} {y1} l S\n".encode("ascii")


def _table_lines(
    x0: float, x1: float, boundaries: Sequence[float], columns: Sequence[float]
) -> bytes:
    top, bottom = max(boundaries), min(boundaries)
    parts: List[bytes] = []
    for y in boundaries:
        parts.append(_hline(x0, x1, y))
    for x in columns:
        parts.append(_vline(x, bottom, top))
    return b"".join(parts)


def page_one_content(tagged: bool = True) -> bytes:
    out: List[bytes] = []

    def emit(tag: str, mcid: int, body: bytes) -> bytes:
        return _tagged(tag, mcid, body) if tagged else body

    # Tagged shared title (MCID 0) and section heading (MCID 1).
    out.append(emit("Title", 0, _text(72, 738, 16, "F2", "ACME COMPLIANCE REPORT")))
    out.append(emit("H2", 1, _text(72, 708, 11, "F2", "Quarterly Access Review")))
    out.append(_text(72, 650, 11, "F2", "Access Metrics"))
    # Tagged table header cells (MCID 2-4) and two tagged data rows (5-10).
    columns = [72, 300, 420, 540]
    boundaries = [620, 592, 566, 540]
    out.append(_table_lines(columns[0], columns[-1], boundaries, columns))
    header_y = 600
    for i, (x, label) in enumerate(zip(columns[:-1], ["System", "Users", "High Risk"])):
        out.append(emit("TH", 2 + i, _text(x + 4, header_y, 9, "F2", label)))
    row_y = [578, 552]
    rows = [("Alpha", "128", "7"), ("Beta", "96", "3")]
    mcid = 5
    for y, row in zip(row_y, rows):
        for x, value in zip(columns[:-1], row):
            out.append(emit("TD", mcid, _text(x + 4, y, 9, "F1", value)))
            mcid += 1
    # Untagged label/value line, intentionally not in the field config.
    out.append(_text(72, 500, 9, "F1", "Prepared by: J. Rivera"))
    return b"\n".join(out)


def page_two_content() -> bytes:
    out: List[bytes] = []
    # Same visual title and section, but no tags/structure on this page.
    out.append(_text(72, 738, 16, "F2", "ACME COMPLIANCE REPORT"))
    out.append(_text(72, 708, 11, "F2", "Quarterly Access Review"))
    out.append(_text(72, 650, 11, "F2", "Access Metrics (continued)"))
    columns = [72, 300, 420, 540]
    boundaries = [620, 596, 572, 548, 524]
    out.append(_table_lines(columns[0], columns[-1], boundaries, columns))
    # Continuation rows, deliberately without a repeated header row.
    rows = [("Gamma", "74", "12"), ("Delta", "51", "2"), ("Epsilon", "33", "1")]
    for i, row in enumerate(rows):
        y = 582 - i * 24
        for x, value in zip(columns[:-1], row):
            out.append(_text(x + 4, y, 9, "F1", value))
    out.append(_text(72, 470, 9, "F1", "Approved by: M. Chen"))
    out.append(_text(72, 452, 9, "F1", "Report ID: AR-2026-114"))
    out.append(_text(72, 30, 8, "F1", "Page 2 of 2"))
    return b"\n".join(out)


def _obj(num: int, body: bytes) -> bytes:
    return f"{num} 0 obj\n".encode("ascii") + body + b"\nendobj\n"


def build_synthetic_report(tagged: bool = True) -> bytes:
    page1_content = page_one_content(tagged=tagged)
    page2_content = page_two_content()
    stream1 = (
        f"<< /Length {len(page1_content)} >>\nstream\n".encode("ascii")
        + page1_content
        + b"\nendstream"
    )
    stream2 = (
        f"<< /Length {len(page2_content)} >>\nstream\n".encode("ascii")
        + page2_content
        + b"\nendstream"
    )

    # Explicit object-id map.  The structure tree deliberately starts at 10
    # so that a reader cannot infer the ids from a contiguous sequence.
    objects: Dict[int, bytes] = {
        1: (
            b"<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 10 0 R"
            b" /MarkInfo << /Marked true >> >>"
            if tagged
            else b"<< /Type /Catalog /Pages 2 0 R >>"
        ),
        2: b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        3: (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
            b" /Resources << /Font << /F1 7 0 R /F2 8 0 R >> >>"
            b" /Contents 5 0 R /StructParents 0 >>"
            if tagged
            else b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
            b" /Resources << /Font << /F1 7 0 R /F2 8 0 R >> >>"
            b" /Contents 5 0 R >>"
        ),
        4: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
        b" /Resources << /Font << /F1 7 0 R /F2 8 0 R >> >>"
        b" /Contents 6 0 R >>",
        5: stream1,
        6: stream2,
        7: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        8: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    }
    if tagged:
        objects.update(
            {
                10: b"<< /Type /StructTreeRoot /K 11 0 R >>",
                11: b"<< /Type /StructElem /S /Document"
                b" /K [12 0 R 13 0 R 14 0 R] /P 10 0 R >>",
                12: b"<< /Type /StructElem /S /Title /Pg 3 0 R /K 0 /P 11 0 R >>",
                13: b"<< /Type /StructElem /S /H2 /Pg 3 0 R /K 1 /P 11 0 R >>",
                14: b"<< /Type /StructElem /S /Table /Pg 3 0 R"
                b" /K [15 0 R 16 0 R] /P 11 0 R"
                b" /A << /O /Layout /BBox [72 540 540 620] >> >>",
                15: b"<< /Type /StructElem /S /TR /Pg 3 0 R"
                b" /K [17 0 R 18 0 R 19 0 R] /P 14 0 R >>",
                16: b"<< /Type /StructElem /S /TR /Pg 3 0 R"
                b" /K [21 0 R 22 0 R 23 0 R 24 0 R 25 0 R 26 0 R] /P 14 0 R >>",
                17: b"<< /Type /StructElem /S /TH /Pg 3 0 R /K 2 /P 15 0 R >>",
                18: b"<< /Type /StructElem /S /TH /Pg 3 0 R /K 3 /P 15 0 R >>",
                19: b"<< /Type /StructElem /S /TH /Pg 3 0 R /K 4 /P 15 0 R >>",
                21: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 5 /P 16 0 R >>",
                22: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 6 /P 16 0 R >>",
                23: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 7 /P 16 0 R >>",
                24: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 8 /P 16 0 R >>",
                25: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 9 /P 16 0 R >>",
                26: b"<< /Type /StructElem /S /TD /Pg 3 0 R /K 10 /P 16 0 R >>",
            }
        )

    header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    out = [header]
    offsets: Dict[int, int] = {}
    pos = len(header)
    for num in sorted(objects):
        offsets[num] = pos
        obj = _obj(num, objects[num])
        out.append(obj)
        pos += len(obj)
    xref_pos = pos
    max_id = max(objects)
    xref = [b"xref\n", f"0 {max_id + 1}\n".encode("ascii"), b"0000000000 65535 f \n"]
    for num in range(1, max_id + 1):
        off = offsets.get(num)
        if off is None:
            xref.append(b"0000000000 65535 f \n")
        else:
            xref.append(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer = (
        b"trailer\n"
        + f"<< /Size {max_id + 1} /Root 1 0 R >>\n".encode("ascii")
        + b"startxref\n"
        + f"{xref_pos}\n".encode("ascii")
        + b"%%EOF\n"
    )
    return b"".join(out + xref + [trailer])
