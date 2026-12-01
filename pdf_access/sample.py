"""Offline builder for the two-page contract-test sample.

The sample is generated in-process with no third-party dependencies:

* both pages carry the same title text, so authorization cannot be
  decided from the title alone;
* each page carries its own marker text and a differently colored
  rectangle, so page identity and object ownership are observable.
"""

from io import BytesIO
from typing import Tuple

SAMPLE_TITLE = "CONFIDENTIAL REVIEW PACKET"
PAGE_MARKERS = ("ALPHA-RECORD", "BETA-RECORD")
PAGE_FILLS = ((0.85, 0.15, 0.15), (0.15, 0.3, 0.85))


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _text_stream(title: str, marker: str, fill: Tuple[float, float, float]) -> bytes:
    safe_title = _escape_pdf_text(title)
    safe_marker = _escape_pdf_text(marker)
    red, green, blue = fill
    commands = (
        "q\n"
        f"{red:.3f} {green:.3f} {blue:.3f} rg\n"
        "72 96 170 60 re\n"
        "f\n"
        "Q\n"
        "BT\n"
        "/F1 18 Tf\n"
        "72 720 Td\n"
        f"({safe_title}) Tj\n"
        "0 -30 Td\n"
        "/F2 14 Tf\n"
        f"({safe_marker}) Tj\n"
        "ET\n"
    )
    return commands.encode("latin-1")


def build_sample_pdf() -> bytes:
    """Return the bytes of a two-page PDF with identical page titles."""

    streams = [
        _text_stream(SAMPLE_TITLE, PAGE_MARKERS[index], PAGE_FILLS[index])
        for index in range(2)
    ]

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 7 0 R /F2 8 0 R >> >> "
            b"/Contents 4 0 R >>"
        ),
        b"<< /Length " + str(len(streams[0])).encode("ascii") + b" >>\n"
        b"stream\n" + streams[0] + b"endstream",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 7 0 R /F2 8 0 R >> >> "
            b"/Contents 6 0 R >>"
        ),
        b"<< /Length " + str(len(streams[1])).encode("ascii") + b" >>\n"
        b"stream\n" + streams[1] + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    buffer = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(buffer))
        buffer.extend(f"{number} 0 obj\n".encode("ascii"))
        buffer.extend(body)
        buffer.extend(b"\nendobj\n")

    xref_offset = len(buffer)
    buffer.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buffer.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        buffer.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    buffer.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            "startxref\n"
            f"{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buffer)


def sample_stream() -> BytesIO:
    """Return a fresh, independently seekable stream over the sample."""

    return BytesIO(build_sample_pdf())
