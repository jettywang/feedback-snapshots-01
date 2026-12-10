"""Regression tests for LZW dictionary resets and truncated tails.

The scenarios come from an old PDF whose LZW stream legally restarted its
dictionary in the middle.  A control stream cut after a clear-table code used
to be reported as a normal empty stream (or as the previous segment's bytes),
while decoding a complete stream with a legal reset had to stay byte exact and
neighboring streams on the same page had to remain independent.
"""

from pathlib import Path

import pytest

from pypdf import PdfReader
from pypdf._codecs._codecs import LzwCodec
from pypdf.errors import PdfStreamError
from pypdf.filters import LZWDecode
from pypdf.generic import IndirectObject

# Codes packed at a fixed 9-bit width:
# [CLEAR_TABLE, A, B, C, CLEAR_TABLE, X, Y, Z, EOD].
RESET_STREAM = bytes.fromhex("80104844380160b25a8080")
RESET_OUTPUT = b"ABCXYZ"

# A stream holding only the initial clear-table code plus the packer padding
# byte.  The post-clear tail never arrives; the old decoder returned b"".
CLEAR_ONLY_STREAM = b"\x80\x00"

# [CLEAR_TABLE, A] repeated four times, packed into exactly 72 bits without an
# end-of-data marker.  It ends on a complete code boundary and must keep being
# accepted as a legacy, marker-less stream.
CODE_BOUNDARY_EOF_STREAM = b"\x80\x10`\x04\x18\x01\x06\x00A"


def test_legal_mid_stream_reset_keeps_both_segments() -> None:
    assert LzwCodec().decode(RESET_STREAM) == RESET_OUTPUT
    assert LZWDecode.decode(RESET_STREAM) == RESET_OUTPUT


@pytest.mark.parametrize(
    "stream",
    [
        pytest.param(CLEAR_ONLY_STREAM, id="clear-only-blank-control"),
        pytest.param(bytes.fromhex("801048443800"), id="prefix-then-clear-cut"),
        pytest.param(b"\x80", id="single-partial-byte"),
        pytest.param(LzwCodec().encode(b"Hello, World!" * 100)[:-3],
                     id="valid-stream-missing-tail"),
    ],
)
def test_truncated_tail_fails_at_its_own_end_boundary(stream: bytes) -> None:
    with pytest.raises(PdfStreamError, match="Truncated LZW stream") as exc_info:
        LzwCodec().decode(stream)
    message = str(exc_info.value)
    assert str(len(stream)) in message
    assert "end boundary at byte offset" in message


def test_clean_code_boundary_without_eod_is_still_accepted() -> None:
    assert LzwCodec().decode(CODE_BOUNDARY_EOF_STREAM) == b"AAAA"
    assert LzwCodec().decode(CODE_BOUNDARY_EOF_STREAM * 1000) == b"A" * 4000


def test_complete_empty_lzw_stream_still_decodes() -> None:
    assert LzwCodec().decode(b"") == b""
    assert LzwCodec().decode(LzwCodec().encode(b"")) == b""


def test_reused_codec_does_not_carry_dictionary_between_streams() -> None:
    codec = LzwCodec()
    previous = codec.encode(b"PREVIOUS-STREAM-BYTES " * 32)
    assert codec.decode(previous) == b"PREVIOUS-STREAM-BYTES " * 32

    with pytest.raises(PdfStreamError):
        codec.decode(CLEAR_ONLY_STREAM)

    following = codec.encode(b"FOLLOWING-STREAM-BYTES " * 32)
    assert codec.decode(following) == b"FOLLOWING-STREAM-BYTES " * 32

    # A second broken stream must still fail rather than reuse old strings.
    with pytest.raises(PdfStreamError):
        codec.decode(CLEAR_ONLY_STREAM)
    assert len(codec.decoding_table) == 4096


def _build_same_page_pdf(path: Path, good_image: bytes, bad_image: bytes,
                         content: bytes) -> None:
    """Write a one-page PDF with one good LZW image, one bad LZW image and
    one good LZW content stream sharing the page.
    """
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 7 0 R >> "
            b"/XObject << /Im0 5 0 R /Im1 4 0 R >> >> /Contents 6 0 R >>"
        ),
        b"<< /Type /XObject /Subtype /Image /Width 8 /Height 8 "
        b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /LZWDecode "
        b"/Length " + str(len(good_image)).encode() + b" >>\nstream\n"
        + good_image + b"\nendstream",
        b"<< /Type /XObject /Subtype /Image /Width 4 /Height 4 "
        b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /LZWDecode "
        b"/Length " + str(len(bad_image)).encode() + b" >>\nstream\n"
        + bad_image + b"\nendstream",
        b"<< /Filter /LZWDecode /Length " + str(len(content)).encode()
        + b" >>\nstream\n" + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    pdf = b"%PDF-1.4\n"
    offsets: list[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"

    xref_position = len(pdf)
    pdf += b"xref\n0 8\n0000000000 65535 f \n"
    for offset in offsets:
        pdf += f"{offset:010d} 00000 n \n".encode()
    pdf += (
        b"trailer\n<< /Size 8 /Root 1 0 R >>\n"
        + f"startxref\n{xref_position}\n%%EOF\n".encode()
    )
    path.write_bytes(pdf)


def test_same_page_neighbor_streams_are_independent(tmp_path: Path) -> None:
    pixels = bytes((x * 16 + y) & 0xFF for y in range(8) for x in range(8))
    good_image = LzwCodec().encode(pixels)
    bad_image = CLEAR_ONLY_STREAM
    content_plain = b"BT /F1 14 Tf 72 720 Td (RESET-NEIGHBOR-OK) Tj ET"
    content = LzwCodec().encode(content_plain)

    pdf_path = tmp_path / "lzw-reset-same-page.pdf"
    _build_same_page_pdf(pdf_path, good_image, bad_image, content)

    reader = PdfReader(pdf_path)
    page = reader.pages[0]

    # The healthy LZW content stream on the same page is fully readable.
    assert "RESET-NEIGHBOR-OK" in page.extract_text()
    assert page.get_contents().get_data() == content_plain

    # The healthy image stream decodes to its own exact bytes.
    good_stream = IndirectObject(4, 0, reader).get_object()
    assert good_stream.get_data() == pixels

    # The broken control stream fails at its own end boundary.
    bad_stream = IndirectObject(5, 0, reader).get_object()
    with pytest.raises(PdfStreamError, match="end boundary at byte offset 2"):
        bad_stream.get_data()

    # The healthy neighbor still decodes after the failure in the same reader.
    assert IndirectObject(4, 0, reader).get_object().get_data() == pixels

    # Reopening the sample gives the same isolated behavior.
    reopened = PdfReader(pdf_path)
    assert "RESET-NEIGHBOR-OK" in reopened.pages[0].extract_text()
    with pytest.raises(PdfStreamError):
        IndirectObject(5, 0, reopened).get_object().get_data()
