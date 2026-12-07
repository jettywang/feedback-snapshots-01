# -*- coding: utf-8 -*-
"""
Build local sample workbooks for the named-range evidence reconstruction.

The environment has no .xls *writer*, so samples are produced by an
in-place, fixed-length patch of the existing ``namesdemo.xls`` workbook.
Only the signed row/column offsets inside relative ``tArea3d`` NAME formulas
are changed; record and stream lengths stay identical, so the OLE container,
SAT and directory entries need no rebuilding and xlrd re-opens the result.

Three workbooks are written to ``tests/samples/named_evidence/``:

* ``survey_anchor_alpha.xls`` - a relative evidence name whose real cell is
  recovered using a *documented* known check position (migration manifest);
* ``survey_anchor_bravo.xls`` - a second relative name, different anchor,
  demonstrating the same arithmetic independently;
* ``survey_no_anchor.xls`` - a relative name with no manifest entry and no
  usable WINDOW2 anchor, which the report must send to manual review.

The absolute reference sample needs no patching: ``namesdemo.xls`` already
contains plain absolute names (e.g. ``Sales``); the report reads those with
the ordinary absolute-range code path.
"""

import os
import struct

from xlrd.biffh import unpack_unicode_update_pos
from xlrd.compdoc import CompDoc

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
SOURCE_XLS = os.path.join(REPO_ROOT, "tests", "samples", "namesdemo.xls")
OUT_DIR = os.path.join(REPO_ROOT, "tests", "samples", "named_evidence")

TAREA3D = 0x3B
XL_NAME = 0x18


def _workbook_stream_offset(raw):
    cd = CompDoc(raw, logfile=_NullLog())
    for qname in ("Workbook", "Book"):
        _mem, base, length = cd.locate_named_stream(qname)
        if _mem:
            return base, length
    raise RuntimeError("workbook stream not found")


class _NullLog(object):
    def write(self, _text):
        pass


def _name_formula_locations(stream):
    """Map defined-name -> (body position, formula position, formula length)."""
    locations = {}
    pos = 0
    while pos + 4 <= len(stream):
        rectype, reclen = struct.unpack("<HH", stream[pos:pos + 4])
        body = stream[pos + 4:pos + 4 + reclen]
        if rectype == XL_NAME:
            name_len = body[3]
            formula_len = body[4]
            name, str_end = unpack_unicode_update_pos(
                body, 14, known_len=name_len)
            locations[name] = (pos + 4, pos + 4 + str_end, formula_len)
        pos += 4 + reclen
    return locations


def _pack_row_word(existing, value):
    """Encode a BIFF8 row index/offset word, preserving its relative flag."""
    if existing & 0x8000:  # bit15 = row-relative; word is a signed 16-bit offset
        if not -32768 <= value <= 32767:
            raise ValueError("row offset %d out of signed 16-bit range" % value)
        return struct.pack("<h", value)
    if value < 0:
        raise ValueError("negative value %d for an absolute row" % value)
    return struct.pack("<H", value)


def _pack_col_word(existing, value):
    """Encode a BIFF8 column word; bit14 is the relative flag, bit15 reserved."""
    reserved = existing & 0x8000  # bit15 is reserved and copied through
    if existing & 0x4000:  # bit14 = column-relative; low 8 bits are signed
        if not -128 <= value <= 127:
            raise ValueError("column offset %d outside signed 8-bit range"
                             % value)
        return struct.pack("<H", reserved | 0x4000 | (value & 0x00FF))
    if not 0 <= value <= 255:
        raise ValueError("absolute column %d outside 0..255" % value)
    return struct.pack("<H", reserved | (value & 0x00FF))


def patch_relative_area(source_path, dest_path, name, new_offsets):
    """
    Rewrite the four offsets of a relative tArea3d (0x3b) NAME formula.

    ``new_offsets`` is ``(row1, row2, col1, col2)``.  BIFF8 packs row and
    column components differently (rows use bit 15 as the relative flag with a
    signed 16-bit offset; columns use bit 14 as the flag with a signed 8-bit
    offset and reserve bit 15), so each word is re-encoded while its original
    relative/absolute flag is preserved.
    """
    raw = bytearray(open(source_path, "rb").read())
    base, stream_len = _workbook_stream_offset(bytes(raw))
    stream = bytes(raw[base:base + stream_len])
    locations = _name_formula_locations(stream)
    if name not in locations:
        raise KeyError("defined name %r not found in %s" % (name, source_path))

    _body_pos, formula_pos, formula_len = locations[name]
    formula_abs = base + formula_pos
    token = raw[formula_abs]
    if token != TAREA3D or formula_len != 11:
        raise ValueError(
            "expected an 11-byte tArea3d formula for %r, got token 0x%02x"
            % (name, token))

    # Layout after the token byte: extSheet(H) row1(H) row2(H) col1(H) col2(H)
    packers = (_pack_row_word, _pack_row_word,
               _pack_col_word, _pack_col_word)
    word_positions = (3, 5, 7, 9)
    for word_pos, packer, value in zip(word_positions, packers, new_offsets):
        field_abs = formula_abs + word_pos
        existing = struct.unpack("<H", raw[field_abs:field_abs + 2])[0]
        raw[field_abs:field_abs + 2] = packer(existing, value)

    with open(dest_path, "wb") as fh:
        fh.write(bytes(raw))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    # Offsets are (row1, row2, col1, col2); each word keeps the relative/
    # absolute flag it had in the source formula.
    #
    # Alpha: RelativePos on Sheet1, originally absolute rows with relative
    # columns. Both absolute row words are set to row 11 (rowx 10); the
    # relative column offset -10 from documented anchor Sheet1!K11
    # (rowx 10, colx 10) resolves to column A. The box is the single populated
    # evidence cell Sheet1!A11, which holds the value 42.
    alpha = os.path.join(OUT_DIR, "survey_anchor_alpha.xls")
    patch_relative_area(
        SOURCE_XLS, alpha, "RelativePos",
        new_offsets=(10, 10, -10, -10),
    )

    # Bravo: A1Z10 on Sheet3. In the source only the bottom row is relative;
    # the top row and both columns are absolute. Documented anchor
    # Sheet3!A27 (rowx 26, colx 0): the top row is fixed at row 9 (rowx 8)
    # and the relative bottom-row offset -16 lands on row 11 (rowx 10). The
    # absolute columns A..H give the populated data box Sheet3!A9:H11.
    bravo = os.path.join(OUT_DIR, "survey_anchor_bravo.xls")
    patch_relative_area(
        SOURCE_XLS, bravo, "A1Z10",
        new_offsets=(8, -16, 0, 7),
    )

    # RelativeNeg keeps its original stored offsets but ships with no manifest
    # entry and no usable WINDOW2 anchor, forcing the needs-review path.
    no_anchor = os.path.join(OUT_DIR, "survey_no_anchor.xls")
    patch_relative_area(
        SOURCE_XLS, no_anchor, "RelativeNeg",
        new_offsets=(-32, -23, -13, 12),
    )

    for path in (alpha, bravo, no_anchor):
        print("wrote", os.path.relpath(path, REPO_ROOT))


if __name__ == "__main__":
    main()
