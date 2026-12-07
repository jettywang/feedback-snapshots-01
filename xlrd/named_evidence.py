# -*- coding: utf-8 -*-
"""
Evidence reconstruction for defined names stored in legacy (.xls) workbooks.

Historical surveys kept their evidence in workbook *defined names* (NAME
records).  Some of those names were captured with **relative** references, and
a relative reference only denotes a real cell once it is combined with the
viewing position (the active cell / cursor) that was current when the name was
defined.  The on-disk formula stores signed offsets plus relative/absolute
flags; it does *not* store the anchor.

This module keeps the ordinary, absolute-range reading path untouched and adds
a careful, auditable layer on top of :mod:`xlrd`:

* absolute references resolve directly, exactly as before;
* relative references are only resolved when a *known check position* (anchor)
  is available, and the report records which condition supplied that anchor;
* when no anchor can be established the uncertainty is recorded and the name
  is flagged for manual review instead of guessing a cell.

The anchor may come from one of two documented sources, in priority order:

1. an externally supplied manifest of known check positions (the migration
   notes), keyed by workbook and name;
2. the ``WINDOW2`` record saved in the worksheet substream, whose active-cell
   fields record where the cursor was when the file was last saved.

Nothing here mutates the workbook; every conclusion carries its provenance.
"""

import struct

from . import compdoc
from .biffh import XL_WINDOW2, XL_WINDOW2_B2, unpack_unicode_update_pos
from .formula import get_externsheet_local_range

# WINDOW2 record-type ids, keyed by the BIFF major version actually in the file.
_WINDOW2_RECIDS = (XL_WINDOW2, XL_WINDOW2_B2)

# Outcome codes used in the report rows.
RESOLVED_ABSOLUTE = "resolved_absolute"
RESOLVED_RELATIVE = "resolved_relative"
NEEDS_REVIEW = "needs_review"
NOT_A_REFERENCE = "not_a_reference"

# Where an anchor came from, in priority order.
ANCHOR_MANIFEST = "manifest"
ANCHOR_WINDOW2 = "window2"
ANCHOR_NONE = "none"


def colname(colx):
    """Zero-based column index -> Excel column letters (``0 -> 'A'``)."""
    letters = ""
    colx += 1
    while colx:
        colx, rem = divmod(colx - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def cell_a1(rowx, colx):
    """Zero-based row/col -> A1 reference (``(0, 0) -> 'A1'``)."""
    return "%s%d" % (colname(colx), rowx + 1)


def _open_stream(path_or_bytes):
    """Return the raw BIFF workbook-stream bytes for a legacy file."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        raw = bytes(path_or_bytes)
    else:
        with open(path_or_bytes, "rb") as fh:
            raw = fh.read()
    if raw[:8] != compdoc.SIGNATURE:
        # Already a bare BIFF stream (xlrd accepts these directly).
        return raw
    cd = compdoc.CompDoc(raw, logfile=_NullLog())
    for qname in ("Workbook", "Book"):
        mem, base, length = cd.locate_named_stream(qname)
        if mem:
            if base:
                # Contiguous stream: mem is the whole file, offset by base.
                return bytes(mem[base:base + length])
            return bytes(mem[:length] if length else mem)
    raise compdoc.CompDocError("Can't find workbook stream in compound document")


class _NullLog(object):
    def write(self, _text):
        pass


def _iter_records(stream):
    """Yield ``(record_type, body_bytes)`` for every BIFF record."""
    pos = 0
    total = len(stream)
    while pos + 4 <= total:
        rectype, reclen = struct.unpack("<HH", stream[pos:pos + 4])
        body = stream[pos + 4:pos + 4 + reclen]
        yield rectype, body
        pos += 4 + reclen


def read_view_positions(stream):
    """
    Parse the ``WINDOW2`` record of each worksheet substream.

    :returns: a dict mapping the zero-based *worksheet* index to
      ``{"active_cell": (rowx, colx), "top_left": (rowx, colx)}``.

    The active cell is the saved cursor / viewing position.  Both the BIFF5/7
    (18-byte) and BIFF8 (longer) layouts are handled.
    """
    positions = {}
    sheetx = -1
    for rectype, body in _iter_records(stream):
        if rectype == 0x0809:  # BOF
            _version, doc_type = struct.unpack("<HH", body[0:4])
            if doc_type == 0x0010:  # worksheet substream
                sheetx += 1
        elif rectype in _WINDOW2_RECIDS and sheetx >= 0:
            parsed = _parse_window2(body)
            if parsed is not None:
                positions[sheetx] = parsed
    return positions


def _parse_window2(body):
    """Decode a WINDOW2 body into active-cell / top-left coordinates."""
    if len(body) >= 30:
        # BIFF8 layout: ... rwTop(I) colLeft(I) rwOper(H) colOper(H) at 18..30
        _flags, _top, _left = struct.unpack("<HHH", body[0:6])
        rw_top, col_left, rw_oper, col_oper = struct.unpack(
            "<IIHH", body[18:30])
        return {
            "active_cell": (rw_oper, col_oper),
            "top_left": (rw_top, col_left),
        }
    if len(body) == 18:
        # BIFF5/7 short layout: rwTop(H) colLeft(H) rwOper(H) colOper(H)
        _flags, _top, _left, _colour, _zoom = struct.unpack(
            "<HHHHH", body[0:10])
        rw_top, col_left, rw_oper, col_oper = struct.unpack(
            "<HHHH", body[10:18])
        return {
            "active_cell": (rw_oper, col_oper),
            "top_left": (rw_top, col_left),
        }
    return None


class RawRef(object):
    """
    A single reference decoded directly from a NAME formula token.

    Unlike :class:`xlrd.formula.Ref3D`, the relative flags here follow the
    BIFF byte layout exactly: a row is relative when bit 15 of its row word is
    set, and a column when bit 14 of its column word is set.  Coordinates use
    half-open index ranges, matching ``Ref3D.coords``.
    """

    __slots__ = (
        "shtxlo", "shtxhi", "rowxlo", "rowxhi", "colxlo", "colxhi",
        "row_rel_lo", "row_rel_hi", "col_rel_lo", "col_rel_hi",
        "sheet_relative", "token",
    )

    def __init__(self, token, sheet_bounds, bounds, row_rels, col_rels,
                 sheet_relative=False):
        self.token = token
        self.shtxlo, self.shtxhi = sheet_bounds
        (self.rowxlo, self.rowxhi, self.colxlo, self.colxhi) = bounds
        self.row_rel_lo, self.row_rel_hi = row_rels
        self.col_rel_lo, self.col_rel_hi = col_rels
        self.sheet_relative = sheet_relative

    @property
    def is_relative(self):
        return (self.sheet_relative or self.row_rel_lo or self.row_rel_hi
                or self.col_rel_lo or self.col_rel_hi)

    @property
    def relflags(self):
        return (
            self.sheet_relative, self.sheet_relative,
            self.row_rel_lo, self.row_rel_hi,
            self.col_rel_lo, self.col_rel_hi,
        )

    @property
    def coords(self):
        return (self.shtxlo, self.shtxhi, self.rowxlo, self.rowxhi,
                self.colxlo, self.colxhi)

    def __repr__(self):
        return ("RawRef(coords=%r, relflags=%r)"
                % (self.coords, self.relflags))


def _signed(value, bits):
    """Interpret the low ``bits`` of an int as a two's-complement signed int."""
    mask = 1 << (bits - 1)
    value &= (1 << bits) - 1
    return value - (1 << bits) if value & mask else value


def _row_components(word):
    """BIFF8 row word -> (stored_index_or_offset, relative_flag)."""
    relative = bool(word & 0x8000)
    return (_signed(word, 16) if relative else word & 0x7FFF), relative


def _col_components(word):
    """BIFF8 column word -> (stored_index_or_offset, relative_flag)."""
    relative = bool(word & 0x4000)
    return (_signed(word & 0x00FF, 8) if relative else word & 0x00FF), relative


def parse_name_references(book, raw_formula):
    """
    Decode the reference tokens (tRef/tArea and their 3D variants) in a NAME
    formula, applying the correct BIFF relative-flag bit positions.

    Token boundaries follow xlrd's own per-BIFF size table so variable-length
    tokens (strings, names, functions) are skipped safely.

    :returns: a list of :class:`RawRef`. Non-reference formulas return ``[]``.
    """
    data = raw_formula or b""
    refs = []
    pos = 0
    total = len(data)
    size_table = _token_size_table(book.biff_version)
    while pos < total:
        op = data[pos]
        opcode = op & 0x1F
        optype = (op & 0x60) >> 5
        opx = opcode + 32 if optype else opcode
        size = size_table[opx] if opx < len(size_table) else -2
        if size < 0:
            # Variable-length (tString/tAttr) or unexpected token; NAME
            # evidence formulas in scope use only fixed-width references, so
            # stop rather than guess a boundary.
            break
        if opx == 0x04:  # tRef (2D, relative to the current sheet)
            row_word, col_word = struct.unpack("<HH", data[pos + 1:pos + 5])
            rowx, row_rel = _row_components(row_word)
            colx, col_rel = _col_components(col_word)
            refs.append(RawRef(
                op, (0, 1), (rowx, rowx + 1, colx, colx + 1),
                (row_rel, row_rel), (col_rel, col_rel),
                sheet_relative=True,
            ))
        elif opx == 0x05:  # tArea (2D)
            r1, r2, c1, c2 = struct.unpack("<HHHH", data[pos + 1:pos + 9])
            row1, rr1 = _row_components(r1)
            row2, rr2 = _row_components(r2)
            col1, rc1 = _col_components(c1)
            col2, rc2 = _col_components(c2)
            refs.append(RawRef(
                op, (0, 1), (row1, row2 + 1, col1, col2 + 1),
                (rr1, rr2), (rc1, rc2), sheet_relative=True,
            ))
        elif opx in (0x1A, 0x3A):  # tRef3d
            extx = struct.unpack("<H", data[pos + 1:pos + 3])[0]
            row_word, col_word = struct.unpack("<HH", data[pos + 3:pos + 7])
            rowx, row_rel = _row_components(row_word)
            colx, col_rel = _col_components(col_word)
            s1, s2 = get_externsheet_local_range(book, extx)
            refs.append(RawRef(
                op, (s1, s2 + 1), (rowx, rowx + 1, colx, colx + 1),
                (row_rel, row_rel), (col_rel, col_rel),
            ))
        elif opx in (0x1B, 0x3B):  # tArea3d
            extx = struct.unpack("<H", data[pos + 1:pos + 3])[0]
            r1, r2, c1, c2 = struct.unpack("<HHHH", data[pos + 3:pos + 11])
            row1, rr1 = _row_components(r1)
            row2, rr2 = _row_components(r2)
            col1, rc1 = _col_components(c1)
            col2, rc2 = _col_components(c2)
            s1, s2 = get_externsheet_local_range(book, extx)
            refs.append(RawRef(
                op, (s1, s2 + 1), (row1, row2 + 1, col1, col2 + 1),
                (rr1, rr2), (rc1, rc2),
            ))
        pos += size
    return refs


def _token_size_table(biff_version):
    from .formula import szdict
    if biff_version in szdict:
        return szdict[biff_version]
    # Fall back to the closest supported version (NAME parsing starts at 5.0).
    nearest = min(szdict, key=lambda value: abs(value - biff_version))
    return szdict[nearest]


def is_relative(ref3d):
    """True if any sheet/row/column component of the reference is relative."""
    if isinstance(ref3d, RawRef):
        return ref3d.is_relative
    return any(ref3d.relflags)


def resolve_ref3d(ref3d, anchor_sheetx, anchor_rowx, anchor_colx):
    """
    Resolve a :class:`~xlrd.formula.Ref3D` or :class:`RawRef` against a known
    anchor.

    Absolute components are kept verbatim; relative components have the
    anchor added.  Returns a plain tuple
    ``(shtxlo, shtxhi, rowxlo, rowxhi, colxlo, colxhi)`` using half-open
    index ranges exactly like ``Ref3D.coords``.
    """
    if isinstance(ref3d, RawRef):
        slo, shi = ref3d.shtxlo, ref3d.shtxhi
        rlo, rhi, clo, chi = (
            ref3d.rowxlo, ref3d.rowxhi, ref3d.colxlo, ref3d.colxhi)
        fslo = fshi = 1 if ref3d.sheet_relative else 0
        frlo, frhi = ref3d.row_rel_lo, ref3d.row_rel_hi
        fclo, fchi = ref3d.col_rel_lo, ref3d.col_rel_hi
    else:
        slo, shi, rlo, rhi, clo, chi = ref3d.coords
        fslo, fshi, frlo, frhi, fclo, fchi = ref3d.relflags

    def pick(flag, stored, anchor):
        return stored + anchor if flag else stored

    return (
        pick(fslo, slo, anchor_sheetx),
        pick(fshi, shi, anchor_sheetx),
        pick(frlo, rlo, anchor_rowx),
        pick(frhi, rhi, anchor_rowx),
        pick(fclo, clo, anchor_colx),
        pick(fchi, chi, anchor_colx),
    )


def _box_in_bounds(book, box):
    """Clip a resolved box to the target sheet dimensions, noting clipping."""
    slo, shi, rlo, rhi, clo, chi = box
    if not (0 <= slo < book.nsheets):
        return box, True
    sheet = book.sheet_by_index(slo)
    crlo = min(max(rlo, 0), sheet.nrows)
    crhi = min(max(rhi, crlo), sheet.nrows)
    cclo = min(max(clo, 0), sheet.ncols)
    cchi = min(max(chi, cclo), sheet.ncols)
    clipped = (crlo, crhi, cclo, cchi) != (rlo, rhi, clo, chi)
    return (slo, shi, crlo, crhi, cclo, cchi), clipped


def _describe_box(book, box):
    slo, shi, rlo, rhi, clo, chi = box
    if not (0 <= slo < book.nsheets):
        return None
    if shi - slo == 1:
        sheet_part = book.sheet_names()[slo]
    else:
        last = min(shi - 1, book.nsheets - 1)
        sheet_part = "%s:%s" % (
            book.sheet_names()[slo], book.sheet_names()[last])
    start = cell_a1(rlo, clo)
    end = cell_a1(max(rhi - 1, rlo), max(chi - 1, clo))
    area = start if (rhi - rlo == 1 and chi - clo == 1) else "%s:%s" % (start, end)
    return "%s!%s" % (sheet_part, area)


def build_evidence_report(book, anchors=None, path=None, stream=None,
                          use_window2=True):
    """
    Reconstruct the evidence location of every defined name in ``book``.

    :param book: an :class:`~xlrd.book.Book` opened with :func:`xlrd.open_workbook`.
    :param anchors: optional ``{(sheet_name, name_lower): {"sheet": str,
        "rowx": int, "colx": int, "note": str}}`` manifest of known check
        positions.  ``rowx``/``colx`` are zero-based.  A workbook-global entry
        may be keyed by ``(None, name_lower)``.
    :param path: path to the legacy workbook, used to read ``WINDOW2`` view
        positions.  Required unless ``stream`` is given or the book still owns
        its raw bytes (``book.filestr``).
    :param stream: the raw BIFF workbook-stream bytes, as an alternative to
        ``path``.
    :param use_window2: when ``True`` (default) a relative name without a
        manifest entry falls back to the saved ``WINDOW2`` active cell.  Set
        ``False`` to treat any undocumented relative name as unconfirmable and
        route it to manual review (used when the saved view cannot be trusted).
    :returns: a list of report rows (dicts), one per defined name.

    Each row records the stored definition, the anchor condition used (if
    any), the resolved real cell/area with its source provenance, and an
    explicit ``review`` flag with a human reason when the location cannot be
    confirmed.
    """
    anchors = anchors or {}
    if stream is None:
        if path is not None:
            stream = _open_stream(path)
        elif book.filestr:
            stream = _open_stream(book.filestr)
        else:
            raise ValueError(
                "Need a path or raw stream to read WINDOW2 view positions")
    view_positions = read_view_positions(stream) if use_window2 else {}

    rows = []
    for name_obj in book.name_obj_list:
        rows.append(_evaluate_name(book, name_obj, anchors, view_positions))
    return rows


def _evaluate_name(book, name_obj, anchors, view_positions):
    base = {
        "name": name_obj.name,
        "scope": _scope_label(book, name_obj.scope),
        "builtin": bool(name_obj.builtin),
        "raw_formula": _hex(name_obj.raw_formula),
        "definition_text": getattr(name_obj.result, "text", None),
        "outcome": NOT_A_REFERENCE,
        "reference_kind": None,
        "anchor_source": ANCHOR_NONE,
        "anchor": None,
        "resolved": [],
        "review": False,
        "review_reason": None,
    }

    refs = parse_name_references(book, name_obj.raw_formula)
    if not refs:
        base["review_reason"] = "Name does not evaluate to a cell reference"
        return base

    base["reference_kind"] = (
        "relative" if any(is_relative(r) for r in refs) else "absolute"
    )

    if base["reference_kind"] == "absolute":
        base["outcome"] = RESOLVED_ABSOLUTE
        for ref in refs:
            base["resolved"].append(_absolute_entry(book, ref))
        return base

    return _resolve_relative(book, name_obj, refs, anchors,
                             view_positions, base)


def _resolve_relative(book, name_obj, refs, anchors, view_positions, base):
    anchor = _find_anchor(book, name_obj, refs, anchors, view_positions)
    base["anchor_source"] = anchor["source"]
    base["anchor"] = anchor["cell"]

    if anchor["cell"] is None:
        base["outcome"] = NEEDS_REVIEW
        base["review"] = True
        base["review_reason"] = anchor["reason"]
        for ref in refs:
            base["resolved"].append({
                "stored": repr(ref),
                "real_location": None,
                "provenance": "unresolved: relative reference without anchor",
            })
        return base

    sheetx, rowx, colx = anchor["cell"]
    base["outcome"] = RESOLVED_RELATIVE
    for ref in refs:
        box = resolve_ref3d(ref, sheetx, rowx, colx)
        clipped_box, was_clipped = _box_in_bounds(book, box)
        entry = {
            "stored": repr(ref),
            "real_location": _describe_box(book, clipped_box),
            "anchor_condition": anchor["condition"],
            "provenance": "%s definition + %s anchor %s" % (
                name_obj.name,
                anchor["source"],
                cell_a1(rowx, colx),
            ),
            "clipped_to_sheet": was_clipped,
        }
        base["resolved"].append(entry)
    return base


def _find_anchor(book, name_obj, refs, anchors, view_positions):
    """Establish the viewing-position anchor, manifest first then WINDOW2."""
    name_key = name_obj.name.lower()

    # 1) Externally documented known check position.
    for sheet_name in book.sheet_names():
        manifest_entry = anchors.get((sheet_name, name_key))
        if manifest_entry is not None:
            return _manifest_anchor(book, manifest_entry)

    # A workbook-global manifest entry (no sheet qualifier) is also accepted.
    manifest_entry = anchors.get((None, name_key))
    if manifest_entry is not None:
        return _manifest_anchor(book, manifest_entry)

    # 2) The saved WINDOW2 active cell on the sheet the offsets point at.
    candidate_sheets = _anchor_sheet_candidates(book, refs)
    for sheetx in candidate_sheets:
        if sheetx in view_positions:
            rowx, colx = view_positions[sheetx]["active_cell"]
            return {
                "source": ANCHOR_WINDOW2,
                "cell": (sheetx, rowx, colx),
                "condition": "WINDOW2 active cell on %s"
                             % book.sheet_names()[sheetx],
                "reason": None,
            }

    return {
        "source": ANCHOR_NONE,
        "cell": None,
        "condition": None,
        "reason": "Relative reference but no manifest check position and no "
                  "usable WINDOW2 anchor; cursor at definition time unknown",
    }


def _manifest_anchor(book, entry):
    sheet_name = entry["sheet"]
    if sheet_name not in book.sheet_names():
        return {
            "source": ANCHOR_NONE,
            "cell": None,
            "condition": None,
            "reason": "Manifest references unknown sheet %r" % sheet_name,
        }
    sheetx = book.sheet_names().index(sheet_name)
    rowx = int(entry["rowx"])
    colx = int(entry["colx"])
    return {
        "source": ANCHOR_MANIFEST,
        "cell": (sheetx, rowx, colx),
        "condition": entry.get(
            "note", "Known check position from migration notes"),
        "reason": None,
    }


def _anchor_sheet_candidates(book, refs):
    """Sheets a relative reference could be anchored on, de-duplicated."""
    candidates = []
    for ref in refs:
        fslo = ref.relflags[0]
        sheetx = ref.coords[0] if not fslo else 0
        if 0 <= sheetx < book.nsheets and sheetx not in candidates:
            candidates.append(sheetx)
    return candidates


def _absolute_entry(book, ref):
    box, was_clipped = _box_in_bounds(book, ref.coords)
    return {
        "stored": repr(ref),
        "real_location": _describe_box(book, box),
        "provenance": "absolute reference read directly from NAME record",
        "clipped_to_sheet": was_clipped,
    }


def _scope_label(book, scope):
    if scope == -1:
        return "global"
    if scope is None or not (0 <= scope < book.nsheets):
        return repr(scope)
    return book.sheet_names()[scope]


def _hex(raw):
    return bytes(raw or b"").hex()
