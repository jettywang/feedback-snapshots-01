"""Build a minimal BIFF8 .xls whose blank provenance is known at record level.

This deliberately avoids xlwt (not part of the pinned test setup). The single
sheet, ``BlankProvenance``, is laid out as:

    A1  LABELSST   '2026 Q4 Finance Summary'   (merge anchor, XF 1)
    B1  BLANK      merge interior, XF 1
    C1  BLANK      merge interior, XF 1
    D1  BLANK      standalone styled blank, XF 2 (fill pattern 13)
    A1:C1          MERGEDCELLS (0, 1, 0, 3 in xlrd's exclusive convention)

    A2..D2         LABELSST header row
    A3             LABELSST 'Travel'
    B3             NUMBER 1200.5
    C3, D3         no records at all (the "really missing columns")

Read with ``ragged_rows=False`` the reader pads rows 0-2 to ``ncols == 4``;
with ``ragged_rows=True`` row 0 has length 4 (the BLANK records exist),
row 2 has length 2.
"""
from __future__ import print_function

import struct

STRINGS = [
    '2026 Q4 Finance Summary',
    'Account',
    'Amount',
    'Note',
    'Status',
    'Travel',
]

SHEET_NAME = 'BlankProvenance'


def record(code, data):
    return struct.pack('<HH', code, len(data)) + data


def unit_string(text):
    raw = text.encode('latin-1')
    return struct.pack('<HB', len(text), 0) + raw


def xf(is_style=0, parent=0, hor=0, vert=0, fill=0, pattern=0, background=0):
    type_par = (is_style << 2) | (parent << 4)
    align1 = hor | (vert << 4)
    brd2 = fill << 26
    brd3 = pattern | (background << 7)
    return record(0x00E0, struct.pack(
        '<HHHBBBBIiH', 0, 0, type_par, align1, 0, 0, 0x3F, 0, brd2, brd3,
    ))


def sst(strings):
    body = b''.join(
        struct.pack('<HB', len(s), 0) + s.encode('latin-1') for s in strings
    )
    return struct.pack('<ii', len(strings), len(strings)) + body


def labelsst(rowx, colx, xf_index, string_index):
    return record(0x00FD, struct.pack('<HHHi', rowx, colx, xf_index, string_index))


def number(rowx, colx, xf_index, value):
    return record(0x0203, struct.pack('<HHHd', rowx, colx, xf_index, value))


def blank(rowx, colx, xf_index):
    return record(0x0201, struct.pack('<HHH', rowx, colx, xf_index))


def merged(rlo, rhi, clo, chi):
    # BIFF stores inclusive last row/col; xlrd exposes exclusive bounds.
    return record(0x00E5, struct.pack('<H', 1) + struct.pack('<HHHH', rlo, rhi - 1, clo, chi - 1))


def dimensions(nrows, ncols):
    return record(0x0200, struct.pack('<iiHHH', 0, nrows, 0, ncols, 0))


def bof(stream_type):
    return record(0x0809, struct.pack('<HHHH', 0x0600, stream_type, 0x1FAA, 0x07CD)
                  + struct.pack('<iHH', 0x0000D900, 0x0001, 0x0006))


def boundsheet(offset, name):
    return record(0x0085, struct.pack('<iBB', offset, 0, 0) + unit_string(name))


def build_bytes():
    globals_prefix = (
        bof(0x0005)
        + record(0x0042, struct.pack('<H', 1200))   # CODEPAGE: UTF-16
        + xf(is_style=1)                            # XF 0: style XF
        + xf(hor=2, vert=1)                         # XF 1: merged title
        + xf(fill=1, pattern=13, background=64)     # XF 2: styled blank
        + xf()                                      # XF 3: ordinary data
        + record(0x00FC, sst(STRINGS))
        + record(0x0022, struct.pack('<H', 0))      # DATEMODE
    )
    placeholder = boundsheet(0, SHEET_NAME)
    globals_bytes = globals_prefix + placeholder + record(0x000A, b'')
    globals_bytes = (
        globals_prefix
        + boundsheet(len(globals_bytes), SHEET_NAME)
        + record(0x000A, b'')
    )

    sheet = b''
    sheet += bof(0x0010)
    sheet += dimensions(nrows=3, ncols=4)
    sheet += labelsst(0, 0, 1, 0)
    sheet += blank(0, 1, 1)
    sheet += blank(0, 2, 1)
    sheet += blank(0, 3, 2)
    sheet += merged(0, 1, 0, 3)
    sheet += labelsst(1, 0, 3, 1)
    sheet += labelsst(1, 1, 3, 2)
    sheet += labelsst(1, 2, 3, 3)
    sheet += labelsst(1, 3, 3, 4)
    sheet += labelsst(2, 0, 3, 5)
    sheet += number(2, 1, 3, 1200.5)
    sheet += record(0x000A, b'')

    return globals_bytes + sheet
