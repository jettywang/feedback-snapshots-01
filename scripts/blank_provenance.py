#!/usr/bin/env python
"""Classify apparently-blank cells in a BIFF8 .xls by why they are blank.

Three different situations all render as an empty cell, and only the record
type plus the read layout distinguishes them:

1. ``BLANK`` record: the file explicitly stores a formatted blank
   (``XL_CELL_BLANK``, ``ctype == 6``, with a real XF index).
2. merged range interior: the merge hides the cell; whether a ``BLANK``
   record exists is independent of the merge.
3. absent record: nothing was written for that coordinate. With
   ``ragged_rows=False`` xlrd pads the row to ``ncols`` with
   ``XL_CELL_EMPTY`` and a sentinel XF of ``-1``; with
   ``ragged_rows=True`` the coordinate is simply not in the row.

Usage::

    python scripts/blank_provenance.py workbook.xls [sheet_index]
"""
from __future__ import print_function

import sys

import xlrd

CELL_NAMES = {
    xlrd.XL_CELL_EMPTY: 'empty',
    xlrd.XL_CELL_TEXT: 'text',
    xlrd.XL_CELL_NUMBER: 'number',
    xlrd.XL_CELL_DATE: 'xldate',
    xlrd.XL_CELL_BOOLEAN: 'bool',
    xlrd.XL_CELL_ERROR: 'error',
    xlrd.XL_CELL_BLANK: 'blank',
}


def merge_owner(sheet, rowx, colx):
    """Return (rlo, rhi, clo, chi, role) for the merge covering the cell."""
    for rlo, rhi, clo, chi in sheet.merged_cells:
        if rlo <= rowx < rhi and clo <= colx < chi:
            role = 'anchor' if (rowx, colx) == (rlo, clo) else 'interior'
            return rlo, rhi, clo, chi, role
    return None


def classify(sheet, rowx, colx, formatting_info):
    """Return (kind, surface, tier, evidence) for one coordinate.

    kind is one of 'data', 'blank', 'empty', 'absent'.
    """
    if colx >= sheet.row_len(rowx):
        return ('absent', 'absent', 'layout: row ends before this column',
                'row_len=%d' % sheet.row_len(rowx))

    ctype = sheet.cell_type(rowx, colx)
    value = sheet.cell_value(rowx, colx)
    owner = merge_owner(sheet, rowx, colx)

    if ctype == xlrd.XL_CELL_BLANK:
        if formatting_info:
            raw = sheet._cell_xf_indexes[rowx][colx]
            evidence = 'XL_CELL_BLANK raw_xf=%r public_xf=%r' % (
                raw, sheet.cell_xf_index(rowx, colx))
        else:
            evidence = 'XL_CELL_BLANK hidden by formatting_info=False'
        if owner:
            tier = 'file: BLANK record inside merge (%s)' % owner[4]
        else:
            tier = 'file: BLANK record outside any merge'
        return ('blank', 'blank', tier, evidence)

    if ctype == xlrd.XL_CELL_EMPTY:
        evidence = 'XL_CELL_EMPTY value=%r' % (value,)
        if not formatting_info:
            tier = 'layout: EMPTY, record presence undeterminable'
            if owner:
                tier = 'layout: EMPTY, merge unknown without formatting_info'
            return ('empty', 'empty', tier, evidence)
        raw = sheet._cell_xf_indexes[rowx][colx]
        evidence += ' raw_xf=%r' % (raw,)
        if raw != -1:
            return ('empty', 'empty', 'file: XF recorded but cell value empty', evidence)
        recorded_after = any(
            sheet._cell_xf_indexes[rowx][c] != -1
            for c in range(colx + 1, sheet.row_len(rowx))
        )
        if recorded_after:
            return ('empty', 'empty',
                    'layout: EMPTY gap between recorded cells', evidence)
        if owner:
            return ('empty', 'empty',
                    'layout: merged range, trailing EMPTY, no BLANK record', evidence)
        return ('empty', 'empty', 'layout: trailing EMPTY pad, no record', evidence)

    return ('data', CELL_NAMES.get(ctype, str(ctype)), 'file: data record',
            repr(value))


def audit(path, sheet_index=0):
    for formatting_info in (False, True):
        for ragged_rows in (False, True):
            book = xlrd.open_workbook(
                path, formatting_info=formatting_info, ragged_rows=ragged_rows,
            )
            sheet = book.sheet_by_index(sheet_index)
            print('=== formatting_info=%s ragged_rows=%s'
                  % (formatting_info, ragged_rows))
            print('nrows=%d ncols=%d row_len=%r merged_cells=%r'
                  % (sheet.nrows, sheet.ncols,
                     [sheet.row_len(r) for r in range(sheet.nrows)],
                     sheet.merged_cells))
            for rowx in range(sheet.nrows):
                for colx in range(sheet.ncols):
                    kind, surface, tier, evidence = classify(
                        sheet, rowx, colx, formatting_info,
                    )
                    marker = ' ' if kind == 'data' else '*'
                    print('%s (%d,%d) surface=%-7s tier=%-42s %s'
                          % (marker, rowx, colx, surface, tier, evidence))
            print()


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        raise SystemExit(2)
    audit(sys.argv[1], int(sys.argv[2]) if len(sys.argv) == 3 else 0)
