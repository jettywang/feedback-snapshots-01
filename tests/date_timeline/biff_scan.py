"""Low-level BIFF record probe for the committed fixtures.

The high-level xlrd API in 2.x exposes formula cells only through their
cached value, so this scanner walks the raw Workbook stream using xlrd's own
:class:`~xlrd.compdoc.CompDoc` container parser and counts BIFF records by
opcode. It is the on-disk evidence that the third column is stored as
FORMULA records (opcode ``0x0006``) rather than NUMBER records.
"""

from struct import unpack

from xlrd.biffh import XL_DATEMODE, XL_FORMAT, XL_NUMBER
from xlrd.compdoc import CompDoc

XL_FORMULA = 0x0006
XL_BOUNDSHEET = 0x0085
XL_SST = 0x00FC


def workbook_stream(path):
    with open(path, "rb") as handle:
        compdoc = CompDoc(
            handle.read(), logfile=open(__import__("os").devnull, "w")
        )
    stream = compdoc.get_named_stream("Workbook")
    if stream is None:
        stream = compdoc.get_named_stream("Book")
    return stream


def iter_records(stream):
    position = 0
    while position + 4 <= len(stream):
        opcode, length = unpack("<HH", stream[position:position + 4])
        data = stream[position + 4:position + 4 + length]
        yield opcode, data
        position += 4 + length


def scan(path):
    stream = workbook_stream(path)
    counts = {}
    formula_cells = []
    for opcode, data in iter_records(stream):
        counts[opcode] = counts.get(opcode, 0) + 1
        if opcode == XL_FORMULA:
            row, col = unpack("<HH", data[0:4])
            formula_cells.append((row, col))
    return {
        "datemode_record_present": XL_DATEMODE in counts,
        "formula_count": counts.get(XL_FORMULA, 0),
        "number_count": counts.get(XL_NUMBER, 0),
        "format_count": counts.get(XL_FORMAT, 0),
        "boundsheet_count": counts.get(XL_BOUNDSHEET, 0),
        "formula_cells": sorted(formula_cells),
    }
