"""Standalone compatibility probe: open fixtures with whatever xlrd the
invoking interpreter provides (used by verify_all.py for a second reader)."""

import json
import sys

import xlrd

out = {}
for path in sys.argv[1:]:
    book = xlrd.open_workbook(path)
    sheet = book.sheet_by_index(0)
    out[path] = {
        "xlrd_version": xlrd.__version__,
        "xlrd_file": xlrd.__file__,
        "sheet_name": sheet.name,
        "rows": sheet.nrows,
        "cols": sheet.ncols,
        "A2_value": sheet.cell_value(1, 0),
        "A2_ctype": sheet.cell_type(1, 0),
        "A3_value": sheet.cell_value(2, 0),
        "A3_ctype": sheet.cell_type(2, 0),
    }
print(json.dumps(out, ensure_ascii=False, indent=2))
