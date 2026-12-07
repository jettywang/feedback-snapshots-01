"""Deliberately wrong readers kept as regression contrast doubles.

Both mimic mistakes real financial pipelines make. They keep the careful
reader's xlrd plumbing but break one rule each, so the regression can prove
the careful reader catches exactly the workbook and cell the double corrupts.
"""

import xlrd
from xlrd import xldate
from xlrd.formatting import FDT

from .careful_reader import (
    BLOCKED,
    CONFIRMED,
    EXCLUDED_METRIC,
    TIME_ONLY,
    cell_ref,
)
from .time_model import is_time_only

_FORMAT_TYPE_NAME = {0: "unknown", 1: "date", 2: "number", 3: "general", 4: "text"}


class GlobalEpochReader(object):
    """Ignores each workbook's datemode and converts with one global epoch.

    The default global epoch is the common 1900 system, which is exactly the
    bug that corrupts a 1904-based workbook while leaving 1900 files intact.
    """

    def __init__(self, global_datemode=0):
        self.global_datemode = global_datemode

    def read_workbook(self, path, file_name):
        book = xlrd.open_workbook(path, formatting_info=True)
        sheet = book.sheet_by_index(0)
        records = []
        for row_index in range(sheet.nrows):
            for col_index in range(sheet.ncols):
                column = chr(ord("A") + col_index)
                xf = book.xf_list[sheet.cell_xf_index(row_index, col_index)]
                fmt = book.format_map[xf.format_key]
                value = sheet.cell_value(row_index, col_index)
                record = {
                    "workbook": file_name,
                    "cell": cell_ref(column, row_index),
                    "raw_value": value,
                    "format_category": _FORMAT_TYPE_NAME[fmt.type],
                    "datemode": book.datemode,
                    "xlrd_datetime": None,
                    "error": None,
                    "confidence": EXCLUDED_METRIC,
                }
                if fmt.type == FDT:
                    try:
                        record["xlrd_datetime"] = xldate.xldate_as_datetime(
                            value, self.global_datemode
                        )
                    except xldate.XLDateError as exc:
                        record["error"] = type(exc).__name__
                        record["confidence"] = BLOCKED
                    else:
                        record["confidence"] = (
                            TIME_ONLY if is_time_only(value) else CONFIRMED
                        )
                records.append(record)
        return book.datemode, records


class ConvertAllNumbersReader(object):
    """Converts every numeric cell with the workbook epoch, format ignored.

    Plain measurements stored as ordinary numbers are turned into dates,
    inflating the timeline with fabricated evidence.
    """

    def read_workbook(self, path, file_name):
        book = xlrd.open_workbook(path, formatting_info=True)
        sheet = book.sheet_by_index(0)
        records = []
        for row_index in range(sheet.nrows):
            for col_index in range(sheet.ncols):
                column = chr(ord("A") + col_index)
                xf = book.xf_list[sheet.cell_xf_index(row_index, col_index)]
                fmt = book.format_map[xf.format_key]
                value = sheet.cell_value(row_index, col_index)
                ctype = sheet.cell_type(row_index, col_index)
                record = {
                    "workbook": file_name,
                    "cell": cell_ref(column, row_index),
                    "raw_value": value,
                    "xlrd_ctype": ctype,
                    "format_category": _FORMAT_TYPE_NAME[fmt.type],
                    "datemode": book.datemode,
                    "xlrd_datetime": None,
                    "error": None,
                    "confidence": EXCLUDED_METRIC,
                }
                if ctype in (xlrd.XL_CELL_NUMBER, xlrd.XL_CELL_DATE):
                    try:
                        record["xlrd_datetime"] = xldate.xldate_as_datetime(
                            value, book.datemode
                        )
                    except xldate.XLDateError as exc:
                        record["error"] = type(exc).__name__
                        record["confidence"] = BLOCKED
                    else:
                        record["confidence"] = (
                            TIME_ONLY if is_time_only(value) else CONFIRMED
                        )
                records.append(record)
        return book.datemode, records
