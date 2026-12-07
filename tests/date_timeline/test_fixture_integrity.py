"""The committed XLS bytes must carry two real, distinct date epochs."""

import xlrd

from .biff_scan import scan
from .generate_evidence import fixture_path
from .scenario import COLUMNS, SCENARIO_ROWS, WORKBOOKS


def test_each_workbook_keeps_its_own_epoch(evidence):
    datemodes, _records = evidence
    assert datemodes["ledger_1900.xls"] == 0
    assert datemodes["ledger_1904.xls"] == 1


def test_datemode_record_present_on_disk():
    for file_name, _datemode, _m, _d, _f in WORKBOOKS:
        result = scan(fixture_path(file_name))
        assert result["datemode_record_present"] is True, file_name


def test_same_raw_serials_in_both_workbooks(evidence):
    _datemodes, records = evidence
    for row_index, (_row_id, _label, serial, _moment, _kind) in enumerate(
        SCENARIO_ROWS
    ):
        for column in COLUMNS:
            ref = "%s%d" % (column, row_index + 1)
            value_1900 = records[("ledger_1900.xls", ref)]["raw_value"]
            value_1904 = records[("ledger_1904.xls", ref)]["raw_value"]
            assert value_1900 == serial
            assert value_1904 == serial


def test_metric_and_date_formats_swap_at_same_index(evidence):
    _datemodes, records = evidence
    for row_index in range(len(SCENARIO_ROWS)):
        row = row_index + 1
        # 1900 workbook: A is the date column, B the plain metric.
        assert records[("ledger_1900.xls", "A%d" % row)]["format_category"] == "date"
        assert records[("ledger_1900.xls", "B%d" % row)]["format_category"] == "general"
        # 1904 workbook: A is the plain metric, B the date column.
        assert records[("ledger_1904.xls", "A%d" % row)]["format_category"] == "general"
        assert records[("ledger_1904.xls", "B%d" % row)]["format_category"] == "date"


def test_metric_cells_are_numeric_type_and_date_cells_are_date_type(evidence):
    _datemodes, records = evidence
    for row_index in range(len(SCENARIO_ROWS)):
        row = row_index + 1
        assert records[("ledger_1900.xls", "B%d" % row)]["xlrd_ctype"] == xlrd.XL_CELL_NUMBER
        assert records[("ledger_1900.xls", "A%d" % row)]["xlrd_ctype"] == xlrd.XL_CELL_DATE
        assert records[("ledger_1904.xls", "A%d" % row)]["xlrd_ctype"] == xlrd.XL_CELL_NUMBER
        assert records[("ledger_1904.xls", "B%d" % row)]["xlrd_ctype"] == xlrd.XL_CELL_DATE


def test_formula_cache_column_is_stored_as_biff_formula_records():
    for file_name, _datemode, _metric, _date, formula_col in WORKBOOKS:
        result = scan(fixture_path(file_name))
        expected_cells = sorted(
            (row_index, ord(formula_col) - ord("A"))
            for row_index in range(len(SCENARIO_ROWS))
        )
        assert result["formula_cells"] == expected_cells
        assert result["formula_count"] == len(SCENARIO_ROWS)
        # FORMULA records, not NUMBER records, back the cached values.
        assert result["number_count"] == len(SCENARIO_ROWS) - 2


def test_formula_cache_values_match_their_row_serials(evidence):
    _datemodes, records = evidence
    for row_index, (_row_id, _label, serial, _moment, _kind) in enumerate(
        SCENARIO_ROWS
    ):
        ref = "C%d" % (row_index + 1)
        for file_name, _datemode, _m, _d, _f in WORKBOOKS:
            record = records[(file_name, ref)]
            assert record["raw_value"] == serial
            assert record["xlrd_ctype"] == xlrd.XL_CELL_DATE
            assert record["format_category"] == "date"
