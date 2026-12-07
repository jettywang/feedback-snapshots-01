"""Regression contrast: wrong readers must be caught with exact coordinates.

Each test names the workbook and cell where the double diverges from the
careful, model-gated evidence, so a failure message points the business team
at a concrete sheet location instead of a generic complaint.
"""

import datetime

from .careful_reader import (
    CONFIRMED,
    EXCLUDED_METRIC,
    read_workbook,
)
from .doubles import ConvertAllNumbersReader, GlobalEpochReader
from .generate_evidence import fixture_path
from .scenario import WORKBOOKS


def _careful_index():
    index = {}
    for file_name, _datemode, _m, _d, _f in WORKBOOKS:
        _datemode, records = read_workbook(
            fixture_path(file_name), file_name
        )
        for record in records:
            index[(file_name, record["cell"])] = record
    return index


def _double_index(reader):
    index = {}
    for file_name, _datemode, _m, _d, _f in WORKBOOKS:
        _datemode, records = reader.read_workbook(
            fixture_path(file_name), file_name
        )
        for record in records:
            index[(file_name, record["cell"])] = record
    return index


CAREFUL = _careful_index()


def test_global_epoch_double_corrupts_only_the_1904_workbook():
    double = _double_index(GlobalEpochReader(global_datemode=0))

    # The 1900 workbook must be untouched: its epoch matches the global one.
    for file_name, _datemode, _m, _d, _f in WORKBOOKS:
        if file_name != "ledger_1900.xls":
            continue
        for row_index in range(6):
            for column in ("A", "C"):
                cell = "%s%d" % (column, row_index + 1)
                careful = CAREFUL[(file_name, cell)]
                if careful["confidence"] != CONFIRMED:
                    continue
                assert double[(file_name, cell)]["xlrd_datetime"] == (
                    careful["xlrd_datetime"]
                )

    # Exact failure coordinates in the 1904 workbook.
    wrong_cell = ("ledger_1904.xls", "B2")
    wrong = double[wrong_cell]
    assert wrong["xlrd_datetime"] == datetime.datetime(1995, 12, 31, 12)
    assert wrong["xlrd_datetime"] != CAREFUL[wrong_cell]["model_datetime"]
    assert CAREFUL[wrong_cell]["model_datetime"] == datetime.datetime(
        2000, 1, 1, 12
    )


def test_global_epoch_failure_message_names_workbook_and_cell():
    double = GlobalEpochReader(global_datemode=0)
    failures = []
    for file_name, _datemode, _m, _d, _f in WORKBOOKS:
        _datemode, records = double.read_workbook(
            fixture_path(file_name), file_name
        )
        for record in records:
            careful = CAREFUL[(file_name, record["cell"])]
            if (
                careful["confidence"] == CONFIRMED
                and record["xlrd_datetime"] != careful["model_datetime"]
            ):
                failures.append(
                    "%s!%s" % (file_name, record["cell"])
                )
    # Every reported failure lives in the 1904 workbook, and B2 is among them.
    assert failures, "the double must produce at least one detectable failure"
    assert all(name.startswith("ledger_1904.xls!") for name in failures)
    assert "ledger_1904.xls!B2" in failures
    assert "ledger_1904.xls!C2" in failures
    assert not any(name.startswith("ledger_1900.xls!") for name in failures)


def test_convert_all_numbers_double_fabricates_dates_from_metrics():
    double = _double_index(ConvertAllNumbersReader())

    # The metric cell at ledger_1904.xls!A2 is a plain measurement that shares
    # its raw value with the real date next to it. The double invents a date.
    fabricated = ("ledger_1904.xls", "A2")
    assert CAREFUL[fabricated]["confidence"] == EXCLUDED_METRIC
    assert CAREFUL[fabricated]["xlrd_datetime"] is None
    assert double[fabricated]["xlrd_datetime"] == datetime.datetime(
        2000, 1, 1, 12
    )

    # Symmetric fabrication in the 1900 workbook metric column.
    fabricated_1900 = ("ledger_1900.xls", "B5")
    assert CAREFUL[fabricated_1900]["confidence"] == EXCLUDED_METRIC
    assert double[fabricated_1900]["xlrd_datetime"] == datetime.datetime(
        1976, 6, 14, 9, 30
    )


def test_convert_all_numbers_failure_message_names_each_metric_cell():
    double = ConvertAllNumbersReader()
    fabricated = []
    for file_name, _datemode, metric_col, _d, _f in WORKBOOKS:
        _datemode, records = double.read_workbook(
            fixture_path(file_name), file_name
        )
        for record in records:
            careful = CAREFUL[(file_name, record["cell"])]
            if (
                careful["confidence"] == EXCLUDED_METRIC
                and record["xlrd_datetime"] is not None
            ):
                fabricated.append("%s!%s" % (file_name, record["cell"]))
    # All six metric cells in each workbook are wrongly converted.
    assert len(fabricated) == 12
    expected = set()
    for file_name, _datemode, metric_col, _d, _f in WORKBOOKS:
        for row_index in range(6):
            expected.add(
                "%s!%s%d" % (file_name, metric_col, row_index + 1)
            )
    assert set(fabricated) == expected


def test_careful_reader_rejects_both_double_strategies_on_same_raw_value():
    # The epoch-trap row is the decisive shared cell: raw 35064.5 everywhere.
    careful_1900 = CAREFUL[("ledger_1900.xls", "A2")]
    careful_1904 = CAREFUL[("ledger_1904.xls", "B2")]
    assert careful_1900["raw_value"] == careful_1904["raw_value"]
    assert careful_1900["model_datetime"] != careful_1904["model_datetime"]
    global_double = _double_index(GlobalEpochReader())
    number_double = _double_index(ConvertAllNumbersReader())
    assert global_double[("ledger_1904.xls", "B2")]["xlrd_datetime"] == (
        careful_1900["model_datetime"]
    )
    assert number_double[("ledger_1904.xls", "A2")]["xlrd_datetime"] == (
        careful_1904["model_datetime"]
    )
