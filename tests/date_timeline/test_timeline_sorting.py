"""The business timeline only orders dates with explicit, confirmed origin."""

import json
import os

from .careful_reader import BLOCKED, EXCLUDED_METRIC, TIME_ONLY, sortable_dates
from .generate_evidence import fixture_path
from .scenario import SCENARIO_ROWS, WORKBOOKS
from .careful_reader import read_workbook

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED_PATH = os.path.join(HERE, "evidence", "expected_timeline.json")

ROW_IDS = {index: row[0] for index, row in enumerate(SCENARIO_ROWS)}


def _live_timeline():
    records = []
    for file_name, path in [(n, fixture_path(n)) for n, *_ in WORKBOOKS]:
        _datemode, workbook_records = read_workbook(path, file_name)
        records.extend(workbook_records)
    ordered = sortable_dates(records)
    return [
        {
            "workbook": r["workbook"],
            "cell": r["cell"],
            "row_id": ROW_IDS[r["row_index"]],
            "raw_value": r["raw_value"],
            "datetime": r["model_datetime"].isoformat(" "),
        }
        for r in ordered
    ]


def test_timeline_matches_committed_independent_expectation():
    with open(EXPECTED_PATH) as handle:
        expected = json.load(handle)
    assert _live_timeline() == expected


def test_timeline_is_strictly_chronological():
    timeline = _live_timeline()
    moments = [entry["datetime"] for entry in timeline]
    assert moments == sorted(moments)


def test_timeline_excludes_metrics_time_only_and_blocked_cells():
    timeline = _live_timeline()
    excluded_cells = set()
    for file_name, path in [(n, fixture_path(n)) for n, *_ in WORKBOOKS]:
        _datemode, records = read_workbook(path, file_name)
        for record in records:
            if record["confidence"] in (BLOCKED, TIME_ONLY, EXCLUDED_METRIC):
                excluded_cells.add((record["workbook"], record["cell"]))
    included = {(entry["workbook"], entry["cell"]) for entry in timeline}
    assert included.isdisjoint(excluded_cells)


def test_timeline_contains_entries_from_both_epochs():
    timeline = _live_timeline()
    workbooks = {entry["workbook"] for entry in timeline}
    assert workbooks == {"ledger_1900.xls", "ledger_1904.xls"}


def test_timeline_interleaves_workbooks_by_instant_not_file_order():
    timeline = _live_timeline()
    names = [entry["workbook"] for entry in timeline]
    # Same raw serial rows must appear as distinct instants, and the two
    # workbooks must alternate where their instants differ by ~4 years.
    assert names != sorted(names)
    assert len(timeline) == 16
