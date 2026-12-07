"""Shared pytest fixtures for the date-calibre regression."""

import os

import pytest

from .careful_reader import read_workbook
from .scenario import WORKBOOKS
from .generate_evidence import fixture_path

HERE = os.path.dirname(os.path.abspath(__file__))


def _workbook_path(file_name):
    return fixture_path(file_name)


@pytest.fixture(scope="session")
def workbook_paths():
    paths = {}
    for file_name, _datemode, _metric_col, _date_col, _formula_col in WORKBOOKS:
        path = _workbook_path(file_name)
        assert os.path.exists(path), (
            "fixture missing: %s (run python -m tests.date_timeline.build_fixtures)"
            % path
        )
        paths[file_name] = path
    return paths


@pytest.fixture(scope="session")
def evidence(workbook_paths):
    """Careful-reader evidence keyed by ``(file_name, cell_ref)``."""
    keyed = {}
    datemodes = {}
    for file_name, path in workbook_paths.items():
        datemode, records = read_workbook(path, file_name)
        datemodes[file_name] = datemode
        for record in records:
            keyed[(file_name, record["cell"])] = record
    return datemodes, keyed


@pytest.fixture(scope="session")
def all_records(workbook_paths):
    records = []
    for file_name, path in workbook_paths.items():
        _datemode, workbook_records = read_workbook(path, file_name)
        records.extend(workbook_records)
    return records
