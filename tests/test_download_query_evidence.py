"""Evidence behind the compatible download query, across same-version Chromium archives.

Two profiles can advertise the same Chrome version while their `History` databases do
not support the same query: one is a column short (a Guest-profile style schema gap),
one is whole and legal but simply has no downloads, one is missing altogether, and a
fourth cannot be read. Each has to be explained from what the tool actually observed,
and the explanation must come from the same query that feeds the timeline -- never a
second probe that could describe a different state.
"""

import datetime
import os
import pathlib
import sqlite3
import tempfile
import unittest

from pyhindsight.browsers.chrome import Chrome
from pyhindsight.browsers.webbrowser import (
    QUERY_OUTCOME_DATABASE_MISSING,
    QUERY_OUTCOME_EMPTY,
    QUERY_OUTCOME_FIELDS_UNAVAILABLE,
    QUERY_OUTCOME_OK,
    QUERY_OUTCOME_READ_ERROR,
)

UTC = datetime.timezone.utc
# Every archive claims the same Chrome version.
SAME_VERSION = [115]

# Chrome timestamps are microseconds since 1601-01-01 UTC.
_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=UTC)


def chrome_ts(year, month, day):
    moment = datetime.datetime(year, month, day, tzinfo=UTC)
    return int((moment - _EPOCH).total_seconds() * 1_000_000)


# Columns the v59 download query names, i.e. a schema one column short of the v115 one.
# It deliberately lacks by_web_app_id (the column v115 adds), so the v115 query cannot
# run against it and the parser must fall back.
V59_COLUMNS = [
    ('id', 'INTEGER'), ('guid', 'VARCHAR'), ('current_path', 'LONGVARCHAR'),
    ('target_path', 'LONGVARCHAR'), ('start_time', 'INTEGER'),
    ('received_bytes', 'INTEGER'), ('total_bytes', 'INTEGER'), ('state', 'INTEGER'),
    ('danger_type', 'INTEGER'), ('interrupt_reason', 'INTEGER'), ('hash', 'BLOB'),
    ('end_time', 'INTEGER'), ('opened', 'INTEGER'), ('last_access_time', 'INTEGER'),
    ('transient', 'INTEGER'), ('referrer', 'VARCHAR'), ('site_url', 'VARCHAR'),
    ('tab_url', 'VARCHAR'), ('tab_referrer_url', 'VARCHAR'), ('http_method', 'VARCHAR'),
    ('by_ext_id', 'VARCHAR'), ('by_ext_name', 'VARCHAR'), ('etag', 'VARCHAR'),
    ('last_modified', 'VARCHAR'), ('mime_type', 'VARCHAR(255)'),
    ('original_mime_type', 'VARCHAR(255)'),
]
V115_EXTRA_COLUMN = ('by_web_app_id', 'VARCHAR')


class HistoryArchiveBuilder:
    """Builds self-contained Chromium History files inside a temporary profile."""

    def __init__(self, root):
        self.root = pathlib.Path(root)

    def _profile(self, name):
        profile = self.root / name
        profile.mkdir(parents=True, exist_ok=True)
        return profile

    def _write_archive(self, profile, columns, with_rows):
        history = profile / 'History'
        con = sqlite3.connect(str(history))
        try:
            con.execute(
                'CREATE TABLE downloads ('
                + ', '.join(f'{name} {sql_type}' for name, sql_type in columns) + ')')
            con.execute(
                'CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, '
                'url LONGVARCHAR)')
            if with_rows:
                con.execute(
                    'INSERT INTO downloads (id, guid, current_path, target_path, '
                    'start_time, end_time, received_bytes, total_bytes, state, '
                    'danger_type, interrupt_reason, opened) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    (1, 'guid-1', 'C:\\Users\\u\\Downloads\\a.bin',
                     'C:\\Users\\u\\Downloads\\a.bin', chrome_ts(2024, 1, 15),
                     chrome_ts(2024, 1, 15), 10, 10, 2, 0, 0, 1))
                con.execute(
                    'INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (?, ?, ?)',
                    (1, 0, 'https://example.com/a.bin'))
            con.commit()
        finally:
            con.close()
        return history

    def full_schema_with_rows(self, name='full'):
        profile = self._profile(name)
        self._write_archive(profile, V59_COLUMNS + [V115_EXTRA_COLUMN], True)
        return profile

    def missing_column_with_rows(self, name='missing-column'):
        # Same advertised version, but the table is missing the v115-only column.
        profile = self._profile(name)
        self._write_archive(profile, V59_COLUMNS, True)
        return profile

    def legal_but_empty(self, name='empty'):
        # Whole schema (including the v115 column) but zero download rows.
        profile = self._profile(name)
        self._write_archive(profile, V59_COLUMNS + [V115_EXTRA_COLUMN], False)
        return profile

    def no_database(self, name='absent'):
        return self._profile(name)

    def unreadable(self, name='unreadable'):
        profile = self._profile(name)
        history = profile / 'History'
        # A file that is present and named like a database but is not SQLite, so the
        # open fails after the missing-file check has already passed.
        history.write_bytes(b'this is definitely not a sqlite database' * 8)
        return profile


def parse_downloads(profile):
    chrome = Chrome(str(profile), version=SAME_VERSION, no_copy=True)
    result = chrome.get_downloads(chrome.profile_path, 'History', chrome.version, 'download')
    return chrome, result


def download_evidence(chrome):
    records = [e for e in chrome.query_evidence
               if e.artifact_name == 'Download items' and e.database.endswith('History')]
    assert len(records) == 1, records
    return records[0]


class TestDownloadQueryEvidence(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.builder = HistoryArchiveBuilder(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_a_full_schema_uses_the_current_query_and_returns_rows(self):
        profile = self.builder.full_schema_with_rows()
        chrome, result = parse_downloads(profile)
        evidence = download_evidence(chrome)

        self.assertEqual(QUERY_OUTCOME_OK, evidence.outcome)
        self.assertEqual(115, evidence.compatible_version)
        self.assertEqual(115, evidence.adopted_version)
        self.assertIn('by_web_app_id', evidence.observed_columns)
        self.assertEqual([], evidence.attempts)
        self.assertIn('downloads.by_web_app_id', evidence.adopted_query)
        # One join row, one distinct download on the timeline.
        self.assertEqual(1, evidence.row_count)
        self.assertEqual(1, evidence.result_count)
        self.assertEqual(1, result.count)
        self.assertEqual(1, len(chrome.parsed_artifacts))

    def test_a_missing_column_is_reported_as_partial_fields_with_a_fallback(self):
        profile = self.builder.missing_column_with_rows()
        chrome, result = parse_downloads(profile)
        evidence = download_evidence(chrome)

        # The file and table are readable; only one field is unavailable. That is not a
        # read failure and not an empty table -- the lower-version query still returns data.
        self.assertEqual(QUERY_OUTCOME_FIELDS_UNAVAILABLE, evidence.outcome)
        self.assertEqual(115, evidence.compatible_version)
        self.assertEqual(59, evidence.adopted_version)
        self.assertNotIn('by_web_app_id', evidence.observed_columns)
        self.assertNotIn('by_web_app_id', evidence.adopted_query)
        # The observed table condition is retained: the v115 attempt and its DB error.
        self.assertEqual([115], [attempt for attempt, _ in evidence.attempts])
        self.assertIn('by_web_app_id', evidence.attempts[0][1])
        self.assertIsNotNone(evidence.reason)
        self.assertEqual(1, evidence.row_count)
        self.assertEqual(1, result.count)
        # The timeline still gets the download, parsed with the lower query semantics.
        self.assertEqual(
            'https://example.com/a.bin', chrome.parsed_artifacts[0].url)

    def test_a_legal_empty_table_is_empty_not_a_failure(self):
        profile = self.builder.legal_but_empty()
        chrome, result = parse_downloads(profile)
        evidence = download_evidence(chrome)

        self.assertEqual(QUERY_OUTCOME_EMPTY, evidence.outcome)
        self.assertEqual(115, evidence.adopted_version)
        self.assertIn('by_web_app_id', evidence.observed_columns)
        self.assertEqual(0, evidence.row_count)
        self.assertEqual(0, evidence.result_count)
        # A zero count is a real result ("read it, found nothing"), not None ("failed").
        self.assertEqual(0, result.count)
        self.assertEqual([], chrome.parsed_artifacts)

    def test_a_missing_database_is_distinct_from_an_empty_table(self):
        profile = self.builder.no_database()
        chrome, result = parse_downloads(profile)
        evidence = download_evidence(chrome)

        self.assertEqual(QUERY_OUTCOME_DATABASE_MISSING, evidence.outcome)
        self.assertIsNone(evidence.adopted_query)
        self.assertEqual([], evidence.observed_columns)
        self.assertIsNone(evidence.row_count)
        # The parser cannot read an artifact that is not there, so it returns None rather
        # than a count of zero.
        self.assertIsNone(result)

    def test_an_unreadable_database_is_a_read_error(self):
        profile = self.builder.unreadable()
        chrome, result = parse_downloads(profile)
        evidence = download_evidence(chrome)

        self.assertEqual(QUERY_OUTCOME_READ_ERROR, evidence.outcome)
        self.assertIsNone(evidence.adopted_query)
        self.assertIsNone(evidence.row_count)
        self.assertIsNotNone(evidence.reason)
        self.assertIsNone(result)

    def test_empty_table_and_read_error_both_yield_no_timeline_but_mean_different_things(self):
        # The required contrast: neither source puts a download on the timeline, yet the
        # repository evidence supports opposite conclusions.
        empty_chrome, empty_result = parse_downloads(self.builder.legal_but_empty())
        error_chrome, error_result = parse_downloads(self.builder.unreadable())

        self.assertEqual([], empty_chrome.parsed_artifacts)
        self.assertEqual([], error_chrome.parsed_artifacts)

        empty_evidence = download_evidence(empty_chrome)
        error_evidence = download_evidence(error_chrome)

        # The empty archive proves the table existed and was queried: absence of rows is
        # evidence there were no downloads.
        self.assertEqual(QUERY_OUTCOME_EMPTY, empty_evidence.outcome)
        self.assertEqual(0, empty_evidence.row_count)
        self.assertIsNotNone(empty_evidence.adopted_query)
        self.assertEqual(0, empty_result.count)

        # The unreadable archive establishes nothing about downloads: the count is unknown
        # because the database could not be opened, so no query ran.
        self.assertEqual(QUERY_OUTCOME_READ_ERROR, error_evidence.outcome)
        self.assertIsNone(error_evidence.row_count)
        self.assertIsNone(error_evidence.adopted_query)
        self.assertIsNone(error_result)

        # Same empty timeline, different recorded semantics.
        self.assertNotEqual(empty_evidence.outcome, error_evidence.outcome)


class TestEvidenceMatchesTheTimeline(unittest.TestCase):
    """The report's evidence and its rows come from one query, not a re-probe."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.builder = HistoryArchiveBuilder(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_evidence_row_count_equals_the_rows_the_timeline_was_built_from(self):
        chrome, _ = parse_downloads(self.builder.missing_column_with_rows())
        evidence = download_evidence(chrome)

        timeline_downloads = [a for a in chrome.parsed_artifacts
                              if getattr(a, 'row_type', None) == 'download']
        self.assertEqual(evidence.result_count, len(timeline_downloads))
        # And the adopted SQL is the exact string that produced those rows.
        self.assertTrue(evidence.adopted_query.lstrip().upper().startswith('SELECT'))
        self.assertEqual(59, evidence.adopted_version)

    def test_evidence_is_recorded_once_per_attempt_without_a_second_probe(self):
        # A re-probe would open the database again and append a second evidence record.
        # There must be exactly one Download-items record for the single get_downloads call.
        chrome, _ = parse_downloads(self.builder.full_schema_with_rows())
        records = [e for e in chrome.query_evidence if e.artifact_name == 'Download items']
        self.assertEqual(1, len(records))

    def test_report_output_carries_the_same_evidence(self):
        # End-to-end through an AnalysisSession into the SQLite report: the table that
        # documents the query must carry the same decision the timeline rows came from.
        from pyhindsight.analysis import AnalysisSession

        profile = self.builder.missing_column_with_rows()
        browser = Chrome(str(profile), version=SAME_VERSION, no_copy=True)
        browser.get_downloads(browser.profile_path, 'History', browser.version, 'download')

        session = AnalysisSession()
        session.absorb_browser_analysis(str(profile), browser)

        self.assertEqual(1, len(session.query_evidence))
        carried = session.query_evidence[0]
        self.assertEqual(QUERY_OUTCOME_FIELDS_UNAVAILABLE, carried['outcome'])
        self.assertEqual(str(profile), carried['profile'])

        sqlite_path = os.path.join(self._tmp.name, 'report.sqlite')
        session.generate_sqlite(sqlite_path)

        con = sqlite3.connect(sqlite_path)
        try:
            rows = con.execute(
                'SELECT profile, outcome, compatible_version, adopted_version, '
                'observed_columns, query_attempts, reason, row_count, result_count '
                'FROM query_evidence').fetchall()
        finally:
            con.close()
        self.assertEqual(1, len(rows))
        stored = dict(zip(
            ('profile', 'outcome', 'compatible', 'adopted', 'columns', 'attempts',
             'reason', 'row_count', 'result_count'), rows[0]))
        self.assertEqual(QUERY_OUTCOME_FIELDS_UNAVAILABLE, stored['outcome'])
        self.assertEqual(115, stored['compatible'])
        self.assertEqual(59, stored['adopted'])
        self.assertNotIn('by_web_app_id', stored['columns'])
        self.assertIn('by_web_app_id', stored['attempts'])
        self.assertEqual(1, stored['row_count'])
        self.assertEqual(1, stored['result_count'])

    def test_jsonl_keeps_only_timeline_records_not_evidence(self):
        # The JSONL stream's shape (datetime-bearing, filterable timeline/storage records)
        # must not gain heterogeneous evidence rows.
        import json as json_module

        from pyhindsight.analysis import AnalysisSession

        profile = self.builder.full_schema_with_rows()
        browser = Chrome(str(profile), version=SAME_VERSION, no_copy=True)
        browser.get_downloads(browser.profile_path, 'History', browser.version, 'download')
        session = AnalysisSession()
        session.absorb_browser_analysis(str(profile), browser)

        jsonl_path = os.path.join(self._tmp.name, 'report.jsonl')
        session.generate_jsonl(jsonl_path)
        records = [json_module.loads(line)
                   for line in pathlib.Path(jsonl_path).read_text().splitlines() if line]
        self.assertTrue(records)
        self.assertFalse(
            any(r.get('data_type') == 'hindsight:query_evidence' for r in records))
        # The download itself is still in the timeline stream.
        self.assertTrue(any('download' in r.get('data_type', '') for r in records))


if __name__ == '__main__':
    unittest.main()
