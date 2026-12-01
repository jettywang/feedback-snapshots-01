"""Tests for the cross-source download correlation investigation export.

The committed fixture under tests/fixtures/chrome_download_correlation/ is a
tiny Chrome profile stand-in arranging the acceptance scenario:

* one link downloaded twice as two normal completed downloads;
* the first download is recorded in both the History SQLite ``downloads``
  table and the shared_proto_db LevelDB (joined by the stable GUID);
* the second is History-only in the readable region; the proto LevelDB log has
  a damaged tail, so that source is partial and stays pending verification.
"""

import datetime as dt
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pyhindsight.artifact_filter import ArtifactFilter
from pyhindsight.analysis import AnalysisSession
from pyhindsight.download_correlation import (
    SOURCE_CHROME_HISTORY,
    SOURCE_CHROME_PROTO_DB,
    UNIT_CHROME_PRTIME_US,
    correlate_traces,
    report_from_session,
    report_to_json,
    report_to_markdown,
    traces_from_items,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = os.path.join(REPO_ROOT, 'tests', 'fixtures', 'chrome_download_correlation')
PROFILE = os.path.join(FIXTURE_DIR, 'profile')
MAKER = os.path.join(FIXTURE_DIR, 'make_fixture.py')

SHARED_URL = 'https://downloads.example.net/public/evidence-pack.zip'
GUID_A = '7d2f9a4c-3b6e-4f2a-9c81-0a5e7d3b6f21'
GUID_B = '8e30a05d-4c7f-403b-9d92-1b6f8e4c7a32'
PRTIME_A = 13439639707123456   # 2026-11-20 09:15:07.123456 UTC
PRTIME_B = 13439659351654321   # 2026-11-20 14:42:31.654321 UTC
TARGET_A = '/Users/investigator/Downloads/evidence-pack.zip'
TARGET_B = '/Users/investigator/Downloads/evidence-pack (1).zip'


def _trace(source, *, guid=None, row_id=None, key=None, raw=PRTIME_A,
           utc='2026-11-20T09:15:07.123456+00:00', basename='evidence-pack.zip',
           profile='/case/profile'):
    stable = {}
    locator = {}
    if source == SOURCE_CHROME_HISTORY:
        stable = {'guid': guid, 'history_row_id': row_id}
        locator = {'kind': 'sqlite_row', 'database': 'History', 'table': 'downloads',
                   'row_id': row_id}
        artifact = 'History'
    else:
        stable = {'guid': guid, 'leveldb_key': key or f'21_{guid}'}
        locator = {'kind': 'leveldb_record', 'store': 'shared_proto_db',
                   'leveldb_key': key or f'21_{guid}', 'sequence': 1}
        artifact = 'shared_proto_db'
    return {
        'source_id': source,
        'source_title': source,
        'profile': profile,
        'artifact_path': artifact,
        'artifact_kind': 'sqlite' if source == SOURCE_CHROME_HISTORY else 'leveldb-protobuf',
        'locator': locator,
        'row_type': 'download',
        'stable_ids': {k: v for k, v in stable.items() if v is not None},
        'url': SHARED_URL,
        'url_chain': [SHARED_URL],
        'native_fields': {'sample': 1},
        'timestamps': {'start_time': {
            'raw': raw, 'raw_type': 'int', 'unit': UNIT_CHROME_PRTIME_US,
            'epoch': '1601-01-01T00:00:00Z', 'precision': 'microsecond', 'utc': utc}},
        'evidence_summary': {'target_path': f'/Downloads/{basename}',
                             'target_basename': basename, 'state_friendly': 'Complete',
                             'received_bytes': 248392, 'total_bytes': 248392,
                             'start_utc': utc},
    }


PARTIAL_PROTO_READINESS = [
    {'profile': '/case/profile', 'source_id': SOURCE_CHROME_PROTO_DB,
     'status': 'partial', 'records_parsed': 1,
     'unparsed_sources': [{'name': '/case/profile/shared_proto_db/000003.log',
                           'relative_path': 'shared_proto_db/000003.log',
                           'reason': 'damaged LevelDB data (660 bytes skipped)'}],
     'unparsed_records': 0},
    {'profile': '/case/profile', 'source_id': SOURCE_CHROME_HISTORY,
     'status': 'complete', 'records_parsed': 2, 'unparsed_sources': [],
     'unparsed_records': 0},
]


class TestCorrelationRules(unittest.TestCase):
    """The decision logic the investigation depends on."""

    def test_same_url_different_guids_are_two_downloads_not_merged(self):
        traces = [
            _trace(SOURCE_CHROME_HISTORY, guid='G-A', row_id=1, raw=PRTIME_A,
                   utc='2026-11-20T09:15:07.123456+00:00'),
            _trace(SOURCE_CHROME_HISTORY, guid='G-B', row_id=2, raw=PRTIME_B,
                   utc='2026-11-20T14:42:31.654321+00:00',
                   basename='evidence-pack (1).zip'),
        ]
        report = correlate_traces(traces)
        self.assertEqual(1, len(report['url_groups']))
        group = report['url_groups'][0]
        self.assertEqual('two_or_more_distinct_downloads', group['conclusion'])
        self.assertEqual(2, len(report['events']))
        self.assertTrue(all(not e['cross_source'] for e in report['events']))
        self.assertEqual(2, report['summary']['distinct_download_events'])

    def test_same_url_without_any_stable_id_never_merges(self):
        first = _trace(SOURCE_CHROME_HISTORY, guid=None, row_id=None)
        second = _trace(SOURCE_CHROME_PROTO_DB, guid=None, key='21_unknown',
                        raw=PRTIME_A, utc='2026-11-20T09:15:07.123456+00:00')
        report = correlate_traces([first, second])
        self.assertEqual(2, len(report['events']))
        group = report['url_groups'][0]
        self.assertEqual('two_or_more_distinct_downloads', group['conclusion'])
        # The local-evidence suggestion is recorded but never auto-merged.
        self.assertTrue(group['possible_links'])
        self.assertIn('Do not merge on URL', group['possible_links'][0]['action'])

    def test_shared_guid_joins_the_two_sources_into_one_event(self):
        traces = [
            _trace(SOURCE_CHROME_HISTORY, guid='G-A', row_id=1),
            _trace(SOURCE_CHROME_PROTO_DB, guid='G-A', key='21_G-A'),
        ]
        report = correlate_traces(traces)
        self.assertEqual(1, len(report['events']))
        event = report['events'][0]
        self.assertTrue(event['cross_source'])
        self.assertEqual(2, len(event['member_trace_ids']))
        basis = [b for b in event['match_basis'] if b['identifier'] == 'guid']
        self.assertEqual(1, len(basis))
        self.assertEqual(['chrome.history.downloads', 'chrome.shared_proto_db.downloads'],
                         basis[0]['sources'])
        self.assertEqual('confirmed_cross_source', event['status'])
        group = report['url_groups'][0]
        self.assertEqual('one_download_multiple_source_traces', group['conclusion'])

    def test_partial_source_keeps_traces_but_marks_pending(self):
        traces = [
            _trace(SOURCE_CHROME_HISTORY, guid='G-A', row_id=1),
            _trace(SOURCE_CHROME_PROTO_DB, guid='G-A', key='21_G-A'),
            _trace(SOURCE_CHROME_HISTORY, guid='G-B', row_id=2, raw=PRTIME_B,
                   utc='2026-11-20T14:42:31.654321+00:00',
                   basename='evidence-pack (1).zip'),
        ]
        report = correlate_traces(traces, PARTIAL_PROTO_READINESS)
        self.assertEqual(2, len(report['events']))
        for event in report['events']:
            self.assertTrue(event['pending_verification'], event['event_id'])
            self.assertTrue(event['pending_reasons'])
        incomplete = [s for s in report['sources'] if s['status'] == 'partial']
        self.assertEqual(1, len(incomplete))
        self.assertIn('000003.log', incomplete[0]['unparsed_sources'][0]['name'])
        queue_kinds = {q['kind'] for q in report['verification_queue']}
        self.assertIn('incomplete_source', queue_kinds)
        self.assertIn('event_pending', queue_kinds)
        # All recovered traces are still present and linked to events.
        self.assertEqual(3, len(report['traces']))

    def test_report_is_order_independent(self):
        traces = [
            _trace(SOURCE_CHROME_HISTORY, guid=GUID_A, row_id=1),
            _trace(SOURCE_CHROME_PROTO_DB, guid=GUID_A),
            _trace(SOURCE_CHROME_HISTORY, guid=GUID_B, row_id=2, raw=PRTIME_B,
                   utc='2026-11-20T14:42:31.654321+00:00',
                   basename='evidence-pack (1).zip'),
        ]
        first = report_to_json(correlate_traces(traces, PARTIAL_PROTO_READINESS,
                                                generated_at='fixed'))
        shuffled = [traces[2], traces[0], traces[1]]
        second = report_to_json(correlate_traces(shuffled, PARTIAL_PROTO_READINESS,
                                                 generated_at='fixed'))
        self.assertEqual(first, second)

    def test_raw_time_precision_and_native_fields_are_preserved(self):
        trace = _trace(SOURCE_CHROME_HISTORY, guid=GUID_A, row_id=1)
        report = correlate_traces([trace])
        reading = report['traces'][0]['timestamps']['start_time']
        self.assertEqual(PRTIME_A, reading['raw'])
        self.assertEqual(UNIT_CHROME_PRTIME_US, reading['unit'])
        self.assertEqual('microsecond', reading['precision'])
        self.assertEqual('1601-01-01T00:00:00Z', reading['epoch'])
        self.assertEqual('2026-11-20T09:15:07.123456+00:00', reading['utc'])
        self.assertEqual(1, report['traces'][0]['native_fields']['sample'])

    def test_markdown_names_locators_and_incomplete_source(self):
        traces = [
            _trace(SOURCE_CHROME_HISTORY, guid='G-A', row_id=1),
            _trace(SOURCE_CHROME_PROTO_DB, guid='G-A'),
        ]
        report = correlate_traces(traces, PARTIAL_PROTO_READINESS)
        md = report_to_markdown(report)
        self.assertIn('DL-001', md)
        self.assertIn('"row_id": 1', md)
        self.assertIn('21_G-A', md)
        self.assertIn('000003.log', md)
        self.assertIn('pending verification', md.lower())
        self.assertTrue(json.loads(report_to_json(report)))


class TestFixtureEndToEnd(unittest.TestCase):
    """The committed small browser profile is parsed by Hindsight's real path."""

    @classmethod
    def setUpClass(cls):
        cls.session = AnalysisSession(
            input_path=PROFILE,
            timezone=dt.timezone.utc,
            no_copy=True,
            artifact_filter=ArtifactFilter.from_selectors(['downloads']),
        )
        self_ok = cls.session.run()
        assert self_ok, cls.session.fatal_error
        cls.report = report_from_session(cls.session)

    def test_fixture_files_exist(self):
        self.assertTrue(os.path.exists(os.path.join(PROFILE, 'History')))
        self.assertTrue(os.path.exists(
            os.path.join(PROFILE, 'shared_proto_db', '000003.log')))

    def test_two_download_events_one_cross_source(self):
        summary = self.report['summary']
        self.assertEqual(1, summary['url_groups'])
        self.assertEqual(SHARED_URL, self.report['url_groups'][0]['url'])
        self.assertEqual('two_or_more_distinct_downloads',
                         self.report['url_groups'][0]['conclusion'])
        self.assertEqual(2, summary['distinct_download_events'])
        self.assertEqual(3, summary['evidence_traces'])
        self.assertEqual(1, summary['cross_source_events'])

        events_by_guid = {}
        for event in self.report['events']:
            guids = set()
            for tid in event['member_trace_ids']:
                trace = next(t for t in self.report['traces'] if t['trace_id'] == tid)
                guids.add(trace['stable_ids'].get('guid'))
            events_by_guid[next(iter(guids))] = event

        cross = events_by_guid[GUID_A]
        self.assertTrue(cross['cross_source'])
        self.assertEqual({'chrome.history.downloads', 'chrome.shared_proto_db.downloads'},
                         set(cross['source_ids']))
        self.assertIn(cross['status'], ('confirmed_cross_source',
                                         'cross_source_pending_verification'))
        self.assertTrue(cross['pending_verification'])

        second = events_by_guid[GUID_B]
        self.assertFalse(second['cross_source'])
        self.assertEqual(['chrome.history.downloads'], second['source_ids'])

    def test_each_trace_locates_its_original_record(self):
        by_source_guid = {}
        for trace in self.report['traces']:
            by_source_guid[(trace['source_id'], trace['stable_ids'].get('guid'))] = trace

        history_a = by_source_guid[(SOURCE_CHROME_HISTORY, GUID_A)]
        self.assertEqual('History', history_a['artifact_path'])
        self.assertEqual('downloads', history_a['locator']['table'])
        self.assertEqual(1, history_a['locator']['row_id'])
        self.assertEqual(PRTIME_A, history_a['timestamps']['start_time']['raw'])
        self.assertEqual('microsecond',
                         history_a['timestamps']['start_time']['precision'])
        self.assertTrue(history_a['timestamps']['start_time']['utc'].startswith(
            '2026-11-20T09:15:07.123456'))
        self.assertEqual(TARGET_A, history_a['native_fields']['target_path'])
        self.assertEqual(GUID_A, history_a['native_fields'].get('guid'))

        history_b = by_source_guid[(SOURCE_CHROME_HISTORY, GUID_B)]
        self.assertEqual(2, history_b['locator']['row_id'])
        self.assertEqual(PRTIME_B, history_b['timestamps']['start_time']['raw'])
        self.assertEqual(TARGET_B, history_b['evidence_summary']['target_path'])

        proto_a = by_source_guid[(SOURCE_CHROME_PROTO_DB, GUID_A)]
        self.assertEqual('shared_proto_db', proto_a['artifact_path'])
        self.assertEqual(f'21_{GUID_A}', proto_a['locator']['leveldb_key'])
        self.assertEqual(1, proto_a['locator']['sequence'])
        self.assertEqual(PRTIME_A, proto_a['timestamps']['start_time']['raw'])
        self.assertEqual(SHARED_URL, proto_a['native_fields']['in_progress_info.url_chain'][0])
        self.assertIn('in_progress_info.target_path_pickle', proto_a['native_fields'])

    def test_proto_source_is_named_incomplete_with_damage_detail(self):
        sources = {s['source_id']: s for s in self.report['sources']}
        history = sources[SOURCE_CHROME_HISTORY]
        proto = sources[SOURCE_CHROME_PROTO_DB]
        self.assertEqual('complete', history['status'])
        self.assertEqual(2, history['records_parsed'])
        self.assertEqual('partial', proto['status'])
        self.assertEqual(1, proto['records_parsed'])
        self.assertEqual(1, len(proto['unparsed_sources']))
        problem = proto['unparsed_sources'][0]
        self.assertTrue(problem['name'].endswith(os.path.join(
            'shared_proto_db', '000003.log')))
        self.assertIn('damaged LevelDB data', problem['reason'])
        # The session's ArtifactResult carries the partial tally through the driver.
        profile_results = self.session.artifact_results[os.path.abspath(PROFILE)]
        proto_result = profile_results['shared_proto_db downloads']
        self.assertEqual('partial', proto_result.status)
        self.assertEqual(1, proto_result.unparsed_sources)
        self.assertEqual(1, proto_result.count)

    def test_report_serializes_and_markdown_walks_the_evidence(self):
        encoded = report_to_json(self.report)
        parsed = json.loads(encoded)
        self.assertEqual('hindsight-download-correlation', parsed['report_type'])
        md = report_to_markdown(self.report)
        for needle in (SHARED_URL, GUID_A, GUID_B, '000003.log',
                       '21_' + GUID_A, '"row_id": 1', '"row_id": 2',
                       'two_or_more_distinct_downloads'):
            self.assertIn(needle, md, f'markdown missing {needle}')

    def test_jsonl_export_carries_provenance_for_downloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = os.path.join(tmp, 'out.jsonl')
            self.session.generate_jsonl(jsonl_path)
            records = [json.loads(line) for line in open(jsonl_path, encoding='utf-8')
                       if line.strip()]
        downloads = [r for r in records if r.get('data_type') == 'chrome:history:file_downloaded']
        # Two History primary rows (+ possibly opened aliases) and one proto row.
        provenance_sources = {r.get('download_provenance', {}).get('source_id')
                             for r in downloads if 'download_provenance' in r}
        self.assertIn(SOURCE_CHROME_HISTORY, provenance_sources)
        self.assertIn(SOURCE_CHROME_PROTO_DB, provenance_sources)
        proto_record = next(r for r in downloads
                            if r.get('download_provenance', {}).get('source_id')
                            == SOURCE_CHROME_PROTO_DB)
        self.assertEqual(f'21_{GUID_A}',
                         proto_record['download_provenance']['locator']['leveldb_key'])


class TestFixtureGenerator(unittest.TestCase):
    """The fixed-seed maker rebuilds the stand-in into any directory."""

    def test_maker_regenerates_an_equivalent_profile(self):
        spec = importlib.util.spec_from_file_location('make_correlation_fixture', MAKER)
        maker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(maker)
        with tempfile.TemporaryDirectory() as tmp:
            profile = os.path.join(tmp, 'profile')
            paths = maker.make_fixture(profile)
            self.assertTrue(os.path.exists(paths['history']))
            self.assertTrue(os.path.exists(paths['proto_log']))

            session = AnalysisSession(
                input_path=profile, timezone=dt.timezone.utc, no_copy=True,
                artifact_filter=ArtifactFilter.from_selectors(['downloads']))
            self.assertTrue(session.run(), session.fatal_error)
            report = report_from_session(session)
            self.assertEqual(2, report['summary']['distinct_download_events'])
            self.assertEqual(3, report['summary']['evidence_traces'])
            self.assertEqual(1, report['summary']['cross_source_events'])
            proto = next(s for s in report['sources']
                         if s['source_id'] == SOURCE_CHROME_PROTO_DB)
            self.assertEqual('partial', proto['status'])


class TestCorrelationCli(unittest.TestCase):
    """The investigation export is reachable as a standalone command."""

    def test_module_cli_writes_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, 'investigation')
            result = subprocess.run(
                [sys.executable, '-m', 'pyhindsight.download_correlation',
                 '-i', PROFILE, '-o', output,
                 '--log', os.path.join(tmp, 'correlation.log'),
                 '--temp_dir', os.path.join(tmp, 'temp')],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=300)
            self.assertEqual(0, result.returncode,
                             f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
            json_path = output + '.correlation.json'
            md_path = output + '.correlation.md'
            self.assertTrue(os.path.exists(json_path), result.stdout + result.stderr)
            self.assertTrue(os.path.exists(md_path))
            report = json.load(open(json_path, encoding='utf-8'))
            self.assertEqual(2, report['summary']['distinct_download_events'])
            self.assertEqual(3, report['summary']['evidence_traces'])
            self.assertTrue(any(s['status'] == 'partial' for s in report['sources']))
            md = open(md_path, encoding='utf-8').read()
            self.assertIn('000003.log', md)

    def test_hindsight_cli_correlation_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, 'out')
            result = subprocess.run(
                [sys.executable, 'hindsight.py', '-i', PROFILE, '-o', output,
                 '-f', 'correlation', '-l', os.path.join(tmp, 'hindsight.log'),
                 '--temp_dir', os.path.join(tmp, 'temp'), '--nocopy'],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=300)
            self.assertEqual(0, result.returncode,
                             f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
            self.assertNotIn('Traceback', result.stdout + result.stderr)
            self.assertTrue(os.path.exists(output + '.correlation.json'))
            self.assertTrue(os.path.exists(output + '.correlation.md'))
            report = json.load(open(output + '.correlation.json', encoding='utf-8'))
            self.assertEqual(2, report['summary']['distinct_download_events'])


if __name__ == '__main__':
    unittest.main()
