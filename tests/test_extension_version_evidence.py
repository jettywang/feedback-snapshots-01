"""Multi-source evidence for an extension's versions and enablement.

A browser profile copied off an old machine can contain the same extension id
in several version directories under ``Extensions/`` (an upgrade leaves the
old folder behind) while Secure Preferences carries its own cached manifest
and enablement setting. The case file must answer, for every version:

* which version the install directory preserves, with the manifest path;
* which version the configuration declares, as a separate source;
* whether an explicit setting proves the extension enabled -- and, when the
  configuration is missing, unreadable, or carries no state signal, the
  conclusion stays "not verifiable" instead of assuming enabled by default.

The committed archive ``tests/fixtures/chrome/extension-evidence`` is the small
fictional case file the task asks for: two manifest directories
(``1.0.0_0`` and ``2.0.0_0``) and one Secure Preferences settings entry with
``state: 1``. Results must be identical when directory/JSON enumeration order
is swapped.
"""

import datetime
import io
import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from pyhindsight.analysis import AnalysisSession
from pyhindsight.browsers.chrome import (
    Chrome,
    config_gap_enablement,
    evaluate_extension_enablement,
)

try:
    import openpyxl
    HAS_OPENPYXL = True
except ImportError:  # openpyxl is only needed to read the generated workbook
    HAS_OPENPYXL = False

UTC = datetime.timezone.utc
TEST_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURE_PROFILE = os.path.join(TEST_DIR, 'fixtures', 'chrome', 'extension-evidence')
EXT_ID = 'a' * 32
EXT_ID_B = 'b' * 32
PREFS_NAME = 'Secure Preferences'


def parse_extension_archive(profile, swap_listdir=False):
    """Run the two Chrome extension parsers against a profile directory."""
    browser = Chrome(profile, no_copy=True, timezone=UTC)
    if swap_listdir:
        real_listdir = os.listdir

        def reversed_listing(path):
            entries = real_listdir(path)
            if os.path.basename(os.fspath(path)) in ('Extensions', EXT_ID, EXT_ID_B):
                return list(reversed(entries))
            return entries

        with mock.patch('os.listdir', side_effect=reversed_listing):
            browser.get_extensions(profile, 'Extensions')
            browser.get_extension_settings(profile, PREFS_NAME)
    else:
        browser.get_extensions(profile, 'Extensions')
        browser.get_extension_settings(profile, PREFS_NAME)
    return browser


def extension_by_id(browser, ext_id=EXT_ID):
    matches = [ext for ext in browser.installed_extensions['data'] if ext.ext_id == ext_id]
    assert len(matches) == 1, f'expected one record for {ext_id}, got {len(matches)}'
    return matches[0]


def canonical_snapshot(ext):
    """JSON-safe, order-independent-ish snapshot of everything the report traces."""
    return {
        'ext_id': ext.ext_id,
        'name': ext.name,
        'headline_version': ext.version,
        'on_disk': ext.on_disk,
        'in_secure_prefs': ext.in_secure_prefs,
        'verdict': ext.enablement_verdict,
        'summary': ext.enablement_summary,
        'enabled': ext.enabled,
        'config_status': ext.config_status,
        'version_evidence': [dict(record) for record in ext.version_evidence],
        'enablement_evidence': [dict(record) for record in ext.enablement_evidence],
    }


def build_archive(root, ext_ids=(EXT_ID,), settings=None, secure=True,
                  bad_prefs=False, versions=(('1.0.0', '1.0.0_0'), ('2.0.0', '2.0.0_0'))):
    """Create a small fictional Chrome profile with version manifests."""
    for ext_id in ext_ids:
        for version, dirname in versions:
            version_dir = os.path.join(root, 'Extensions', ext_id, dirname)
            os.makedirs(version_dir, exist_ok=True)
            with open(os.path.join(version_dir, 'manifest.json'), 'w', encoding='utf-8') as handle:
                json.dump({'name': f'Fictional {ext_id[:8]}', 'version': version}, handle)
    if not secure:
        return
    prefs_path = os.path.join(root, PREFS_NAME)
    if bad_prefs:
        with open(prefs_path, 'w', encoding='utf-8') as handle:
            handle.write('{this is not valid json')
    elif settings is not None:
        with open(prefs_path, 'w', encoding='utf-8') as handle:
            json.dump({'extensions': {'settings': settings}}, handle)


class TestCommittedFictionalArchive(unittest.TestCase):
    """The checked-in archive keeps two manifests and one existing setting."""

    @classmethod
    def setUpClass(cls):
        cls.browser = parse_extension_archive(FIXTURE_PROFILE)
        cls.ext = extension_by_id(cls.browser)

    def test_the_archive_holds_two_manifest_versions_and_one_setting(self):
        ext_dir = os.path.join(FIXTURE_PROFILE, 'Extensions', EXT_ID)
        version_dirs = sorted(name for name in os.listdir(ext_dir)
                              if os.path.isdir(os.path.join(ext_dir, name)))
        self.assertEqual(['1.0.0_0', '2.0.0_0'], version_dirs)
        with open(os.path.join(FIXTURE_PROFILE, PREFS_NAME), encoding='utf-8') as handle:
            prefs = json.load(handle)
        self.assertEqual(1, len(prefs['extensions']['settings']))
        self.assertEqual(1, prefs['extensions']['settings'][EXT_ID]['state'])

    def test_both_disk_versions_are_visible_with_source_paths(self):
        disk = [record for record in self.ext.version_evidence
                if record['kind'] == 'disk_manifest']
        self.assertEqual(['2.0.0', '1.0.0'], [record['version'] for record in disk])
        self.assertEqual(['2.0.0_0', '1.0.0_0'],
                         [record['version_directory'] for record in disk])
        expected_files = [
            os.path.join('Extensions', EXT_ID, '2.0.0_0', 'manifest.json'),
            os.path.join('Extensions', EXT_ID, '1.0.0_0', 'manifest.json'),
        ]
        self.assertEqual(expected_files, [record['file'] for record in disk])
        for record in disk:
            self.assertEqual('Extensions directory', record['source'])
            self.assertIsNone(record['json_path'])
            self.assertTrue(os.path.isfile(os.path.join(FIXTURE_PROFILE, record['file'])))
        # The headline/current version stays the newest manifest.
        self.assertEqual('2.0.0', self.ext.version)

    def test_the_config_declaration_is_a_separate_source(self):
        prefs_versions = [record for record in self.ext.version_evidence
                          if record['kind'] == 'prefs_manifest']
        self.assertEqual(1, len(prefs_versions))
        record = prefs_versions[0]
        self.assertEqual('2.0.0', record['version'])
        self.assertEqual('Secure Preferences', record['source'])
        self.assertEqual(PREFS_NAME, record['file'])
        self.assertEqual(f'extensions.settings.{EXT_ID}.manifest', record['json_path'])
        # Three declarations across two layers, disk rows ordered before config.
        self.assertEqual(['disk_manifest', 'disk_manifest', 'prefs_manifest'],
                         [record['kind'] for record in self.ext.version_evidence])

    def test_enablement_is_traced_to_the_one_existing_setting(self):
        self.assertEqual('enabled', self.ext.enablement_verdict)
        self.assertIs(True, self.ext.enabled)
        self.assertEqual('read', self.ext.config_status)
        self.assertIn('Enabled', self.ext.enablement_summary)
        self.assertIn('"state" = 1 (Enabled)', self.ext.enablement_summary)

        state_signals = [record for record in self.ext.enablement_evidence
                         if record['kind'] == 'enablement_state']
        self.assertEqual(1, len(state_signals))
        signal = state_signals[0]
        self.assertEqual(f'extensions.settings.{EXT_ID}.state', signal['json_path'])
        self.assertEqual(1, signal['raw_value'])
        self.assertIn('Enabled', signal['interpretation'])
        self.assertEqual(PREFS_NAME, signal['file'])
        # The legacy State field used by the older header rendering is still set.
        self.assertEqual('Enabled', self.ext.state)

    def test_collector_returns_every_version_newest_first(self):
        collected = Chrome.collect_extension_manifests(
            os.path.join(FIXTURE_PROFILE, 'Extensions', EXT_ID))
        self.assertEqual(['2.0.0_0', '1.0.0_0'], [name for _m, name, _p in collected])
        self.assertEqual(['2.0.0', '1.0.0'], [manifest['version'] for manifest, _n, _p in collected])
        # The single-manifest entry point keeps its historical newest-first answer.
        manifest, version_name = Chrome.load_extension_manifest(
            os.path.join(FIXTURE_PROFILE, 'Extensions', EXT_ID))
        self.assertEqual('2.0.0', manifest['version'])
        self.assertEqual('2.0.0_0', version_name)

    def test_order_swap_of_directory_enumeration_keeps_results(self):
        first = canonical_snapshot(self.ext)
        swapped_browser = parse_extension_archive(FIXTURE_PROFILE, swap_listdir=True)
        second = canonical_snapshot(extension_by_id(swapped_browser))
        self.assertEqual(first, second)

    def test_evidence_order_is_independent_of_insertion_order(self):
        # Feed the same three declarations in a deliberately shuffled order;
        # the deterministic source/version/locator sort must yield the same
        # canonical order the parser produces from disk enumeration.
        records = [
            {'source': 'Secure Preferences', 'kind': 'prefs_manifest',
             'version': '2.0.0', 'version_directory': None,
             'file': 'Secure Preferences',
             'json_path': f'extensions.settings.{EXT_ID}.manifest'},
            {'source': 'Extensions directory', 'kind': 'disk_manifest',
             'version': '1.0.0', 'version_directory': '1.0.0_0',
             'file': os.path.join('Extensions', EXT_ID, '1.0.0_0', 'manifest.json'),
             'json_path': None},
            {'source': 'Extensions directory', 'kind': 'disk_manifest',
             'version': '2.0.0', 'version_directory': '2.0.0_0',
             'file': os.path.join('Extensions', EXT_ID, '2.0.0_0', 'manifest.json'),
             'json_path': None},
        ]
        for shuffled in (records, list(reversed(records)),
                         [records[1], records[2], records[0]],
                         [records[2], records[0], records[1]]):
            ext = Chrome.BrowserExtension(
                profile='p', ext_id=EXT_ID, name='H', description=None,
                version=None, permissions=None, manifest='{}')
            for record in shuffled:
                ext.record_version_evidence(record)
            self.assertEqual(
                ['2.0.0_0', '1.0.0_0', None],
                [record['version_directory'] for record in ext.version_evidence])
            self.assertEqual(
                ['disk_manifest', 'disk_manifest', 'prefs_manifest'],
                [record['kind'] for record in ext.version_evidence])

    def test_full_profile_process_finalizes_the_same_verdict(self):
        browser = Chrome(FIXTURE_PROFILE, no_copy=True, timezone=UTC)
        browser.parse_profile()
        ext = extension_by_id(browser)
        self.assertEqual('enabled', ext.enablement_verdict)
        self.assertEqual(3, len(ext.version_evidence))

    def _session(self):
        session = AnalysisSession()
        session.timezone = UTC
        session.absorb_browser_analysis(FIXTURE_PROFILE, self.browser)
        return session

    def test_jsonl_records_carry_every_version_and_the_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, 'extensions.jsonl')
            self._session().generate_jsonl(output)
            records = [json.loads(line) for line in open(output, encoding='utf-8')
                       if '"chrome:extension:installed"' in line]
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual('enabled', record['enablement_verdict'])
        self.assertEqual('read', record['config_status'])
        self.assertEqual(3, len(record['version_evidence']))
        self.assertEqual(
            ['1.0.0', '2.0.0'],
            sorted(ev['version'] for ev in record['version_evidence'] if ev['kind'] == 'disk_manifest'))
        self.assertTrue(any(ev['json_path'] == f'extensions.settings.{EXT_ID}.manifest'
                            for ev in record['version_evidence']))
        self.assertTrue(any(ev['json_path'] == f'extensions.settings.{EXT_ID}.state'
                            and ev['raw_value'] == 1
                            for ev in record['enablement_evidence']))

    def test_sqlite_stores_verdict_and_every_evidence_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'out.sqlite')
            self._session().generate_sqlite(path)
            con = sqlite3.connect(path)
            try:
                verdict = con.execute(
                    'SELECT enablement_verdict, config_status, enablement_summary '
                    'FROM installed_extensions WHERE ext_id = ?', (EXT_ID,)).fetchone()
                self.assertEqual('enabled', verdict[0])
                self.assertEqual('read', verdict[1])
                self.assertIn('Enabled', verdict[2])
                versions = con.execute(
                    "SELECT version, version_directory, source_layer, json_path "
                    "FROM extension_evidence WHERE ext_id = ? AND evidence_type = 'version' "
                    "ORDER BY position", (EXT_ID,)).fetchall()
                self.assertEqual(3, len(versions))
                self.assertEqual(('2.0.0', '2.0.0_0', 'Extensions directory', None), versions[0])
                self.assertEqual(('1.0.0', '1.0.0_0', 'Extensions directory', None), versions[1])
                self.assertEqual(('2.0.0', None, 'Secure Preferences',
                                 f'extensions.settings.{EXT_ID}.manifest'), versions[2])
                signals = con.execute(
                    "SELECT kind, json_path, raw_value FROM extension_evidence "
                    "WHERE ext_id = ? AND evidence_type = 'enablement' ORDER BY position",
                    (EXT_ID,)).fetchall()
                self.assertIn(('enablement_state', f'extensions.settings.{EXT_ID}.state', '1'),
                              signals)
            finally:
                con.close()

    @unittest.skipUnless(HAS_OPENPYXL, 'openpyxl is required to read the generated XLSX')
    def test_excel_report_traces_each_version_and_the_enablement_conclusion(self):
        buffer = io.BytesIO()
        self._session().generate_excel(buffer)
        buffer.seek(0)
        workbook = openpyxl.load_workbook(buffer)
        self.assertIn('Extensions', workbook.sheetnames)
        sheet = workbook['Extensions']

        type_values = {}
        all_text = []
        header_text = []
        for row in sheet.iter_rows(values_only=True):
            cells = [str(cell) for cell in row if cell is not None]
            all_text.extend(cells)
            if row[1]:
                type_values.setdefault(str(row[1]), []).append(
                    str(row[2]) if len(row) > 2 and row[2] is not None else '')
            if row[0] and 'Fictional Evidence Helper' in str(row[0]):
                header_text.append(str(row[0]))

        report_text = '\n'.join(all_text)
        for needle in (
                'Enablement: Enabled',
                'version manifest (Extensions directory)',
                'version declaration (Secure Preferences)',
                f'Extensions{os.sep}{EXT_ID}{os.sep}1.0.0_0{os.sep}manifest.json',
                f'Extensions{os.sep}{EXT_ID}{os.sep}2.0.0_0{os.sep}manifest.json',
                f'extensions.settings.{EXT_ID}.manifest',
                f'extensions.settings.{EXT_ID}.state',
                '"state" = 1 (Enabled)',
        ):
            self.assertIn(needle, report_text, f'report missing evidence: {needle}')

        self.assertTrue(any('Enablement: Enabled' in header for header in header_text))
        verdict_types = [label for label in type_values if label.startswith('Enablement:')]
        self.assertEqual(['Enablement: Enabled'], verdict_types)
        disk_rows = type_values['version manifest (Extensions directory)']
        self.assertEqual(2, len(disk_rows))
        self.assertTrue(any('Version 1.0.0' in row and '1.0.0_0' in row for row in disk_rows))
        self.assertTrue(any('Version 2.0.0' in row and '2.0.0_0' in row for row in disk_rows))
        self.assertEqual(1, len(type_values['version declaration (Secure Preferences)']))


class TestConfigLayerGapsAndSignals(unittest.TestCase):
    """Missing/unreadable/flag-less configuration must never become 'enabled'."""

    def _parse(self, root):
        return extension_by_id(parse_extension_archive(root))

    def test_missing_secure_preferences_is_unverifiable_with_gap_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, secure=False)
            ext = self._parse(tmp)
            self.assertEqual('unverifiable', ext.enablement_verdict)
            self.assertIsNone(ext.enabled)
            self.assertEqual('missing', ext.config_status)
            self.assertEqual('config_gap', ext.enablement_evidence[0]['kind'])
            self.assertIn('not part of the copied profile',
                          ext.enablement_evidence[0]['interpretation'])
            # The directory evidence is untouched by the missing config layer.
            self.assertEqual(2, len([e for e in ext.version_evidence
                                      if e['kind'] == 'disk_manifest']))

    def test_unreadable_secure_preferences_is_unverifiable(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, bad_prefs=True)
            ext = self._parse(tmp)
            self.assertEqual('unverifiable', ext.enablement_verdict)
            self.assertIsNone(ext.enabled)
            self.assertEqual('unreadable', ext.config_status)
            self.assertEqual('config_gap', ext.enablement_evidence[0]['kind'])
            self.assertIn('could not be read', ext.enablement_evidence[0]['interpretation'])

    def test_entry_without_state_or_disable_reasons_is_unverifiable(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, settings={EXT_ID: {
                'location': 1,
                'manifest': {'name': 'X', 'version': '2.0.0'},
            }})
            ext = self._parse(tmp)
            self.assertEqual('unverifiable', ext.enablement_verdict)
            self.assertIsNone(ext.enabled)
            self.assertTrue(any(record['kind'] == 'enablement_missing_flag'
                               for record in ext.enablement_evidence))

    def test_legacy_state_zero_concludes_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, settings={EXT_ID: {'state': 0}})
            ext = self._parse(tmp)
            self.assertEqual('disabled', ext.enablement_verdict)
            self.assertIs(False, ext.enabled)
            signal = [r for r in ext.enablement_evidence if r['kind'] == 'enablement_state'][0]
            self.assertEqual(0, signal['raw_value'])
            self.assertIn('Disabled', signal['interpretation'])

    def test_disable_reasons_bitmask_concludes_disabled_with_reason(self):
        verdict, summary, evidence = evaluate_extension_enablement(
            EXT_ID, {'disable_reasons': 2})
        self.assertEqual('disabled', verdict)
        self.assertIn('permissions increase', summary)
        self.assertEqual('enablement_disable_reasons', evidence[0]['kind'])

    def test_explicit_zero_disable_reasons_is_an_enabled_signal(self):
        # An explicit DISABLE_NONE value is configuration evidence, unlike an
        # absent flag which must stay unverifiable.
        verdict, _summary, evidence = evaluate_extension_enablement(
            EXT_ID, {'disable_reasons': 0})
        self.assertEqual('enabled', verdict)
        self.assertEqual(1, len(evidence))

    def test_conflicting_enabled_state_and_disable_mask_concludes_disabled(self):
        verdict, _summary, evidence = evaluate_extension_enablement(
            EXT_ID, {'state': 1, 'disable_reasons': 1})
        self.assertEqual('disabled', verdict)
        kinds = {record['kind'] for record in evidence}
        self.assertEqual({'enablement_state', 'enablement_disable_reasons'}, kinds)

    def test_gap_helper_names_each_missing_layer(self):
        for status, phrase in (
                ('missing', 'not part of the copied profile'),
                ('unreadable', 'could not be read'),
                ('no_settings', 'no extensions.settings'),
                ('entry_absent', EXT_ID)):
            _verdict, summary, evidence = config_gap_enablement(EXT_ID, status, 'boom')
            self.assertEqual('unverifiable', _verdict)
            self.assertIn(phrase, summary)
            self.assertEqual('config_gap', evidence[0]['kind'])

    def test_enumeration_order_across_two_ids_does_not_change_results(self):
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            settings_a = {EXT_ID: {'state': 1}, EXT_ID_B: {'state': 0}}
            settings_b = {EXT_ID_B: {'state': 0}, EXT_ID: {'state': 1}}
            build_archive(tmp_a, ext_ids=(EXT_ID, EXT_ID_B), settings=settings_a)
            build_archive(tmp_b, ext_ids=(EXT_ID, EXT_ID_B), settings=settings_b)

            browser_a = parse_extension_archive(tmp_a)
            # Second run on the same archive with reversed directory enumeration.
            browser_a_swapped = parse_extension_archive(tmp_a, swap_listdir=True)
            browser_b = parse_extension_archive(tmp_b)

            def all_snapshots(browser):
                return {ext.ext_id: canonical_snapshot(ext)
                        for ext in browser.installed_extensions['data']}

            snapshots_a = all_snapshots(browser_a)
            self.assertEqual([EXT_ID, EXT_ID_B], sorted(snapshots_a))
            self.assertEqual(snapshots_a, all_snapshots(browser_a_swapped))
            self.assertEqual(snapshots_a, all_snapshots(browser_b))
            # Output order in installed_extensions['data'] is name-sorted, not
            # enumeration order.
            names = [ext.name for ext in browser_a.installed_extensions['data']]
            self.assertEqual(sorted(names, key=str.lower), names)

    def test_parser_call_order_settings_first_merges_to_same_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, settings={
                EXT_ID: {'state': 1, 'manifest': {'name': 'Fictional aaaaaaaa',
                                                  'version': '2.0.0'}}})

            reversed_order = Chrome(tmp, no_copy=True, timezone=UTC)
            # Configuration parser first, directory parser second.
            reversed_order.get_extension_settings(tmp, PREFS_NAME)
            reversed_order.get_extensions(tmp, 'Extensions')
            reversed_snapshot = canonical_snapshot(extension_by_id(reversed_order))

            natural = parse_extension_archive(tmp)
            natural_snapshot = canonical_snapshot(extension_by_id(natural))
            self.assertEqual(natural_snapshot, reversed_snapshot)

    def test_disk_only_parse_reports_unverifiable_instead_of_assuming_enabled(self):
        # The archive contains Secure Preferences on disk, but a caller that
        # only runs the directory parser has not examined the config layer.
        with tempfile.TemporaryDirectory() as tmp:
            build_archive(tmp, settings={EXT_ID: {'state': 1}})
            browser = Chrome(tmp, no_copy=True, timezone=UTC)
            browser.get_extensions(tmp, 'Extensions')
            ext = extension_by_id(browser)
            self.assertEqual('unverifiable', ext.enablement_verdict)
            self.assertIsNone(ext.enabled)
            self.assertEqual('missing', ext.config_status)
            self.assertEqual(2, len(ext.version_evidence))
            self.assertEqual('config_gap', ext.enablement_evidence[0]['kind'])


if __name__ == '__main__':
    unittest.main()
