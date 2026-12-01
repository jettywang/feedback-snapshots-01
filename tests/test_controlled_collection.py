"""Tests for the Hindsight controlled-collection convention.

Covers the authorization manifest, the per-archive scope filter (composition
with the existing --only/--skip selector), end-to-end gating on the two
synthetic dossiers with the record-only plugin, the receipt artifacts, and the
real CLI entry point with --authorization.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zoneinfo

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTROLLED_DIR = os.path.join(REPO_ROOT, 'controlled_collection')
PLUGIN_DIR = os.path.join(CONTROLLED_DIR, 'plugins')
SHIPPED_MANIFEST = os.path.join(CONTROLLED_DIR, 'authorization-manifest.json')
PLUGIN_NAME = 'record_only_logger'

sys.path.insert(0, CONTROLLED_DIR)

import build_dossiers  # noqa: E402
from pyhindsight.analysis import AnalysisSession  # noqa: E402
from pyhindsight.artifact_filter import ArtifactFilter  # noqa: E402
from pyhindsight.controlled_collection import (  # noqa: E402
    AuthorizationManifest,
    CollectionLedger,
    ControlledScope,
    ManifestError,
    build_comparison,
    scan_jsonl_output,
    write_receipt_files,
)
from pyhindsight.plugins import load_custom_plugin  # noqa: E402


def write_tmp_manifest(tmp_root, archives):
    """Write a manifest whose profile paths are relative to the manifest dir."""
    manifest_path = os.path.join(tmp_root, 'authorization-manifest.json')
    payload = {
        'convention': 'hindsight-controlled-collection/v1',
        'review_id': 'TEST-REVIEW-58290',
        'reviewer': 'test reviewer',
        'issued_at': '2026-12-02T08:30:00+08:00',
        'scope_statement': 'test scope',
        'archives': archives,
    }
    with open(manifest_path, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle)
    return manifest_path


def load_record_plugin():
    return load_custom_plugin(PLUGIN_NAME, PLUGIN_DIR)


def run_archive(tmp_root, manifest, grant, plugin_module):
    """Run one dossier through the controlled session + record plugin."""
    out_dir = os.path.join(tmp_root, 'out', grant.archive_id)
    os.makedirs(out_dir, exist_ok=True)
    jsonl_path = os.path.join(out_dir, 'shareable.jsonl')
    trace_path = os.path.join(out_dir, 'plugin-trace.jsonl')

    session = AnalysisSession()
    session.input_path = grant.profile_path
    session.selected_output_format = 'jsonl'
    session.timezone = zoneinfo.ZoneInfo('UTC')
    session.no_copy = False
    session.temp_dir = os.path.join(tmp_root, 'work', grant.archive_id)
    session.log_path = os.path.join(tmp_root, 'hindsight.log')
    session.authorization = ControlledScope(manifest, CollectionLedger())
    # Share one ledger across the two archives is done by the caller when needed;
    # here a per-session ledger is enough for the single-archive assertions.
    session.collection_ledger = session.authorization.ledger
    session.controlled_archive_id = grant.archive_id
    session.record_trace_path = trace_path

    self_ok = session.run()
    assert self_ok, session.fatal_error

    plugin_returned = plugin_module.plugin(session)
    approved, withheld = session.adjudicate_plugin_items(
        PLUGIN_NAME, getattr(plugin_module, 'PRODUCED_ITEMS', ()))
    session.generate_jsonl(jsonl_path)
    records, counts = scan_jsonl_output(jsonl_path)
    return {
        'session': session, 'jsonl_path': jsonl_path, 'trace_path': trace_path,
        'records': records, 'counts': counts, 'approved': approved,
        'withheld': withheld, 'plugin_returned': plugin_returned,
    }


class ManifestTests(unittest.TestCase):
    def test_shipped_manifest_grants_exactly_two_materials_per_archive(self):
        manifest = AuthorizationManifest.load(SHIPPED_MANIFEST)
        self.assertEqual('PRIV-REVIEW-20261202-WORK-58290', manifest.review_id)
        self.assertTrue(manifest.sha256)
        by_id = {grant.archive_id: grant for grant in manifest.archives}
        self.assertEqual(('history', 'downloads'), by_id['dossier-alpha'].approved_materials)
        self.assertEqual(('record_only.observation',),
                         by_id['dossier-alpha'].approved_plugin_kinds)
        self.assertEqual(('history',), by_id['dossier-beta'].approved_materials)
        self.assertEqual((), by_id['dossier-beta'].approved_plugin_kinds)

    def test_unknown_material_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_tmp_manifest(tmp, [{
                'archive_id': 'a', 'profile': 'dossiers/a/Profile',
                'approved_materials': ['history', 'not-a-real-artifact'],
                'approved_plugin_kinds': [],
            }])
            with self.assertRaises(ManifestError):
                AuthorizationManifest.load(path)

    def test_group_selector_is_not_accepted_as_a_material_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_tmp_manifest(tmp, [{
                'archive_id': 'a', 'profile': 'dossiers/a/Profile',
                'approved_materials': ['user-activity'],
                'approved_plugin_kinds': [],
            }])
            with self.assertRaises(ManifestError):
                AuthorizationManifest.load(path)

    def test_duplicate_archive_and_bad_kind_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for archives, fragment in (
                ([{'archive_id': 'a', 'approved_materials': ['history']},
                  {'archive_id': 'a', 'approved_materials': ['history']}],
                 'duplicate archive'),
                ([{'archive_id': 'a', 'approved_materials': ['history'],
                   'approved_plugin_kinds': ['Bad Kind']}],
                 'look like'),
                ([{'archive_id': 'a', 'approved_materials': []}],
                 'at least one'),
            ):
                path = write_tmp_manifest(tmp, archives)
                with self.assertRaises(ManifestError) as ctx:
                    AuthorizationManifest.load(path)
                self.assertIn(fragment, str(ctx.exception))


class ScopeFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, 'dossiers')
        build_dossiers.build_all(root, clean=True)
        self.manifest_path = write_tmp_manifest(self.tmp.name, [
            {'archive_id': 'dossier-alpha',
             'profile': 'dossiers/dossier-alpha/Profile',
             'approved_materials': ['history', 'downloads'],
             'approved_plugin_kinds': ['record_only.observation']},
            {'archive_id': 'dossier-beta',
             'profile': 'dossiers/dossier-beta/Profile',
             'approved_materials': ['history'],
             'approved_plugin_kinds': []},
        ])
        self.manifest = AuthorizationManifest.load(self.manifest_path)
        self.ledger = CollectionLedger()
        self.scope = ControlledScope(self.manifest, self.ledger)

    def test_explicit_profile_and_marker_resolution(self):
        alpha_profile = os.path.join(self.tmp.name, 'dossiers', 'dossier-alpha', 'Profile')
        grant, matched = self.scope.resolve_archive(alpha_profile)
        self.assertEqual('dossier-alpha', grant.archive_id)
        self.assertEqual('manifest-profile', matched)

        # Pointing at the dossier root resolves via the dossier.json marker.
        beta_root = os.path.join(self.tmp.name, 'dossiers', 'dossier-beta')
        grant, matched = self.scope.resolve_archive(beta_root)
        self.assertEqual('dossier-beta', grant.archive_id)
        self.assertTrue(matched.startswith('archive-marker:'))

    def test_filter_composes_selector_with_archive_grant(self):
        alpha_profile = self.manifest.archives[0].profile_path
        beta_profile = self.manifest.archives[1].profile_path

        alpha_filter = self.scope.scoped_filter_for(alpha_profile, ArtifactFilter())
        self.assertTrue(alpha_filter.should_parse('history'))
        self.assertTrue(alpha_filter.should_parse('downloads'))
        self.assertFalse(alpha_filter.should_parse('cookies'))

        beta_filter = self.scope.scoped_filter_for(beta_profile, ArtifactFilter())
        self.assertTrue(beta_filter.should_parse('history'))
        self.assertFalse(beta_filter.should_parse('downloads'))
        self.assertFalse(beta_filter.should_parse('cookies'))

        # The existing --only selector still narrows within the grant.
        history_only = ArtifactFilter.from_selectors(['history'], None)
        composed = self.scope.scoped_filter_for(alpha_profile, history_only)
        self.assertTrue(composed.should_parse('history'))
        self.assertFalse(composed.should_parse('downloads'))  # selector excluded
        selector_events = [e for e in self.ledger.events_of('material_decision', 'dossier-alpha')
                           if e['reason'] == 'excluded_by_selector']
        self.assertTrue(selector_events)

    def test_unlisted_profile_fails_closed(self):
        with self.assertRaises(ManifestError):
            self.scope.scoped_filter_for(os.path.join(self.tmp.name, 'outside'), ArtifactFilter())

    def test_plugin_kind_decision(self):
        self.assertTrue(self.scope.plugin_item_decision(
            'dossier-alpha', 'record_only_logger', 'record_only.observation',
            declared_kinds={'record_only.observation'}).allowed)
        denied = self.scope.plugin_item_decision(
            'dossier-beta', 'record_only_logger', 'record_only.observation',
            declared_kinds={'record_only.observation'})
        self.assertFalse(denied.allowed)
        self.assertEqual('plugin_item_kind_not_approved_for_archive', denied.reason)
        undeclared = self.scope.plugin_item_decision(
            'dossier-alpha', 'rogue', 'something.else',
            declared_kinds={'record_only.observation'})
        self.assertFalse(undeclared.allowed)
        self.assertEqual('plugin_item_kind_not_declared', undeclared.reason)


class ControlledEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, 'dossiers')
        build_dossiers.build_all(root, clean=True)
        self.manifest_path = write_tmp_manifest(self.tmp.name, [
            {'archive_id': 'dossier-alpha',
             'profile': 'dossiers/dossier-alpha/Profile',
             'approved_materials': ['history', 'downloads'],
             'approved_plugin_kinds': ['record_only.observation']},
            {'archive_id': 'dossier-beta',
             'profile': 'dossiers/dossier-beta/Profile',
             'approved_materials': ['history'],
             'approved_plugin_kinds': []},
        ])
        self.manifest = AuthorizationManifest.load(self.manifest_path)
        self.plugin = load_record_plugin()

    def test_two_dossiers_read_interpret_output_and_receipt(self):
        results = {}
        for grant in self.manifest.archives:
            results[grant.archive_id] = run_archive(
                self.tmp.name, self.manifest, grant, self.plugin)

        alpha = results['dossier-alpha']
        beta = results['dossier-beta']

        # Read stage: real parser counts from artifact results.
        alpha_results = alpha['session'].artifact_results[alpha['session'].profile_paths[0]]
        self.assertEqual(6, alpha_results['History'].count)
        self.assertEqual(2, alpha_results['History_downloads'].count)
        beta_results = beta['session'].artifact_results[beta['session'].profile_paths[0]]
        self.assertEqual(4, beta_results['History'].count)
        self.assertEqual('skipped', beta_results['History_downloads'].status)
        self.assertIsNone(beta_results['History_downloads'].count)
        self.assertEqual('downloads', beta_results['History_downloads'].artifact)

        # Output stage: JSONL data types match the grant matrix.
        self.assertEqual(6, alpha['counts'].get('chrome:history:page_visited'))
        self.assertEqual(2, alpha['counts'].get('chrome:history:file_downloaded'))
        self.assertEqual(8, alpha['counts'].get('controlled:plugin_observation'))
        self.assertEqual(8, len(alpha['approved']))
        self.assertEqual(0, len(alpha['withheld']))
        # Internal adjudication markers stay in the audit channel, not the shareable record.
        for record in alpha['records']:
            if record.get('data_type') == 'controlled:plugin_observation':
                self.assertNotIn('_controlled_adjudicated', record)
                self.assertNotIn('_controlled_decision', record)

        self.assertEqual(4, beta['counts'].get('chrome:history:page_visited'))
        self.assertNotIn('chrome:history:file_downloaded', beta['counts'])
        self.assertNotIn('controlled:plugin_observation', beta['counts'])
        self.assertEqual(0, len(beta['approved']))
        self.assertEqual(4, len(beta['withheld']))
        self.assertTrue(all(item['kind'] == 'record_only.observation' for item in beta['withheld']))

        # The plugin trace is the record-only plugin's own reading record.
        with open(alpha['trace_path'], encoding='utf-8') as handle:
            trace_lines = [line for line in handle if line.strip()]
        self.assertEqual(8, len(trace_lines))

        # Receipt + comparison render and carry the measured story.
        sections = []
        for archive_id, result in results.items():
            sections.append({
                'archive_id': archive_id,
                'label': archive_id,
                'grant': self.manifest.archive(archive_id).to_dict(),
                'read': {'records_by_material': {
                    'history': 6 if archive_id == 'dossier-alpha' else 4,
                    **({'downloads': 2} if archive_id == 'dossier-alpha' else {})}},
                'interpreted': {'observations_total': 8 if archive_id == 'dossier-alpha' else 4,
                                 'observations_by_source_material': {}},
                'output': {'shareable_jsonl': {'records': len(result['records']),
                                              'data_types': result['counts']},
                           'approved_plugin_records': result['counts'].get(
                               'controlled:plugin_observation', 0)},
                'withheld': {'count': len(result['withheld']), 'kinds': {}},
            })
        comparison = build_comparison(sections)
        self.assertTrue(any('downloads | 2 | 0' in ' | '.join(str(cell) for cell in row)
                            for row in comparison['rows']))
        receipt = {'receipt_schema': 'hindsight-controlled-collection-receipt/v1',
                   'question_id': 'TEST', 'generated_at': 'now', 'generated_by': 'test',
                   'hindsight_version': 'test', 'authorization': self.manifest.to_dict(),
                   'archives': sections, 'comparison': comparison, 'attestation': [],
                   'ledger': {'events': []}}
        json_path, md_path = write_receipt_files(receipt, os.path.join(self.tmp.name, 'receipt'))
        self.assertTrue(os.path.exists(json_path) and os.path.exists(md_path))
        md_body = open(md_path, encoding='utf-8').read()
        self.assertIn('dossier-alpha', md_body)
        self.assertIn('dossier-beta', md_body)
        self.assertIn('对照', md_body)


class CliAuthorizationTests(unittest.TestCase):
    def test_cli_with_authorization_enforces_scope_and_writes_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            dossiers_root = os.path.join(tmp, 'dossiers')
            build_dossiers.build_all(dossiers_root, clean=True)
            manifest_path = write_tmp_manifest(tmp, [
                {'archive_id': 'dossier-alpha',
                 'profile': 'dossiers/dossier-alpha/Profile',
                 'approved_materials': ['history', 'downloads'],
                 'approved_plugin_kinds': ['record_only.observation']},
                {'archive_id': 'dossier-beta',
                 'profile': 'dossiers/dossier-beta/Profile',
                 'approved_materials': ['history'],
                 'approved_plugin_kinds': []},
            ])
            out_dir = os.path.join(tmp, 'cli-out')
            os.makedirs(out_dir, exist_ok=True)
            env = dict(os.environ)
            env['HINDSIGHT_CUSTOM_PLUGIN_DIRS'] = PLUGIN_DIR
            result = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, 'hindsight.py'),
                 '-i', dossiers_root,
                 '-o', os.path.join(out_dir, 'run'),
                 '-f', 'jsonl',
                 '-l', os.path.join(out_dir, 'hindsight.log'),
                 '--temp_dir', os.path.join(out_dir, 'temp'),
                 '--authorization', manifest_path,
                 '--receipt', os.path.join(out_dir, 'receipt.json')],
                cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(0, result.returncode,
                             f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
            self.assertNotIn('Traceback', result.stdout + result.stderr)

            receipt_path = os.path.join(out_dir, 'receipt.json')
            self.assertTrue(os.path.exists(receipt_path))
            receipt = json.load(open(receipt_path, encoding='utf-8'))
            self.assertTrue(all(check['verified'] for check in receipt['attestation']),
                            json.dumps(receipt['attestation'], ensure_ascii=False, indent=2))
            self.assertEqual(['dossier-alpha', 'dossier-beta'],
                             [section['archive_id'] for section in receipt['archives']])

            # The combined shareable JSONL carries approved alpha plugin items
            # and no beta plugin items.
            records, counts = scan_jsonl_output(os.path.join(out_dir, 'run.jsonl'))
            plugin_records = [r for r in records
                              if r.get('data_type') == 'controlled:plugin_observation']
            self.assertEqual(8, len(plugin_records))
            self.assertTrue(all(r['archive_id'] == 'dossier-alpha' for r in plugin_records))

            # Default quarantine path sits next to the receipt and holds beta's 4.
            quarantine = os.path.join(out_dir, 'receipt.withheld.jsonl')
            self.assertTrue(os.path.exists(quarantine))
            quarantined = [json.loads(line) for line in open(quarantine, encoding='utf-8') if line.strip()]
            self.assertEqual(4, len(quarantined))
            self.assertTrue(all(item['archive_id'] == 'dossier-beta' for item in quarantined))


class DemoRunnerTests(unittest.TestCase):
    def test_shipped_comparison_runner_passes_all_attestations(self):
        result = subprocess.run(
            [sys.executable, os.path.join(CONTROLLED_DIR, 'run_comparison.py')],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=300)
        self.assertEqual(0, result.returncode,
                         f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
        receipt_path = os.path.join(CONTROLLED_DIR, 'output', 'authorization-receipt.json')
        self.assertTrue(os.path.exists(receipt_path))
        receipt = json.load(open(receipt_path, encoding='utf-8'))
        failed = [c for c in receipt['attestation'] if not c['verified']]
        self.assertEqual([], failed, json.dumps(failed, ensure_ascii=False))
        for artifact in ('authorization-receipt.md', 'comparison.md', 'ledger.ndjson',
                         'dossier-alpha/dossier-alpha.shareable.jsonl',
                         'dossier-beta/dossier-beta.shareable.jsonl',
                         'quarantine/dossier-beta.withheld.jsonl'):
            self.assertTrue(os.path.exists(os.path.join(CONTROLLED_DIR, 'output', artifact)),
                            artifact)


if __name__ == '__main__':
    unittest.main()
