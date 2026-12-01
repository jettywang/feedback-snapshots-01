# -*- coding: utf-8 -*-
"""Acceptance tests for the Firefox cache-source route trail.

The brief: when a Firefox profile is moved and its cache originally lived
elsewhere, Hindsight's report must keep every cache source it attempted and
say why a source had no results -- missing, omitted by the run's selection, or
genuinely empty of records. Reads stay inside the collected root; redirect
records and found directories are annotated separately; the route can be
re-checked after the root moves.

The three small profiles are built by
``tests/fixtures/firefox_cache_sources/cases_builder.py`` (the same builder the
standalone verification script uses) into a temporary directory, so these
tests never depend on the materialized ``cases/`` tree.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILDER_PATH = os.path.join(
    REPO_ROOT, 'tests', 'fixtures', 'firefox_cache_sources', 'cases_builder.py')

spec = importlib.util.spec_from_file_location('cache_cases_builder', BUILDER_PATH)
cases_builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases_builder)

from pyhindsight.artifact_filter import ArtifactFilter  # noqa: E402
from pyhindsight.browsers.firefox import Firefox  # noqa: E402
from pyhindsight.cache_sources import (  # noqa: E402
    PREF_DISK_CACHE_PARENT,
    SOURCE_FOUND,
    SOURCE_MISSING,
    SOURCE_NO_RECORDS,
    SOURCE_OMITTED,
    CacheSourceTrail,
    build_cache_source_trail,
    map_into_root,
    read_preference_redirects,
)


def build_cases(testcase):
    tmp = tempfile.TemporaryDirectory()
    testcase.addCleanup(tmp.cleanup)
    return cases_builder.build_all(os.path.join(tmp.name, 'cases')), tmp.name


def parse_and_finalize(testcase, profile, trail):
    """Run the real cache2 parser on the selected source and close the trail."""
    selected = trail.selected_attempt()
    if selected is None:
        return []
    temp_dir = os.path.join(testcase._tmp_root, 'ff-temp') if hasattr(
        testcase, '_tmp_root') else None
    ff = Firefox(profile, no_copy=True, temp_dir=temp_dir)
    count = ff.get_cache(selected.path)
    refs = [{'entry': item.locations, 'url': item.url,
             'row_type': item.row_type} for item in ff.parsed_artifacts]
    trail.finalize_cache_parse(count=count,
                               skipped=ff.cache_parse_stats.get('unparseable', 0),
                               file_count=ff.cache_parse_stats.get('entry_files'),
                               refs=refs)
    return refs


class TestPreferenceRedirectRecords(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = os.path.join(self.tmp.name, 'profile.default')
        os.makedirs(self.profile)

    def _write_prefs(self, text, name='prefs.js'):
        with open(os.path.join(self.profile, name), 'w', encoding='utf-8') as f:
            f.write(text)

    def test_windows_spelling_is_decoded_and_kept_as_a_record(self):
        # The file carries JS-escaped backslashes; the decoded value is the
        # path Firefox recorded on the original (Windows) machine.
        self._write_prefs(
            '// comment\n'
            'user_pref("browser.cache.disk.parent_directory", '
            '"C:\\\\OldMachine\\\\Users\\\\bob\\\\firefox-cache\\\\prof.default");\n'
            'user_pref("browser.startup.homepage", "https://example.test/");\n')
        records = read_preference_redirects(self.profile)
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual('preference', record.kind)
        self.assertEqual(PREF_DISK_CACHE_PARENT, record.pref)
        self.assertEqual('prefs.js', record.source)
        self.assertIn('prefs.js:2', record.detail)
        self.assertEqual(r'C:\OldMachine\Users\bob\firefox-cache\prof.default',
                         record.raw_value)

    def test_user_js_is_read_and_duplicate_lines_collapse(self):
        value = '/srv/evidence/cache/prof.default'
        line = f'user_pref("{PREF_DISK_CACHE_PARENT}", "{value}");\n'
        self._write_prefs(line)
        self._write_prefs(line + line, name='user.js')
        records = read_preference_redirects(self.profile)
        # prefs.js one + user.js one (the duplicated line inside user.js is
        # the same record and collapses).
        self.assertEqual({'prefs.js', 'user.js'}, {r.source for r in records})
        self.assertEqual(2, len(records))
        self.assertTrue(all(r.raw_value == value for r in records))

    def test_no_redirect_pref_yields_no_records(self):
        self._write_prefs('user_pref("network.proxy.type", 0);\n')
        self.assertEqual([], read_preference_redirects(self.profile))

    def test_quoted_value_with_escaped_quote(self):
        self._write_prefs(
            f'user_pref("{PREF_DISK_CACHE_PARENT}", '
            '"/data/cache/with\\"quote/prof");\n')
        records = read_preference_redirects(self.profile)
        self.assertEqual(1, len(records))
        self.assertIn('with"quote', records[0].raw_value)


class TestRootRemapping(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, 'collected-root')
        os.makedirs(self.root)

    def test_absolute_path_inside_root_maps_directly(self):
        target = os.path.join(self.root, 'Users', 'bob', 'Caches', 'p.default')
        logical, host, confinement = map_into_root(target, self.root)
        self.assertEqual('Users/bob/Caches/p.default', logical)
        self.assertEqual(os.path.abspath(target), host)
        self.assertEqual('inside_root', confinement)

    def test_recorded_foreign_path_remaps_by_existing_suffix(self):
        preserved = os.path.join(self.root, 'firefox-cache', 'p.default')
        os.makedirs(preserved)
        foreign = r'C:\OldMachine\Users\bob\firefox-cache\p.default'
        logical, host, confinement = map_into_root(foreign, self.root)
        self.assertEqual('firefox-cache/p.default', logical)
        self.assertEqual(os.path.abspath(preserved), host)
        self.assertEqual('remapped', confinement)

    def test_unmappable_foreign_path_is_planned_under_root(self):
        foreign = '/some/other/workstation/nowhere/cache-base'
        logical, host, confinement = map_into_root(foreign, self.root)
        self.assertTrue(host.startswith(os.path.abspath(self.root)))
        self.assertEqual('root_relative_planned', confinement)
        self.assertEqual('some/other/workstation/nowhere/cache-base', logical)

    def test_without_root_paths_are_not_confined(self):
        _, host, confinement = map_into_root('/anything/cache2/entries', None)
        self.assertEqual('/anything/cache2/entries', host)
        self.assertEqual('unbounded', confinement)


class TestThreeSmallProfiles(unittest.TestCase):
    """The three required cases, built fresh in a temp collection."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._tmp_root = self.tmp.name
        self.cases = cases_builder.build_all(os.path.join(self.tmp.name, 'cases'))

    def test_redirect_case_keeps_record_and_found_directory_separate(self):
        info = self.cases['redirect']
        trail = build_cache_source_trail(info['profile'], root=info['root'])

        kinds = [(r.kind, r.pref) for r in trail.redirects]
        self.assertIn(('preference', PREF_DISK_CACHE_PARENT), kinds)

        by_role = {a.role: a for a in trail.attempts}
        self.assertEqual(SOURCE_MISSING, by_role['profile_local'].status)
        pref = by_role['pref_redirect']
        self.assertEqual(SOURCE_FOUND, pref.status)
        self.assertEqual('remapped', pref.confinement)
        self.assertEqual('firefox-cache/redir01.default/cache2/entries',
                         pref.logical_path)
        self.assertTrue(os.path.samefile(pref.path, info['entries_dir']))
        # The redirect record points at the original spelling; the attempt
        # checks the root-bounded directory -- the two are distinct objects.
        redirect = next(r for r in trail.redirects if r.kind == 'preference')
        self.assertIn('OldWorkstation', redirect.raw_value)
        self.assertNotEqual(redirect.raw_value, pref.requested_path)

        refs = parse_and_finalize(self, info['profile'], trail)
        self.assertEqual(1, pref.record_count)
        self.assertEqual('https://cache.example.test/redirected-report',
                         refs[0]['url'])
        self.assertEqual(SOURCE_FOUND, pref.status)

        # JSON round-trip preserves the whole route for later re-query.
        restored = CacheSourceTrail.from_json(trail.to_json())
        self.assertEqual([a.to_dict() for a in trail.attempts],
                         [a.to_dict() for a in restored.attempts])
        self.assertEqual([r.to_dict() for r in trail.redirects],
                         [r.to_dict() for r in restored.redirects])

    def test_empty_directory_case_is_no_records_not_missing(self):
        info = self.cases['empty']
        trail = build_cache_source_trail(info['profile'], root=info['root'])
        selected = trail.selected_attempt()
        self.assertIsNotNone(selected)
        self.assertEqual('profile_local', selected.role)
        self.assertEqual(SOURCE_NO_RECORDS, selected.status)
        self.assertEqual(0, selected.entry_file_count)

        # The compatibility accessor still hands the empty entries dir to
        # the parser, which returns a clean zero count (an artifact count of
        # 0, not a missing/failed artifact).
        ff = Firefox(info['profile'], no_copy=True,
                     temp_dir=os.path.join(self.tmp.name, 'ff'))
        resolved = ff._resolve_cache_dir()
        self.assertTrue(os.path.samefile(resolved, info['entries_dir']))
        self.assertEqual(0, ff.get_cache(resolved))
        trail.finalize_cache_parse(count=0, file_count=0)
        self.assertEqual(SOURCE_NO_RECORDS, trail.selected_attempt().status)
        self.assertEqual(0, trail.selected_attempt().record_count)

    def test_explicit_exclusion_marks_every_source_omitted(self):
        info = self.cases['excluded']
        skipped = ArtifactFilter(skip={'cache'})
        trail = build_cache_source_trail(info['profile'], root=info['root'],
                                         artifact_filter=skipped)
        self.assertTrue(trail.excluded)
        self.assertIn('--skip', trail.exclusion_reason)
        self.assertTrue(trail.attempts)
        self.assertTrue(all(a.status == SOURCE_OMITTED for a in trail.attempts))
        self.assertIsNone(trail.selected_attempt_id)
        # Omitting must not have probed the directory: no existence verdict.
        self.assertIsNone(trail.attempts[0].exists)

        only_history = ArtifactFilter(only={'history'})
        trail_only = build_cache_source_trail(info['profile'], root=info['root'],
                                             artifact_filter=only_history)
        self.assertTrue(trail_only.excluded)
        self.assertIn('--only', trail_only.exclusion_reason)
        self.assertTrue(all(a.status == SOURCE_OMITTED
                            for a in trail_only.attempts))

        # The same profile without the filter is a normal found source with a
        # record -- proving omission is the run's choice, not missing data.
        normal = build_cache_source_trail(info['profile'], root=info['root'])
        refs = parse_and_finalize(self, info['profile'], normal)
        selected = normal.selected_attempt()
        self.assertEqual(SOURCE_FOUND, selected.status)
        self.assertEqual(1, selected.record_count)
        self.assertEqual('https://cache.example.test/excluded-report',
                         refs[0]['url'])

    def test_confinement_never_reads_a_target_outside_the_root(self):
        # A redirect record names a cache tree that exists on the host but
        # was NOT collected under the root. It must stay a missing,
        # root-bounded candidate; the outside tree must not be selected.
        outside_base = os.path.join(self.tmp.name, 'outside', 'cache-base')
        outside_entries = os.path.join(outside_base, 'cache2', 'entries')
        os.makedirs(outside_entries)
        cases_builder.write_cache2_entry(
            os.path.join(outside_entries, 'OUTSIDEENTRY00000000000000000000001'),
            'https://outside.example.test/never-collected')

        root = os.path.join(self.tmp.name, 'root')
        profile = os.path.join(root, 'profiles', 'p.default')
        os.makedirs(profile)
        with open(os.path.join(profile, 'prefs.js'), 'w', encoding='utf-8') as f:
            f.write(f'user_pref("{PREF_DISK_CACHE_PARENT}", '
                    f'"{cases_builder.js_escape(outside_base)}");\n')

        trail = build_cache_source_trail(profile, root=root)
        pref = next(a for a in trail.attempts if a.role == 'pref_redirect')
        self.assertEqual(SOURCE_MISSING, pref.status)
        self.assertTrue(pref.path and os.path.abspath(pref.path)
                        .startswith(os.path.abspath(root)))
        self.assertFalse(pref.path.startswith(os.path.abspath(outside_base)))
        self.assertIsNone(trail.selected_attempt())
        # The outside entry really is parseable -- confinement is what keeps
        # it out of the report.
        self.assertIsNotNone(Firefox._parse_cache2_entry(
            os.path.join(outside_entries,
                          'OUTSIDEENTRY00000000000000000000001')))


class TestRerootRecheck(unittest.TestCase):
    def test_manifest_rebases_to_a_new_root_and_records_still_match(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        built = cases_builder.build_all(os.path.join(tmp.name, 'cases'))
        info = built['redirect']
        trail = build_cache_source_trail(info['profile'], root=info['root'])
        original_statuses = [(a.role, a.logical_path, a.status)
                             for a in trail.attempts]

        new_parent = os.path.join(tmp.name, 'mount')
        os.makedirs(new_parent)
        new_root = os.path.join(new_parent, 'redirect-root')
        shutil.copytree(info['root'], new_root)

        rebased = trail.rebase(new_root)
        self.assertEqual(os.path.abspath(new_root), rebased.root)
        self.assertEqual([(a.role, a.logical_path, a.status)
                           for a in rebased.attempts], original_statuses)
        pref = next(a for a in rebased.attempts if a.role == 'pref_redirect')
        self.assertTrue(pref.path.startswith(os.path.abspath(new_root)))
        self.assertTrue(os.path.isdir(pref.path))
        self.assertTrue(os.path.samefile(pref.path, os.path.join(
            new_root, 'firefox-cache', 'redir01.default', 'cache2', 'entries')))

        new_profile = os.path.join(new_root, 'profiles',
                                   cases_builder.PROFILE_DIRNAMES['redirect'])
        ff = Firefox(new_profile, no_copy=True,
                     temp_dir=os.path.join(tmp.name, 'ff2'))
        count = ff.get_cache(pref.path)
        self.assertEqual(1, count)
        self.assertEqual('https://cache.example.test/redirected-report',
                         ff.parsed_artifacts[0].url)

        # Serialized rebased manifest reloads with the same route.
        again = CacheSourceTrail.from_json(rebased.to_json())
        self.assertEqual(rebased.selected_attempt_id, again.selected_attempt_id)


class TestSessionAndCliManifest(unittest.TestCase):
    """The trail reaches AnalysisSession and the CLI sidecar report."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cases = cases_builder.build_all(os.path.join(self.tmp.name, 'cases'))

    def test_analysis_session_collects_trail_with_root_binding(self):
        from pyhindsight.analysis import AnalysisSession
        info = self.cases['redirect']
        session = AnalysisSession(selected_output_format='jsonl')
        session.input_path = info['root']
        session.no_copy = True
        session.temp_dir = os.path.join(self.tmp.name, 'session-temp')
        self.assertTrue(session.run())
        self.assertEqual(1, len(session.cache_source_trails))
        trail_dict = next(iter(session.cache_source_trails.values()))
        trail = CacheSourceTrail.from_dict(trail_dict)
        pref = next(a for a in trail.attempts if a.role == 'pref_redirect')
        self.assertEqual(SOURCE_FOUND, pref.status)
        self.assertEqual(1, pref.record_count)
        self.assertEqual('https://cache.example.test/redirected-report',
                         pref.record_refs[0]['url'])

    def _run_cli(self, case, *extra):
        info = self.cases[case]
        run_dir = os.path.join(self.tmp.name, f'cli-{case}-{"-".join(extra) or "normal"}')
        os.makedirs(run_dir, exist_ok=True)
        out_base = os.path.join(run_dir, 'out')
        cmd = [sys.executable, os.path.join(REPO_ROOT, 'hindsight.py'),
               '-i', info['root'], '-o', out_base, '-f', 'jsonl',
               '-l', os.path.join(run_dir, 'hindsight.log'),
               '--temp_dir', os.path.join(run_dir, 'temp'),
               '--log-level', 'error', *extra]
        proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True,
                              text=True, timeout=600)
        self.assertEqual(0, proc.returncode,
                         f'CLI failed: {proc.stdout[-1000:]}\n{proc.stderr[-2000:]}')
        manifest_path = out_base + '.cache-sources.json'
        self.assertTrue(os.path.isfile(manifest_path))
        with open(manifest_path, encoding='utf-8') as handle:
            document = json.load(handle)
        self.assertEqual('hindsight.cache-sources/v1', document['schema'])
        self.assertEqual(1, len(document['trails']))
        return CacheSourceTrail.from_dict(document['trails'][0])

    def test_cli_writes_route_manifest_for_redirect(self):
        trail = self._run_cli('redirect')
        pref = next(a for a in trail.attempts if a.role == 'pref_redirect')
        self.assertEqual(SOURCE_FOUND, pref.status)
        self.assertEqual(1, pref.record_count)
        self.assertTrue(any(r.kind == 'preference' for r in trail.redirects))

    def test_cli_skip_cache_records_omitted_route(self):
        trail = self._run_cli('excluded', '--skip', 'cache')
        self.assertTrue(trail.excluded)
        self.assertEqual('skipped', trail.artifact_status)
        self.assertTrue(all(a.status == SOURCE_OMITTED for a in trail.attempts))


if __name__ == '__main__':
    unittest.main()
