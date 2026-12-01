"""End-to-end external disclosure over fabricated cache archives.

The transform unit tests build records by hand. These build two real profile
archives in temporary directories, put a fabricated cache entry in each, and run
the disclosure the way a case does:

* the two archives are separate profiles parsed in one run, so profile ids and the
  manifest have to hold together across them;
* every entry carries an internal query value that must not appear in the
  disclosed text;
* the same salt makes the same evidence produce the same entry id and digest, which
  is how the two sides verify they are talking about the same entry;
* an entry the parser cannot fully read is distinguishable from a clean one.

Firefox's cache2 format is simple enough to fabricate directly. Chrome's blockfile
HTTP cache is not, so the Chrome half drives the real ``Chrome.get_cache`` with a
faked ccl profile -- the same seam ``test_cache_entry_isolation`` uses -- while the
Firefox half goes through genuine on-disk parsing. Both end at the same disclosure
transform, which is what has to behave identically for both.
"""

import datetime
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from pyhindsight.browsers.webbrowser import ArtifactResult

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UTC = datetime.timezone.utc
SALT = '0123456789abcdef0123456789abcdef'

# Query values that identify the fetched resource. They belong in the local
# evidence and nowhere near the outgoing disclosure.
FIREFOX_SECRET = 'internal-case-ff-7421'
CHROME_SECRET = 'internal-case-chrome-9931'
FIREFOX_URL = f'https://intranet.example.org/search?q={FIREFOX_SECRET}'
CHROME_URL = f'https://vault.example.net/resource?id={CHROME_SECRET}'


def write_firefox_cache2_entry(entries_dir, name, url, body, content_type,
                               fetched=None):
    """Fabricate one cache2 entry file in Firefox's on-disk layout."""
    fetched = fetched or int(datetime.datetime(2024, 3, 2, 9, 30, tzinfo=UTC).timestamp())
    key = f':{url}'.encode()
    header = struct.pack('>IIIIIIII', 3, 2, fetched, fetched - 30, 50,
                         fetched + 86400, len(key), 0)
    elements = (
        b'response-head\x00'
        + b'HTTP/2 200 OK\r\n'
        + f'content-type: {content_type}\r\n'.encode()
        + b'\x00'
        + b'request-method\x00GET\x00'
    )
    meta_block = b'\x00' * 4 + header + key + b'\x00' + elements
    meta_offset = len(body)
    with open(os.path.join(entries_dir, name), 'wb') as handle:
        handle.write(body)
        handle.write(b'\x00' * 2)  # one chunk hash slot
        handle.write(meta_block)
        handle.write(struct.pack('>I', meta_offset))


def make_firefox_archive(root, suffix):
    """A Firefox profile whose only artifact is one fabricated cache2 entry."""
    profile = os.path.join(root, f'firefox-{suffix}')
    entries = os.path.join(profile, 'cache2', 'entries')
    os.makedirs(entries)
    # The history marker makes profile detection recognize the directory; an empty
    # file is enough because this run only needs the cache.
    open(os.path.join(profile, 'places.sqlite'), 'wb').close()
    body = f'<html>firefox fabricated payload {suffix}</html>'.encode()
    write_firefox_cache2_entry(
        entries, f'FABRICATED{suffix.upper()}00000000000000000000000000',
        FIREFOX_URL, body, 'text/html; charset=UTF-8')
    return profile, body


def _chrome_key(url):
    return type('CacheKey', (), {'url': url})()


def _chrome_entry(url, body, content_type):
    metadata = type('Metadata', (), {
        'request_time': datetime.datetime(2024, 3, 2, 9, 30, tzinfo=UTC),
        'http_header_attributes': [('content-type', content_type)],
        'get_attribute': lambda self, name: [content_type] if name == 'content-type' else [],
    })()
    return type('Entry', (), {
        'key': _chrome_key(url), 'metadata': metadata, 'data': body,
        'was_decompressed': False, 'metadata_location': None,
        'data_location': None,
    })()


class FakeChromeProfile:
    """Stands in for ccl's ChromiumProfileFolder, yielding one good, one dead entry."""

    def __init__(self, entries):
        self._entries = entries
        self._cache = None

    def _lazy_load_cache(self):
        entries = self._entries

        class FakeCache:
            def cache_keys(self):
                for url, _body, _ctype, _unreadable in entries:
                    yield _chrome_key(url)

        self._cache = FakeCache()

    def _yield_cache_record(self, key, decompress, omit_data):
        for url, body, content_type, unreadable in self._entries:
            if key.url == url:
                if unreadable:
                    raise ValueError('fabricated truncated cache entry')
                yield _chrome_entry(url, body, content_type)


def _load_jsonl(path):
    with open(path, encoding='utf-8') as handle:
        return [json.loads(line) for line in handle if line.strip()]


class TestTwoArchivesOneDisclosure(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = self.temp.name
        self.firefox_profile, self.firefox_body = make_firefox_archive(root, 'one')

        self.chrome_profile = os.path.join(root, 'chrome-two')
        os.makedirs(os.path.join(self.chrome_profile, 'Cache_Data'))
        open(os.path.join(self.chrome_profile, 'History'), 'wb').close()
        # A present index keeps the real parser's empty-directory guard happy; the
        # entries themselves come from the faked ccl profile.
        open(os.path.join(self.chrome_profile, 'Cache_Data', 'index'), 'wb').close()
        self.chrome_body = b'<html>chrome fabricated payload two</html>'
        self.chrome_digest = hashlib.sha256(self.chrome_body).hexdigest()
        self.fake_profile = FakeChromeProfile([
            (CHROME_URL, self.chrome_body, 'image/png', False),
            ('https://vault.example.net/truncated?id=gone', b'', 'text/css', True),
        ])

    def tearDown(self):
        self.temp.cleanup()

    def _session(self):
        from pyhindsight.analysis import AnalysisSession
        from pyhindsight.browsers import chrome as chrome_module
        from pyhindsight.browsers.firefox import Firefox
        from pyhindsight.browsers.webbrowser import ARTIFACT_STATUS_PARTIAL

        session = AnalysisSession.__new__(AnalysisSession)
        # Minimal session surface the parsers and disclosure need.
        session.parsed_artifacts = []
        session.parsed_storage = []
        session.parsed_extension_data = []
        session.parsed_sync_data = []
        session.preferences = []
        session.installed_extensions = None
        session.plugin_results = {}
        session.timezone = UTC
        session.artifact_filter = None
        session.detected_profile_families = {
            self.firefox_profile: 'Firefox', self.chrome_profile: 'Chrome'}
        session.artifact_results = {}

        firefox = Firefox(self.firefox_profile, no_copy=True, temp_dir=None, timezone=UTC)
        firefox.parsed_artifacts = session.parsed_artifacts
        firefox.parsed_storage = []
        firefox.preferences = []
        firefox_results = session.artifact_results.setdefault(self.firefox_profile, {})
        firefox_results['cache'] = ArtifactResult(
            'cache', label='Cache', count=firefox.get_cache(
                os.path.join(self.firefox_profile, 'cache2', 'entries')))

        from pyhindsight.browsers.chrome import Chrome
        chrome = Chrome(self.chrome_profile)
        chrome_results = session.artifact_results.setdefault(self.chrome_profile, {})
        with mock.patch.object(
                chrome_module.ccl_chromium_reader, 'ChromiumProfileFolder',
                return_value=self.fake_profile):
            cache_result = chrome.get_cache(
                self.chrome_profile, 'Cache_Data', row_type='cache')
        # Calling the parser directly bypasses ProcessingDisplay, which is the normal
        # writer of artifact_results; record what the parser returned the way the
        # driver would so the disclosure can see the partial read.
        chrome_results['cache'] = ArtifactResult(
            'cache', label='Cache', count=cache_result.count,
            status=ARTIFACT_STATUS_PARTIAL if cache_result.is_partial else None,
            unparsed_sources=cache_result.unparsed_sources,
            unparsed_records=cache_result.unparsed_records)
        session.parsed_artifacts = chrome.parsed_artifacts = (
            firefox.parsed_artifacts + chrome.parsed_artifacts)
        return session

    def test_both_archives_disclose_the_same_evidence_semantics(self):
        from pyhindsight import external_disclosure as ed

        records = ed.build_disclosure(self._session(), salt=SALT)
        manifest, entries = records[0], records[1:]

        self.assertEqual(2, manifest['entry_count'])
        sources = {entry['record_source'] for entry in entries}
        self.assertEqual({'firefox', 'chrome'}, sources)

        by_source = {entry['record_source']: entry for entry in entries}
        chrome_record = by_source['chrome']
        firefox_record = by_source['firefox']

        # Same review vocabulary regardless of engine: the semantics-defining fields
        # are named and interpreted identically on both sides.
        common_fields = {
            'data_type', 'entry_id', 'profile_id', 'record_source', 'cache_type',
            'cached_state', 'read_state', 'body_size', 'content_type', 'datetime',
            'timestamp_desc', 'message',
        }
        self.assertTrue(common_fields.issubset(chrome_record))
        self.assertTrue(common_fields.issubset(firefox_record))
        self.assertEqual(chrome_record['read_state'], firefox_record['read_state'])
        # Size and digest are taken from the actual recovered bytes, so the partner
        # can verify the Chrome body against the digest.
        self.assertEqual(len(self.chrome_body), chrome_record['body_size'])
        self.assertEqual(self.chrome_digest, chrome_record['body_sha256'])
        self.assertEqual('image/png', chrome_record['content_type'])
        # Firefox cache2 carries no body object (and therefore no body digest), but
        # still discloses its size and type so the entry can be checked.
        self.assertEqual(len(self.firefox_body), firefox_record['body_size'])
        self.assertEqual('text/html; charset=UTF-8', firefox_record['content_type'])
        self.assertNotIn('body_sha256', firefox_record)

    def test_no_internal_query_value_reaches_the_outgoing_text(self):
        from pyhindsight import external_disclosure as ed

        blob = json.dumps(ed.build_disclosure(self._session(), salt=SALT))
        for secret in (FIREFOX_SECRET, CHROME_SECRET, 'intranet.example.org',
                       'vault.example.net', 'gone'):
            self.assertNotIn(secret, blob, f'{secret!r} leaked into the disclosure')

    def test_the_unreadable_chrome_entry_marks_a_partial_profile(self):
        from pyhindsight import external_disclosure as ed

        manifest, entries = (lambda r: (r[0], r[1:]))(
            ed.build_disclosure(self._session(), salt=SALT))
        chrome_profile_id = next(
            entry['profile_id'] for entry in entries if entry['record_source'] == 'chrome')
        profile_record = next(
            p for p in manifest['profiles'] if p['profile_id'] == chrome_profile_id)
        # The good Chrome entry was kept; the truncated one makes the profile partial.
        self.assertEqual(ed.READ_STATE_PARTIAL, profile_record['read_state'])
        firefox_profile = next(
            p for p in manifest['profiles']
            if p['profile_id'] != chrome_profile_id)
        self.assertEqual(ed.READ_STATE_COMPLETE, firefox_profile['read_state'])

    def test_same_salt_same_evidence_yields_matching_ids_across_exports(self):
        from pyhindsight import external_disclosure as ed

        first = {e['record_source']: e['entry_id']
                 for e in ed.build_disclosure(self._session(), salt=SALT)[1:]}
        second = {e['record_source']: e['entry_id']
                  for e in ed.build_disclosure(self._session(), salt=SALT)[1:]}
        self.assertEqual(first, second)


class TestCliWritesTheDisclosure(unittest.TestCase):
    """The flag has to reach the output through the actual CLI, not just the API."""

    def run_cli(self, tmp, *extra):
        profile, _ = make_firefox_archive(tmp, 'cli')
        result = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, 'hindsight.py'),
             '-i', profile, '-o', os.path.join(tmp, 'case'),
             '-l', os.path.join(tmp, 'run.log'),
             '--temp_dir', os.path.join(tmp, 'temp'),
             '-f', 'jsonl', *extra],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=300)
        return result, profile

    def test_flag_writes_a_sidecar_and_keeps_the_full_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, profile = self.run_cli(
                tmp, '--external-disclosure', '--external-salt', SALT)
            self.assertEqual(0, result.returncode,
                             f'stdout:\n{result.stdout}\nstderr:\n{result.stderr}')
            disclosure_path = os.path.join(tmp, 'case.external.jsonl')
            self.assertTrue(os.path.exists(disclosure_path))
            records = _load_jsonl(disclosure_path)
            self.assertEqual('hindsight:cache:disclosure_manifest', records[0]['data_type'])
            entry = records[1]
            self.assertEqual('firefox', entry['record_source'])
            self.assertNotIn(FIREFOX_SECRET, json.dumps(records))

            # The local investigator's full report still carries the original URL.
            full = _load_jsonl(os.path.join(tmp, 'case.jsonl'))
            cache_rows = [r for r in full if r.get('data_type') == 'chrome:cache:entry']
            self.assertTrue(any(FIREFOX_URL in r.get('original_url', '') for r in cache_rows))

    def test_a_bad_salt_is_rejected_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = self.run_cli(
                tmp, '--external-disclosure', '--external-salt', 'not-hex')
            self.assertNotEqual(0, result.returncode)
            self.assertIn('--external-salt', result.stderr + result.stdout)

    def test_without_the_flag_no_sidecar_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = self.run_cli(tmp)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertFalse(os.path.exists(os.path.join(tmp, 'case.external.jsonl')))


if __name__ == '__main__':
    unittest.main()
