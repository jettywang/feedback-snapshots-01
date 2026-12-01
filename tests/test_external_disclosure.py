"""Partner-facing cache-existence disclosure.

The disclosure is the only Hindsight output meant to leave the local investigation,
so the tests pin the boundary from both sides: what a cooperating unit must still be
able to verify (an entry exists, how large it was, a digest to match, whether the read
finished) and what must never reach the text (URLs, query strings, cache keys, header
values, on-disk locations and profile paths).

The same transform serves Chrome and Firefox, and the two browsers do not get to
invent different field meanings: a size is a size and a partial read is a partial
read whichever engine produced the row.
"""

import datetime
import hashlib
import json
import os
import tempfile
import unittest

from pyhindsight import external_disclosure as ed
from pyhindsight.analysis import AnalysisSession
from pyhindsight.browsers.chrome import Chrome
from pyhindsight.browsers.firefox import Firefox
from pyhindsight.browsers.webbrowser import (
    ARTIFACT_STATUS_PARTIAL,
    ArtifactResult,
)

UTC = datetime.timezone.utc
SALT = '00112233445566778899aabbccddeeff'

# Values that would identify what was fetched or where the profile lived. A disclosed
# file containing any of these has failed its one job.
INTERNAL_SECRETS = (
    'secretquery',
    'internal.example.test',
    'en.wikipedia.org',
    'Computer_forensics',
    'f_00001',
    '/home/secret',
    'fixture-etag',
)


class FakeMetadata:
    def __init__(self, **attributes):
        self.attributes = attributes
        self.http_header_attributes = list(attributes.items())

    def get_attribute(self, name):
        value = self.attributes.get(name)
        return [value] if value is not None else []


def chrome_cache_item(url='https://internal.example.test/search?q=secretquery',
                      data=b'cached body bytes', metadata=None, body_sha256=None,
                      profile='/home/secret/Chrome/Default', summary=None):
    item = Chrome.CacheItem(
        profile=profile, url=url, title=None,
        request_time=datetime.datetime(2024, 6, 1, tzinfo=UTC),
        locations='data: f_00001 @ 0; metadata: index',
        key=url, metadata=metadata, data=data)
    item.row_type = 'cache'
    item.data_summary = summary or item.create_data_summary()
    item.http_headers_str = str(dict(metadata.http_header_attributes)) if metadata else ''
    item.etag = '"fixture-etag"' if metadata else ''
    item.last_modified = 'Mon, 15 Jan 2024 11:00:00 GMT' if metadata else ''
    item.source_item = 'Cache/Cache_Data'
    if body_sha256 is not None:
        item.body_sha256 = body_sha256
    return item


def firefox_cache_item(url='https://en.wikipedia.org/wiki/Computer_forensics',
                       body_size=55, profile='/home/secret/firefox-profile',
                       headers=True, body_sha256=None):
    item = Firefox.CacheItem(
        profile=profile, url=url, title=None,
        request_time=datetime.datetime(2024, 1, 15, 12, 0, tzinfo=UTC),
        locations='entry: FIXTUREENTRY0', key=f':{url}'.encode(),
        metadata=None, data=None)
    item.row_type = 'cache'
    item.body_size = body_size
    item.data_summary = f'text/html; charset=UTF-8 ({body_size} bytes)'
    item.http_headers_str = "{'content-type': 'text/html; charset=UTF-8'}" if headers else ''
    item.etag = '"fixture-etag"' if headers else ''
    item.source_item = 'cache2/entries'
    item.body_sha256 = body_sha256
    return item


def session_with(*items, families=None, artifact_results=None):
    session = AnalysisSession.__new__(AnalysisSession)
    session.parsed_artifacts = list(items)
    session.detected_profile_families = families or {}
    session.artifact_results = artifact_results or {}
    return session


def disclosure(session, salt=SALT):
    records = ed.build_disclosure(session, salt=salt)
    return records[0], records[1:]


class TestOnlyCacheRowsAreDisclosed(unittest.TestCase):
    def test_non_cache_artifacts_never_appear(self):
        url_item = Chrome.URLItem(
            profile='p', visit_id=1, url='https://internal.example.test/history?q=secretquery',
            title='secret page', visit_time=datetime.datetime(2024, 6, 1, tzinfo=UTC),
            last_visit_time=None, visit_count=1, typed_count=0, from_visit=0,
            transition=0, hidden=0, favicon_id=None)
        cache = chrome_cache_item()
        manifest, entries = disclosure(session_with(url_item, cache))

        self.assertEqual(1, manifest['entry_count'])
        self.assertEqual(1, len(entries))
        self.assertEqual(ed.DATA_TYPE, entries[0]['data_type'])

    def test_the_manifest_is_first_and_carries_the_totals(self):
        manifest, entries = disclosure(session_with(chrome_cache_item(), firefox_cache_item()))
        self.assertEqual(ed.MANIFEST_DATA_TYPE, manifest['data_type'])
        self.assertEqual(2, manifest['entry_count'])
        self.assertEqual(2, len(entries))
        self.assertIn('salt', manifest)
        self.assertEqual('profiles' in manifest, True)


class TestInternalFieldsAreWithheld(unittest.TestCase):
    def test_no_internal_value_survives_in_the_text(self):
        session = session_with(
            chrome_cache_item(metadata=FakeMetadata(**{'content-type': 'text/html',
                                                        'etag': '"fixture-etag"'})),
            firefox_cache_item(),
            families={
                '/home/secret/Chrome/Default': 'Chrome',
                '/home/secret/firefox-profile': 'Firefox',
            })
        blob = json.dumps(ed.build_disclosure(session, salt=SALT))
        for secret in INTERNAL_SECRETS:
            self.assertNotIn(secret, blob, f'{secret!r} leaked into the disclosure')

    def test_the_url_fields_are_absent_by_name(self):
        _, entries = disclosure(session_with(chrome_cache_item()))
        record = entries[0]
        for forbidden in ('url', 'original_url', 'key', 'locations', 'http_headers_str',
                          'etag', 'last_modified', 'profile', 'source_item', 'data',
                          'metadata', 'title'):
            self.assertNotIn(forbidden, record, f'{forbidden} must not be disclosed')

    def test_the_entry_id_is_opaque_but_stable(self):
        families = {'/home/secret/Chrome/Default': 'Chrome'}
        session = session_with(chrome_cache_item(), families=families)
        first = ed.build_disclosure(session, salt=SALT)[1]['entry_id']
        second = ed.build_disclosure(session, salt=SALT)[1]['entry_id']
        self.assertEqual(first, second)
        self.assertTrue(first.startswith(ed.ENTRY_ID_PREFIX))
        self.assertNotIn('secretquery', first)

    def test_a_different_salt_changes_the_id_without_changing_the_record(self):
        families = {'/home/secret/Chrome/Default': 'Chrome'}
        item = chrome_cache_item(metadata=FakeMetadata(**{'content-type': 'text/html'}))
        session = session_with(item, families=families)
        salted_a = ed.build_disclosure(session, salt=SALT)[1]
        salted_b = ed.build_disclosure(session, salt='ffeeddccbbaa99887766554433221100')[1]
        self.assertNotEqual(salted_a['entry_id'], salted_b['entry_id'])
        for field in ('body_size', 'content_type', 'record_source', 'read_state'):
            self.assertEqual(salted_a[field], salted_b[field])

    def test_without_a_salt_a_random_one_is_generated_and_recorded(self):
        session = session_with(chrome_cache_item())
        manifest_a, _ = disclosure(session, salt=None)
        manifest_b, _ = disclosure(session, salt=None)
        self.assertEqual(32, len(manifest_a['salt']))
        self.assertNotEqual(manifest_a['salt'], manifest_b['salt'])


class TestVerifiableFactsSurvive(unittest.TestCase):
    def test_size_digest_and_type_come_from_the_original_record(self):
        body = b'<html>real cached payload</html>'
        digest = hashlib.sha256(body).hexdigest()
        item = chrome_cache_item(
            data=body, body_sha256=digest,
            metadata=FakeMetadata(**{'content-type': 'text/html'}))
        _, entries = disclosure(session_with(item))
        record = entries[0]
        self.assertEqual(len(body), record['body_size'])
        self.assertEqual(digest, record['body_sha256'])
        self.assertEqual('text/html', record['content_type'])

    def test_a_firefox_size_is_disclosed_even_without_a_body_object(self):
        # Firefox cache2 never loads the body into the item; body_size still has to be
        # available, or the partner could not verify anything about the entry.
        item = firefox_cache_item(body_size=1234)
        _, entries = disclosure(session_with(item))
        self.assertEqual(1234, entries[0]['body_size'])

    def test_an_absent_digest_is_omitted_not_blanked(self):
        item = chrome_cache_item(body_sha256=None)
        _, entries = disclosure(session_with(item))
        self.assertNotIn('body_sha256', entries[0])

    def test_a_size_only_summary_yields_no_content_type(self):
        item = chrome_cache_item(summary='10 bytes')
        self.assertIsNone(ed.content_type_of(item))

    def test_the_same_evidence_matches_its_digest_across_two_sessions(self):
        body = b'match me across archives'
        digest = hashlib.sha256(body).hexdigest()
        families = {'/home/secret/Chrome/Default': 'Chrome'}
        record_one = ed.build_disclosure(
            session_with(chrome_cache_item(data=body, body_sha256=digest),
                         families=families), salt=SALT)[1]
        record_two = ed.build_disclosure(
            session_with(chrome_cache_item(data=body, body_sha256=digest),
                         families=families), salt=SALT)[1]
        self.assertEqual(record_one['entry_id'], record_two['entry_id'])
        self.assertEqual(record_one['body_sha256'], digest)
        self.assertEqual(record_two['body_sha256'], digest)


class TestReadStateIsDistinguishable(unittest.TestCase):
    def test_a_complete_entry_is_marked_complete(self):
        item = chrome_cache_item(
            metadata=FakeMetadata(**{'content-type': 'text/html'}))
        _, entries = disclosure(session_with(item))
        self.assertEqual(ed.READ_STATE_COMPLETE, entries[0]['read_state'])
        self.assertEqual(ed.CACHED_STATE_CACHED, entries[0]['cached_state'])

    def test_an_evicted_entry_is_complete_but_marked_evicted(self):
        item = chrome_cache_item(data=None, metadata=FakeMetadata(), summary='<no data>')
        self.assertIsNone(item.body_size)
        _, entries = disclosure(session_with(item))
        self.assertEqual(ed.CACHED_STATE_EVICTED, entries[0]['cached_state'])
        self.assertEqual(ed.READ_STATE_COMPLETE, entries[0]['read_state'])
        self.assertNotIn('body_size', entries[0])

    def test_a_body_without_recovered_headers_is_partial(self):
        # Chrome entry whose metadata did not survive: the bytes are here, so it is not
        # evicted, but the record cannot be fully described.
        item = chrome_cache_item(metadata=None)
        item.http_headers_str = ''
        _, entries = disclosure(session_with(item))
        self.assertEqual(ed.READ_STATE_PARTIAL, entries[0]['read_state'])
        self.assertEqual(ed.CACHED_STATE_CACHED, entries[0]['cached_state'])
        self.assertEqual(1, disclosure(session_with(item))[0]['partial_entry_count'])

    def test_a_partial_cache_walk_marks_the_profile_in_the_manifest(self):
        profile = '/home/secret/Chrome/Default'
        results = {profile: {'cache': ArtifactResult(
            'cache', label='Cache', count=2, status=ARTIFACT_STATUS_PARTIAL,
            unparsed_sources=0, unparsed_records=1)}}
        manifest, entries = disclosure(
            session_with(chrome_cache_item(profile=profile),
                         families={profile: 'Chrome'}, artifact_results=results))
        expected_id = entries[0]['profile_id']
        self.assertTrue(expected_id.startswith(ed.PROFILE_ID_PREFIX))
        profile_record = next(p for p in manifest['profiles']
                              if p['profile_id'] == expected_id)
        self.assertEqual(ed.READ_STATE_PARTIAL, profile_record['read_state'])
        # The opaque id must not give the internal profile path away.
        self.assertNotIn('secret', expected_id)

    def test_profile_ids_are_stable_across_runs_and_independent_of_order(self):
        profile = '/home/secret/Chrome/Default'
        session = session_with(chrome_cache_item(profile=profile),
                               families={profile: 'Chrome'})
        first = ed.build_disclosure(session, salt=SALT)[1]['profile_id']
        second = ed.build_disclosure(session, salt=SALT)[1]['profile_id']
        self.assertEqual(first, second)
        self.assertEqual(first, ed.profile_id(bytes.fromhex(SALT), profile))

    def test_a_failed_cache_is_reported_as_unreadable(self):
        profile = '/p'
        results = {profile: {'cache': ArtifactResult(
            'cache', label='Cache', count=None, status='failed')}}
        manifest = ed.build_disclosure(
            session_with(families={profile: 'Chrome'}, artifact_results=results))[0]
        self.assertEqual(ed.READ_STATE_UNREADABLE, manifest['profiles'][0]['read_state'])

    def test_a_profile_with_no_cache_rows_but_a_cache_result_still_appears(self):
        profile = '/p'
        results = {profile: {'cache': ArtifactResult(
            'cache', label='Cache', count=0, status=ARTIFACT_STATUS_PARTIAL,
            unparsed_sources=1, unparsed_records=0)}}
        manifest, entries = disclosure(
            session_with(families={profile: 'Chrome'}, artifact_results=results))
        self.assertEqual(0, len(entries))
        self.assertEqual(1, len(manifest['profiles']))


class TestSameSemanticsBothBrowsers(unittest.TestCase):
    def test_chrome_and_firefox_rows_have_identical_shapes(self):
        digest = hashlib.sha256(b'x').hexdigest()
        chrome_item = chrome_cache_item(
            data=b'x', body_sha256=digest,
            metadata=FakeMetadata(**{'content-type': 'text/html'}))
        firefox_item = firefox_cache_item(body_size=1, body_sha256=digest)
        _, chrome_entries = disclosure(session_with(
            chrome_item, families={'/home/secret/Chrome/Default': 'Chrome'}))
        _, firefox_entries = disclosure(session_with(
            firefox_item, families={'/home/secret/firefox-profile': 'Firefox'}))
        self.assertEqual(set(chrome_entries[0]), set(firefox_entries[0]))

    def test_record_source_follows_the_original_browser(self):
        session = session_with(
            chrome_cache_item(), firefox_cache_item(),
            families={
                '/home/secret/Chrome/Default': 'Edge',
                '/home/secret/firefox-profile': 'Tor',
            })
        _, entries = disclosure(session)
        sources = {entry['record_source'] for entry in entries}
        self.assertEqual({'edge', 'tor'}, sources)

    def test_family_falls_back_to_the_item_class_without_detection(self):
        # Sessions built directly (tests, other tooling) never ran profile detection,
        # so no profile path is in detected_profile_families. The item's class still
        # names the engine without consulting any path.
        _, entries = disclosure(session_with(chrome_cache_item(), firefox_cache_item()))
        sources = {entry['record_source'] for entry in entries}
        self.assertEqual({'chrome', 'firefox'}, sources)

    def test_firefox_secondary_cache_rows_are_disclosed_too(self):
        item = firefox_cache_item()
        item.row_type = 'cache (Cache API)'
        _, entries = disclosure(session_with(item))
        self.assertEqual('cache (Cache API)', entries[0]['cache_type'])


class TestWriteToFile(unittest.TestCase):
    def test_jsonl_is_one_object_per_line_and_round_trips(self):
        session = session_with(chrome_cache_item(), firefox_cache_item())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'disclosure.jsonl')
            ed.write_disclosure_jsonl(session, path, salt=SALT)
            with open(path, encoding='utf-8') as handle:
                lines = [line for line in handle.read().splitlines() if line]
            records = [json.loads(line) for line in lines]
        self.assertEqual(3, len(records))
        self.assertEqual(ed.MANIFEST_DATA_TYPE, records[0]['data_type'])
        self.assertTrue(all(r['data_type'] == ed.DATA_TYPE for r in records[1:]))

    def test_the_full_session_is_left_untouched(self):
        item = chrome_cache_item()
        session = session_with(item)
        ed.build_disclosure(session, salt=SALT)
        # The local investigator still has everything.
        self.assertIs(session.parsed_artifacts[0], item)
        self.assertEqual('https://internal.example.test/search?q=secretquery', item.url)
        self.assertIn('f_00001', item.locations)


if __name__ == '__main__':
    unittest.main()
