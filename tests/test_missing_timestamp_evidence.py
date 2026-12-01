"""Missing timestamps must stay distinguishable from real ones, end to end.

A history row can carry no usable time in several different ways:

* Chrome's time columns are NOT NULL, so an unset visit is stored as 0 (and the
  all-ones UINT64 value is the other "unset" sentinel).
* Firefox's places columns are nullable, so an unset visit is SQL NULL.
* A value can be present but unparseable after recovery from a damaged database.

The default to_datetime() behaviour turns every one of those into 1970-01-01. The
epoch is a date browsers genuinely record, so that default makes "no time could be
read" indistinguishable in every output from "the user visited at the epoch". These
tests pin the read path to None for the sentinel/missing cases and pin each export
to rendering that None as an absence rather than a fabricated instant.
"""

import datetime
import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from pyhindsight.analysis import AnalysisSession, HindsightEncoder
from pyhindsight.browsers.chrome import Chrome
from pyhindsight.browsers.firefox import Firefox
from pyhindsight.browsers.webbrowser import WebBrowser, timeline_sort_key
from pyhindsight.utils import friendly_date, to_datetime

UTC = datetime.timezone.utc
WEBKIT_OFFSET = 11644473600  # seconds between 1601-01-01 and 1970-01-01


def webkit_us(unix_seconds, microseconds=0):
    """A Chrome/WebKit timestamp in its on-disk unit: microseconds since 1601."""
    return (unix_seconds + WEBKIT_OFFSET) * 1_000_000 + microseconds


REAL_A = webkit_us(1717200000)               # 2024-06-01T00:00:00.000000Z
REAL_B = webkit_us(1717200000, 250_000)     # same displayed second, +0.25 s


def build_chrome_history(directory):
    """Copy the v60 fixture schema and inject controlled time cases."""
    source = os.path.join('tests', 'fixtures', 'profiles', '60', 'History')
    target = os.path.join(directory, 'History')
    shutil.copy(source, target)
    con = sqlite3.connect(target)
    max_visit = con.execute('SELECT MAX(id) FROM visits').fetchone()[0]
    max_url = con.execute('SELECT MAX(id) FROM urls').fetchone()[0]
    has_duration = 'visit_duration' in [
        r[1] for r in con.execute('PRAGMA table_info(visits)')]

    def add_url(uid, url, last_visit_time):
        con.execute(
            'INSERT INTO urls (id, url, title, visit_count, typed_count, '
            'last_visit_time, hidden) VALUES (?,?,?,?,?,?,0)',
            (uid, url, 'case', 1, 0, last_visit_time))

    def add_visit(vid, uid, visit_time):
        if has_duration:
            con.execute(
                'INSERT INTO visits (id, url, visit_time, from_visit, transition, '
                'segment_id, visit_duration) VALUES (?,?,?,0,0,0,0)',
                (vid, uid, visit_time))
        else:
            con.execute(
                'INSERT INTO visits (id, url, visit_time, from_visit, transition, '
                'segment_id, is_indexed) VALUES (?,?,?,0,0,0,0)',
                (vid, uid, visit_time))

    add_url(max_url + 1, 'https://case-real-a.test/', REAL_A)
    add_visit(max_visit + 1, max_url + 1, REAL_A)
    add_url(max_url + 2, 'https://case-real-b.test/', REAL_B)
    add_visit(max_visit + 2, max_url + 2, REAL_B)
    # Chrome's columns are NOT NULL, so "no time" is the 0 sentinel on disk.
    add_url(max_url + 3, 'https://case-unset.test/', 0)
    add_visit(max_visit + 3, max_url + 3, 0)
    con.commit()
    con.close()
    return target


def build_firefox_places(directory):
    """A places.sqlite whose visit_date / last_visit_date are genuinely NULL."""
    target = os.path.join(directory, 'places.sqlite')
    con = sqlite3.connect(target)
    con.execute('PRAGMA user_version = 80')
    con.execute(
        'CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, '
        'rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, '
        'typed INTEGER DEFAULT 0, frecency INTEGER DEFAULT -1, last_visit_date INTEGER, '
        'guid TEXT, foreign_count INTEGER DEFAULT 0, url_hash INTEGER NOT NULL DEFAULT 0, '
        'description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, '
        'recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, '
        'recalc_alt_frecency INTEGER NOT NULL DEFAULT 0)')
    con.execute(
        'CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, '
        'place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, '
        'source INTEGER NOT NULL DEFAULT 0, triggeringPlaceId INTEGER)')
    # Firefox stores PRTime: microseconds since the UNIX epoch.
    con.execute(
        'INSERT INTO moz_places (id, url, title, visit_count, last_visit_date, url_hash) '
        'VALUES (1, ?, "real", 1, ?, 0)',
        ('https://ff-real.test/', 1717200000_000000))
    con.execute(
        'INSERT INTO moz_historyvisits (id, place_id, visit_date, visit_type) '
        'VALUES (1, 1, ?, 1)', (1717200000_000000,))
    con.execute(
        'INSERT INTO moz_places (id, url, title, visit_count, last_visit_date, url_hash) '
        'VALUES (2, ?, "untimed", 1, NULL, 0)', ('https://ff-untimed.test/',))
    con.execute(
        'INSERT INTO moz_historyvisits (id, place_id, visit_date, visit_type) '
        'VALUES (2, 2, NULL, 1)')
    con.commit()
    con.close()
    return target


class TestReadersPreserveMissingTime(unittest.TestCase):
    """The read path reports None instead of inventing the epoch."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_chrome_zero_sentinel_is_none_not_epoch(self):
        build_chrome_history(self.tmp)
        chrome = Chrome(self.tmp, version=[60], no_copy=True)
        chrome.get_history(chrome.profile_path, 'History', [60], 'url')

        by_url = {item.url: item for item in chrome.parsed_artifacts
                  if 'case-' in (item.url or '')}
        unset = by_url['https://case-unset.test/']
        self.assertIsNone(unset.timestamp,
                          'a 0 sentinel means "unset"; it must not become a 1970 visit')
        # A real value in the same table is untouched.
        real = by_url['https://case-real-a.test/']
        self.assertEqual(real.timestamp,
                         datetime.datetime(2024, 6, 1, tzinfo=UTC))

    def test_firefox_null_visit_date_is_none_not_epoch(self):
        build_firefox_places(self.tmp)
        firefox = Firefox(self.tmp, no_copy=True, temp_dir=None, timezone=UTC)
        firefox.parsed_artifacts = []
        firefox.parsed_storage = []
        firefox.preferences = []
        firefox.get_history(self.tmp, 'places.sqlite')

        by_url = {item.url: item for item in firefox.parsed_artifacts}
        self.assertIsNone(by_url['https://ff-untimed.test/'].timestamp)
        self.assertEqual(
            by_url['https://ff-real.test/'].timestamp,
            datetime.datetime(2024, 6, 1, tzinfo=UTC))

    def test_firefox_corrupt_value_is_none_but_the_row_survives(self):
        # A damaged database can leave text in an INTEGER time column. None says "no time
        # could be read"; the URL and the row itself are still evidence and stay in output.
        target = os.path.join(self.tmp, 'places.sqlite')
        if os.path.exists(target):
            os.remove(target)
        con = sqlite3.connect(target)
        con.execute('PRAGMA user_version = 80')
        con.execute(
            'CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, '
            'rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, '
            'typed INTEGER DEFAULT 0, frecency INTEGER DEFAULT -1, last_visit_date INTEGER, '
            'guid TEXT, foreign_count INTEGER DEFAULT 0, url_hash INTEGER NOT NULL DEFAULT 0, '
            'description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, '
            'recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, '
            'recalc_alt_frecency INTEGER NOT NULL DEFAULT 0)')
        con.execute(
            'CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, '
            'place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, '
            'source INTEGER NOT NULL DEFAULT 0, triggeringPlaceId INTEGER)')
        con.execute(
            "INSERT INTO moz_places (id, url, last_visit_date, url_hash) "
            "VALUES (1, 'https://corrupt.test/', 'garbage', 0)")
        con.execute(
            "INSERT INTO moz_historyvisits (id, place_id, visit_date, visit_type) "
            "VALUES (1, 1, 'garbage', 1)")
        con.commit()
        con.close()

        firefox = Firefox(self.tmp, no_copy=True, temp_dir=None, timezone=UTC)
        firefox.parsed_artifacts = []
        firefox.parsed_storage = []
        firefox.preferences = []
        reported = firefox.get_history(self.tmp, 'places.sqlite')

        self.assertEqual(reported, 1)
        row = firefox.parsed_artifacts[0]
        self.assertEqual(row.url, 'https://corrupt.test/')
        self.assertIsNone(row.timestamp)

    def test_unset_rows_sort_after_dated_rows_without_hiding_them(self):
        build_chrome_history(self.tmp)
        chrome = Chrome(self.tmp, version=[60], no_copy=True)
        chrome.get_history(chrome.profile_path, 'History', [60], 'url')
        cases = [item for item in chrome.parsed_artifacts if 'case-' in (item.url or '')]

        ordered = sorted(cases, key=timeline_sort_key)
        self.assertEqual(
            [item.url for item in ordered],
            ['https://case-real-a.test/', 'https://case-real-b.test/',
             'https://case-unset.test/'])


class TestSameSecondKeepsSourceOrdering(unittest.TestCase):
    """Two rows displayed in the same second are still ordered by stored precision."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        build_chrome_history(self.tmp)
        chrome = Chrome(self.tmp, version=[60], no_copy=True)
        chrome.get_history(chrome.profile_path, 'History', [60], 'url')
        self.items = {item.url: item for item in chrome.parsed_artifacts
                      if 'case-' in (item.url or '')}

    def test_displayed_second_collides_but_datetimes_stay_distinct(self):
        a = self.items['https://case-real-a.test/'].timestamp
        b = self.items['https://case-real-b.test/'].timestamp
        # Same rendered second ...
        self.assertEqual(friendly_date(a)[:19], '2024-06-01 00:00:00')
        self.assertEqual(friendly_date(b)[:19], '2024-06-01 00:00:00')
        # ... but the microsecond the browser actually stored survives the round trip.
        self.assertEqual(a.microsecond, 0)
        self.assertEqual(b.microsecond, 250000)
        self.assertLess(a, b)

    def test_source_unit_and_precision_are_carried_not_re_derived(self):
        # Chrome stores WebKit microseconds since 1601. The converted value keeps a
        # microsecond precision marker, so an export that prints six fraction digits is
        # showing the unit the source had -- not padding a coarser value with zeros.
        from pyhindsight.utils import MicrosecondsDatetime
        a = self.items['https://case-real-a.test/'].timestamp
        self.assertIsInstance(a, MicrosecondsDatetime)
        self.assertEqual(a.timespec, 'microseconds')

    def test_friendly_date_marks_absence_while_epoch_is_a_value(self):
        self.assertEqual(friendly_date(None), '')
        epoch = to_datetime(0, UTC)
        self.assertEqual(friendly_date(epoch), '1970-01-01 00:00:00')


class TestExportsRenderAbsenceNotEpoch(unittest.TestCase):
    """Each output format must show a missing time as missing."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        build_chrome_history(self.tmp)
        chrome = Chrome(self.tmp, version=[60], no_copy=True)
        chrome.get_history(chrome.profile_path, 'History', [60], 'url')
        self.cases = [item for item in chrome.parsed_artifacts
                      if 'case-' in (item.url or '')]

    def _session(self):
        session = AnalysisSession.__new__(AnalysisSession)
        session.parsed_artifacts = self.cases
        session.parsed_storage = []
        session.parsed_extension_data = []
        session.parsed_sync_data = []
        session.preferences = []
        session.installed_extensions = None
        session.timezone = UTC
        return session

    def test_sqlite_uses_null_and_nulls_last_ordering(self):
        out = os.path.join(self.tmp, 'export.sqlite')
        self._session().generate_sqlite(out)
        con = sqlite3.connect(out)
        try:
            rows = dict(con.execute(
                'SELECT url, timestamp FROM timeline').fetchall())
        finally:
            con.close()
        self.assertIsNone(rows['https://case-unset.test/'])
        self.assertTrue(rows['https://case-real-a.test/'].startswith('2024-06-01'))

        con = sqlite3.connect(out)
        try:
            ordered = [r[0] for r in con.execute(
                'SELECT url FROM timeline ORDER BY timestamp IS NOT NULL DESC, timestamp ASC')]
        finally:
            con.close()
        self.assertEqual(ordered, [
            'https://case-real-a.test/', 'https://case-real-b.test/',
            'https://case-unset.test/'])

    def test_jsonl_labels_the_record_timeless_and_does_not_emit_epoch(self):
        encoded = [json.loads(json.dumps(item, cls=HindsightEncoder))
                   for item in self.cases]
        by_url = {item['url']: item for item in encoded}
        untimed = by_url['https://case-unset.test/']
        self.assertEqual(untimed['timestamp_desc'], 'Not a time')
        self.assertNotIn('datetime', untimed)
        real = by_url['https://case-real-a.test/']
        self.assertEqual(real['timestamp_desc'], 'Last Visited Time')
        self.assertTrue(real['datetime'].startswith('2024-06-01'))


if __name__ == '__main__':
    unittest.main()
