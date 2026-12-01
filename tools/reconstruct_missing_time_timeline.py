#!/usr/bin/env python3
"""Reconstruct a reviewable timeline when some history rows have no usable time.

This is the recomputable companion to the missing-timestamp investigation. It builds
two throwaway databases in $TMPDIR -- a Chrome History (NOT NULL time columns, so an
unset visit is the 0 sentinel) and a Firefox places.sqlite (nullable time columns, so
an unset visit is SQL NULL, plus one corrupt TEXT value) -- then runs the real
Hindsight readers and every export path against them.

The point of the output is evidence, not just rows:

* each timestamp is shown with its source file, on-disk unit and raw value;
* a row whose time could not be read is shown as `None (no time read)`, never filled
  with the epoch, and sorted to the end with that ambiguity stated;
* two visits that render in the same second stay ordered by the microsecond the
  browser actually stored, demonstrating that one row has a source time while a
  timeless row has only whatever representation an output gives it.

Run from the repository root:

    .venv/bin/python tools/reconstruct_missing_time_timeline.py
"""

import datetime
import json
import os
import shutil
import sqlite3
import tempfile

from pyhindsight.analysis import HindsightEncoder
from pyhindsight.browsers.chrome import Chrome
from pyhindsight.browsers.firefox import Firefox
from pyhindsight.browsers.webbrowser import timeline_sort_key
from pyhindsight.utils import friendly_date

UTC = datetime.timezone.utc
WEBKIT_OFFSET_SECONDS = 11644473600  # 1601-01-01 -> 1970-01-01
UNIX_2024_06_01 = 1717200000         # 2024-06-01T00:00:00Z, UNIX seconds


def webkit_microseconds(unix_seconds, microseconds=0):
    """Chrome/Chromium on-disk unit: microseconds since 1601-01-01 (WebKit epoch)."""
    return (unix_seconds + WEBKIT_OFFSET_SECONDS) * 1_000_000 + microseconds


# (label, url, raw on-disk visit_time, what the source actually contains)
CHROME_CASES = [
    ('A', 'https://case-real-a.test/',
     webkit_microseconds(UNIX_2024_06_01), 'real WebKit us value'),
    ('B', 'https://case-real-b.test/',
     webkit_microseconds(UNIX_2024_06_01, 250_000), 'real value, same displayed second as A, +0.25 s'),
    ('C', 'https://case-real-c.test/',
     webkit_microseconds(UNIX_2024_06_01, 1_500_000), 'real value, next displayed second, +1.5 s'),
    ('D', 'https://case-unset.test/', 0, '0 = Chrome unset sentinel (column is NOT NULL)'),
]


def build_chrome(directory):
    source = os.path.join('tests', 'fixtures', 'profiles', '60', 'History')
    target = os.path.join(directory, 'History')
    shutil.copy(source, target)
    con = sqlite3.connect(target)
    max_visit = con.execute('SELECT MAX(id) FROM visits').fetchone()[0]
    max_url = con.execute('SELECT MAX(id) FROM urls').fetchone()[0]
    has_duration = 'visit_duration' in [r[1] for r in con.execute('PRAGMA table_info(visits)')]
    for index, (_label, url, raw, _note) in enumerate(CHROME_CASES, start=1):
        uid, vid = max_url + index, max_visit + index
        con.execute(
            'INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden) '
            'VALUES (?,?,?,?,?,?,0)', (uid, url, 'case', 1, 0, raw))
        if has_duration:
            con.execute(
                'INSERT INTO visits (id, url, visit_time, from_visit, transition, segment_id, visit_duration) '
                'VALUES (?,?,?,0,0,0,0)', (vid, uid, raw))
        else:
            con.execute(
                'INSERT INTO visits (id, url, visit_time, from_visit, transition, segment_id, is_indexed) '
                'VALUES (?,?,?,0,0,0,0)', (vid, uid, raw))
    con.commit()
    con.close()
    return target


# Firefox on-disk unit is PRTime: microseconds since the UNIX epoch.
FIREFOX_PR_TIME = UNIX_2024_06_01 * 1_000_000
FIREFOX_CASES = [
    ('E', 'https://ff-real.test/', FIREFOX_PR_TIME, 'real PRTime us value'),
    ('F', 'https://ff-null.test/', None, 'SQL NULL in visit_date/last_visit_date'),
    ('G', 'https://ff-corrupt.test/', 'garbage', 'TEXT in INTEGER column after damaged-DB recovery'),
]


def build_firefox(directory):
    target = os.path.join(directory, 'places.sqlite')
    con = sqlite3.connect(target)
    con.execute('PRAGMA user_version = 80')
    con.execute(
        'CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, '
        'rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0, '
        'frecency INTEGER DEFAULT -1, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0, '
        'url_hash INTEGER NOT NULL DEFAULT 0, description TEXT, preview_image_url TEXT, site_name TEXT, '
        'origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, '
        'recalc_alt_frecency INTEGER NOT NULL DEFAULT 0)')
    con.execute(
        'CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, '
        'visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER NOT NULL DEFAULT 0, '
        'triggeringPlaceId INTEGER)')
    for index, (_label, url, raw, _note) in enumerate(FIREFOX_CASES, start=1):
        con.execute(
            'INSERT INTO moz_places (id, url, title, visit_count, last_visit_date, url_hash) '
            'VALUES (?,?,?,?,?,0)', (index, url, 'case', 1, raw))
        con.execute(
            'INSERT INTO moz_historyvisits (id, place_id, visit_date, visit_type) VALUES (?,?,?,1)',
            (index, index, raw))
    con.commit()
    con.close()
    return target


def rendered(timestamp):
    if timestamp is None:
        return 'None (no time read)'
    # friendly_date already prints the fraction digits the source's precision calls for.
    return friendly_date(timestamp)


def main():
    workdir = tempfile.mkdtemp(prefix='hindsight-timeline-', dir=os.environ.get('TMPDIR'))
    print(f'temporary databases and exports: {workdir}')
    print()

    chrome_db = build_chrome(workdir)
    firefox_db = build_firefox(workdir)

    chrome = Chrome(workdir, version=[60], no_copy=True)
    chrome.get_history(chrome.profile_path, 'History', [60], 'url')
    firefox = Firefox(workdir, no_copy=True, temp_dir=None, timezone=UTC)
    firefox.parsed_artifacts = []
    firefox.parsed_storage = []
    firefox.preferences = []
    firefox.get_history(workdir, 'places.sqlite')

    notes = {url: note for _label, url, _raw, note in CHROME_CASES + FIREFOX_CASES}
    raws = {url: raw for _label, url, raw, _note in CHROME_CASES + FIREFOX_CASES}
    sources = {}
    for _label, url, _raw, _note in CHROME_CASES:
        sources[url] = f'{chrome_db} :: visits.visit_time (WebKit us since 1601)'
    for _label, url, _raw, _note in FIREFOX_CASES:
        sources[url] = f'{firefox_db} :: moz_historyvisits.visit_date (PRTime us since 1970)'

    items = [item for item in chrome.parsed_artifacts if item.url in notes]
    items += [item for item in firefox.parsed_artifacts if item.url in notes]
    ordered = sorted(items, key=timeline_sort_key)

    print('=== Reconstructed timeline (evidence order) ===')
    print(f"{'order':<6}{'url':<32}{'rendered time':<28}{'raw on-disk value':<22}source / unit")
    for position, item in enumerate(ordered, start=1):
        raw = raws[item.url]
        print(f"{position:<6}{item.url:<32}{rendered(item.timestamp):<28}{str(raw):<22}{sources[item.url]}")
    print()
    print('Ambiguity rule: rows with no readable time sort last and are not assigned a '
          'date; their relative order among themselves is insertion order only.')
    print()

    print('=== Same displayed second, different evidential weight ===')
    a = next(i for i in ordered if i.url == 'https://case-real-a.test/')
    b = next(i for i in ordered if i.url == 'https://case-real-b.test/')
    d = next(i for i in ordered if i.url == 'https://case-unset.test/')
    print(f"A display : {friendly_date(a.timestamp)}  "
          f"(sourced: raw={raws[a.url]}, microsecond={a.timestamp.microsecond})")
    print(f"B display : {friendly_date(b.timestamp)}  "
          f"(sourced: raw={raws[b.url]}, microsecond={b.timestamp.microsecond})")
    print(f"A before B by stored microsecond: {a.timestamp < b.timestamp}")
    print(f"D display : {friendly_date(d.timestamp)!r} (XLSX/SQLite) / no datetime key (JSONL); "
          f"this is an output representation of absence, not a 1970 visit")
    print()

    print('=== Export representations ===')
    for item in ordered:
        enc = json.loads(json.dumps(item, cls=HindsightEncoder))
        print(f"{item.url:<32} sqlite/xlsx={friendly_date(item.timestamp)!r:<28} "
              f"jsonl datetime={enc.get('datetime')!r:<34} jsonl desc={enc['timestamp_desc']!r}")
    print()
    print(f'inputs left in place for re-inspection: {chrome_db} , {firefox_db}')


if __name__ == '__main__':
    main()
