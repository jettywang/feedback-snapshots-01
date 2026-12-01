#!/usr/bin/env python3
"""Build the two synthetic sample dossiers (案卷) for the controlled-collection demo.

Both dossiers are small Chromium-style profile trees containing ONLY invented
data: reserved example domains, fake paths and fixed 2026 timestamps. There is
no real user data and nothing here is copied from a real browser profile.

The ``History`` databases use the same minimal schema shape as Hindsight's own
``tests/fixtures/profiles/01`` fixture (meta version 16), so the real Chrome
parser path reads them. Each dossier additionally carries out-of-scope stores
(``Cookies``, ``Login Data``, ``Preferences``, ``Bookmarks``) to prove that
material which is present but not authorized is never parsed.

Run directly to (re)create ``controlled_collection/dossiers/``::

    .venv/bin/python controlled_collection/build_dossiers.py
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import shutil
import sqlite3

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DOSSIER_ROOT = os.path.join(HERE, 'dossiers')

WEBKIT_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)


def webkit_us(year, month, day, hour=0, minute=0, second=0):
    """Fixed UTC wall time as Chrome/WebKit microseconds since 1601-01-01."""
    moment = _dt.datetime(year, month, day, hour, minute, second, tzinfo=_dt.timezone.utc)
    return int((moment - WEBKIT_EPOCH).total_seconds() * 1_000_000)


# Each dossier: archive id, marker metadata, URLs and visits, downloads.
# The numbers are part of the demonstration contract: the receipt compares the
# measured counts against these seeds.
DOSSIERS = [
    {
        'archive_id': 'dossier-alpha',
        'dir_name': 'dossier-alpha',
        'title': '样本案卷甲 · 两类资料与插件新项均获批准（合成）',
        'case_ref': 'FB-20261202-WORK-58290',
        'marker_note': '授权清单中 dossier-alpha 批准 history + downloads，'
                        '并批准 record_only.observation 插件新项。',
        'urls': [
            (1, 'https://example.invalid/audit/scope-policy',
             '受控采集范围约定说明（合成页）', 2, 1,
             webkit_us(2026, 11, 18, 9, 5)),
            (2, 'https://example.invalid/search?q=controlled+collection+receipt',
             '检索 controlled collection receipt（合成）', 1, 0,
             webkit_us(2026, 11, 18, 9, 7)),
            (3, 'https://downloads.example.test/files/hindsight-scope-spec.pdf',
             'hindsight-scope-spec.pdf（合成下载落地页）', 1, 0,
             webkit_us(2026, 11, 19, 2, 10)),
            (4, 'https://evidence.example.test/timeline/2026-11',
             '2026-11 时间线核对（合成页）', 2, 0,
             webkit_us(2026, 11, 20, 14, 30)),
        ],
        'visits': [
            # (id, url_id, visit_time, from_visit, transition)
            (1, 1, webkit_us(2026, 11, 18, 9, 0), 0, 1),
            (2, 1, webkit_us(2026, 11, 18, 9, 5), 0, 0),
            (3, 2, webkit_us(2026, 11, 18, 9, 7), 0, 0),
            (4, 3, webkit_us(2026, 11, 19, 2, 10), 0, 0),
            (5, 4, webkit_us(2026, 11, 20, 14, 30), 0, 0),
            (6, 4, webkit_us(2026, 11, 20, 15, 0), 0, 0),
        ],
        'downloads': [
            # (id, url, full_path, start_us, received, total, state)
            (1, 'https://downloads.example.test/files/hindsight-scope-spec.pdf',
             '/synthetic-cases/dossier-alpha/Downloads/hindsight-scope-spec.pdf',
             webkit_us(2026, 11, 19, 2, 15), 245760, 245760, 1),
            (2, 'https://downloads.example.test/files/sample-chain-evidence.zip',
             '/synthetic-cases/dossier-alpha/Downloads/sample-chain-evidence.zip',
             webkit_us(2026, 11, 20, 15, 5), 1048576, 1048576, 1),
        ],
        'cookie_hosts': ['.example.invalid', 'downloads.example.test'],
    },
    {
        'archive_id': 'dossier-beta',
        'dir_name': 'dossier-beta',
        'title': '样本案卷乙 · 仅批准 history，插件新项未批准（合成）',
        'case_ref': 'FB-20261202-WORK-58290',
        'marker_note': '授权清单中 dossier-beta 仅批准 history；History 内的下载行'
                        '与 record_only.observation 新项均不进可共享结果。',
        'urls': [
            (1, 'https://case-beta.example/notes/authorization-matrix',
             '授权矩阵核对（合成页）', 2, 1,
             webkit_us(2026, 11, 21, 10, 0)),
            (2, 'https://case-beta.example/search?q=archive+material+scope',
             '检索 archive material scope（合成）', 1, 0,
             webkit_us(2026, 11, 21, 10, 12)),
            (3, 'https://case-beta.example/evidence/read-interpret-output',
             '读取-解释-输出对照（合成页）', 1, 0,
             webkit_us(2026, 11, 22, 16, 40)),
        ],
        'visits': [
            (1, 1, webkit_us(2026, 11, 21, 9, 58), 0, 1),
            (2, 1, webkit_us(2026, 11, 21, 10, 0), 0, 0),
            (3, 2, webkit_us(2026, 11, 21, 10, 12), 0, 0),
            (4, 3, webkit_us(2026, 11, 22, 16, 40), 0, 0),
        ],
        'downloads': [
            (1, 'https://downloads.case-beta.example/files/beta-unapproved-download.bin',
             '/synthetic-cases/dossier-beta/Downloads/beta-unapproved-download.bin',
             webkit_us(2026, 11, 21, 10, 20), 51200, 51200, 1),
            (2, 'https://downloads.case-beta.example/files/beta-chain-export.zip',
             '/synthetic-cases/dossier-beta/Downloads/beta-chain-export.zip',
             webkit_us(2026, 11, 22, 16, 45), 204800, 204800, 1),
        ],
        'cookie_hosts': ['.case-beta.example', 'downloads.case-beta.example'],
    },
]


def _write_history(path, spec):
    conn = sqlite3.connect(path)
    try:
        cur = conn.cursor()
        cur.execute('''CREATE TABLE urls (
            id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,
            typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER DEFAULT 0,
            favicon_id INTEGER)''')
        cur.execute('''CREATE TABLE visits (
            id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER,
            transition INTEGER, segment_id INTEGER, is_indexed INTEGER)''')
        cur.execute('''CREATE TABLE downloads (
            id INTEGER PRIMARY KEY, full_path TEXT, url TEXT, start_time INTEGER,
            received_bytes INTEGER, total_bytes INTEGER, state INTEGER)''')
        cur.execute('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)')
        cur.executemany(
            'INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden, favicon_id) '
            'VALUES (?, ?, ?, ?, ?, ?, 0, 0)', spec['urls'])
        cur.executemany(
            'INSERT INTO visits (id, url, visit_time, from_visit, transition, segment_id, is_indexed) '
            'VALUES (?, ?, ?, ?, ?, 0, 1)', spec['visits'])
        cur.executemany(
            'INSERT INTO downloads (id, full_path, url, start_time, received_bytes, total_bytes, state) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)', spec['downloads'])
        cur.execute("INSERT INTO meta (key, value) VALUES ('version', '16')")
        cur.execute("INSERT INTO meta (key, value) VALUES ('last_compatible_version', '16')")
        conn.commit()
    finally:
        conn.close()


def _write_cookies(path, spec):
    conn = sqlite3.connect(path)
    try:
        cur = conn.cursor()
        cur.execute('''CREATE TABLE cookies (
            creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, path TEXT,
            expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER,
            last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER, priority INTEGER)''')
        rows = []
        for index, host in enumerate(spec['cookie_hosts'], start=1):
            rows.append((
                webkit_us(2026, 11, 1, 0, 0), host, f'synthetic_session_{index}',
                f'fake-cookie-value-{index}', '/', webkit_us(2027, 11, 1, 0, 0),
                1 if host.startswith('https') else 0, 1,
                webkit_us(2026, 11, 20, 12, 0), 1, 1, 1))
        cur.executemany(
            'INSERT INTO cookies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', rows)
        conn.commit()
    finally:
        conn.close()


def _write_login_data(path):
    conn = sqlite3.connect(path)
    try:
        cur = conn.cursor()
        cur.execute('''CREATE TABLE logins (
            origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB,
            signon_realm TEXT, date_created INTEGER, date_last_used INTEGER,
            blacklisted_by_user INTEGER, scheme INTEGER, password_type INTEGER,
            times_used INTEGER, form_data BLOB, display_name TEXT, icon_url TEXT,
            federation_url TEXT, is_zero_fill INTEGER, date_moving_blocked INTEGER,
            migration_type INTEGER, app_bound_password BLOB)''')
        cur.execute(
            "INSERT INTO logins (origin_url, action_url, username_value, password_value, signon_realm, "
            "date_created, date_last_used, blacklisted_by_user, scheme, password_type, times_used, "
            "form_data, display_name, icon_url, federation_url, is_zero_fill, date_moving_blocked, "
            "migration_type, app_bound_password) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, 0, 1, NULL, ?, '', '', 0, 0, 0, '')",
            ('https://example.invalid/login', 'https://example.invalid/login/submit',
             'synthetic-user@example.invalid', b'not-a-real-secret',
             'https://example.invalid/', webkit_us(2026, 11, 1, 0, 0),
             webkit_us(2026, 11, 18, 9, 0), 'Synthetic User'))
        conn.commit()
    finally:
        conn.close()


def _write_json(path, payload):
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.write('\n')


def build_dossier(root, spec):
    dossier_dir = os.path.join(root, spec['dir_name'])
    profile_dir = os.path.join(dossier_dir, 'Profile')
    os.makedirs(profile_dir, exist_ok=True)

    _write_history(os.path.join(profile_dir, 'History'), spec)
    _write_cookies(os.path.join(profile_dir, 'Cookies'), spec)
    _write_login_data(os.path.join(profile_dir, 'Login Data'))
    _write_json(os.path.join(profile_dir, 'Preferences'), {
        'profile': {'name': f"Synthetic {spec['archive_id']}", 'managed_user_name': 'synthetic'},
        'browser': {'show_home_button': True},
        'extensions': {'settings': {}},
        'privacy': {'note': 'synthetic dossier - no real user data'},
    })
    _write_json(os.path.join(profile_dir, 'Bookmarks'), {
        'roots': {
            'bookmark_bar': {
                'children': [
                    {'type': 'url', 'name': 'Synthetic scope policy',
                     'url': 'https://example.invalid/audit/scope-policy',
                     'id': '1', 'date_added': str(webkit_us(2026, 11, 1, 0, 0))},
                ], 'id': '1', 'name': 'Bookmarks bar', 'type': 'folder'},
            'other': {'children': [], 'id': '2', 'name': 'Other bookmarks', 'type': 'folder'},
            'synced': {'children': [], 'id': '3', 'name': 'Mobile bookmarks', 'type': 'folder'},
        },
        'version': 1,
    })
    _write_json(os.path.join(dossier_dir, 'dossier.json'), {
        'archive_id': spec['archive_id'],
        'case_ref': spec['case_ref'],
        'title': spec['title'],
        'data_notice': '全部域名、URL、路径、账号与时间均为虚构合成数据，不含任何真实用户资料。',
        'profile_dir': 'Profile',
        'generated_by': 'controlled_collection/build_dossiers.py',
        'seeded_at': '2026-12-02T01:30:00+08:00',
        'grant_notes': spec['marker_note'],
    })
    return dossier_dir


def build_all(root=DEFAULT_DOSSIER_ROOT, clean=True):
    """Create both dossiers under ``root``; return the list of dossier dirs."""
    root = os.path.abspath(root)
    if clean and os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(root, exist_ok=True)
    return [build_dossier(root, spec) for spec in DOSSIERS]


if __name__ == '__main__':
    paths = build_all()
    for path in paths:
        print(f'built synthetic dossier: {path}')
