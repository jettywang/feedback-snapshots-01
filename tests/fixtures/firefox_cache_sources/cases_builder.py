# -*- coding: utf-8 -*-
"""Build the three tiny Firefox profiles used to verify cache-source tracing.

The brief asks for three small profiles that each exercise one route outcome:

* ``redirect`` -- ``prefs.js`` carries
  ``browser.cache.disk.parent_directory`` pointing at the cache's original
  machine location (a Windows spelling on purpose); the collected tree keeps
  that cache under the same collection root at the suffix the redirect names.
* ``empty`` -- the profile-local ``cache2/entries`` directory exists but has
  no entry files: the source was read and genuinely holds no records.
* ``excluded`` -- a valid cache sits in the profile's ``cache2/entries``; a
  run with ``--skip cache`` (or an active filter excluding ``cache``) must
  mark the route ``omitted`` instead of ``missing`` or ``no_records``.

The builder is imported by ``tests/test_firefox_cache_source_trail.py`` and by
``tools/verify_cache_source_cases.py``. It only writes files under the base
directory the caller gives it (the committed materialized tree lives under
``tests/fixtures/firefox_cache_sources/cases/``).
"""

import os
import shutil
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
SHARED_PLACES = os.path.join(REPO_ROOT, 'tests', 'fixtures', 'firefox', 'places.sqlite')

# Fixed reference time used by the synthetic entries (2024-01-15 12:00 UTC).
REF_FETCHED = 1705320000

CASES = ('redirect', 'empty', 'excluded')

# case -> (entry file name, cache key URL, etag)
ENTRY_SPECS = {
    'redirect': (
        'CACHEENTRY-REDIRECT-000000000000000000000001',
        'https://cache.example.test/redirected-report',
        '"redirect-etag"',
    ),
    'excluded': (
        'CACHEENTRY-EXCLUDED-000000000000000000000001',
        'https://cache.example.test/excluded-report',
        '"excluded-etag"',
    ),
}

# The redirect profile records an absolute path from the original (Windows)
# workstation. The collected root preserves the tail
# ``firefox-cache/redir01.default``, which is what the root remapper matches.
REDIRECT_RAW_VALUE = (
    r'C:\OldWorkstation\Users\analyst\firefox-cache\redir01.default'
)
REDIRECT_LOGICAL_TAIL = os.path.join('firefox-cache', 'redir01.default')

PROFILE_DIRNAMES = {
    'redirect': 'redir01.default',
    'empty': 'empty02.default',
    'excluded': 'excl03.default',
}


def js_escape(value):
    """Escape a Python string as the body of a double-quoted JS string."""
    return value.replace('\\', '\\\\').replace('"', '\\"')


def write_cache2_entry(path, url, etag='"fixture-etag"', fetched_secs=REF_FETCHED):
    """Write one cache2 entry in the layout ``_parse_cache2_entry`` understands.

    Layout (big-endian): [body | chunk hash array | metadata block | u32 meta
    offset]. The metadata block is [u32 crc (ignored)] [u32 x8 header fields]
    [key bytes + NUL] [elements blob].
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    body = b'<html><head><title>Cache source case</title></head></html>'
    meta_offset = len(body)

    key = (':' + url).encode('utf-8') + b'\x00'
    header = struct.pack(
        '>IIIIIIII',
        3,                  # cache2 format version
        1,                  # fetch count
        fetched_secs,       # last fetched
        fetched_secs - 60,  # last modified
        100,                # frecency
        fetched_secs + 86400,  # expiration
        len(key) - 1,       # key size (excluding the trailing NUL we append)
        0,
    )
    elements = (
        b'response-head\x00'
        + ('HTTP/1.1 200 OK\r\n'
           'content-type: text/html; charset=UTF-8\r\n'
           f'etag: {etag}\r\n'
           'last-modified: Mon, 15 Jan 2024 11:00:00 GMT\r\n'
           '\r\n').encode('utf-8')
        + b'request-method\x00GET\x00'
    )
    meta_block = b'\x00\x00\x00\x00' + header + key + elements

    chunk_size = 256 * 1024
    n_chunks = (meta_offset + chunk_size - 1) // chunk_size
    hash_array = b'\x00' * (n_chunks * 2)

    with open(path, 'wb') as handle:
        handle.write(body)
        handle.write(hash_array)
        handle.write(meta_block)
        handle.write(struct.pack('>I', meta_offset))
    return path


def write_prefs(path, case):
    lines = ['// Mozilla User Preferences (synthetic cache-source case)', '']
    if case == 'redirect':
        lines.append(
            'user_pref("browser.cache.disk.parent_directory", '
            f'"{js_escape(REDIRECT_RAW_VALUE)}");')
    else:
        lines.append('user_pref("browser.startup.homepage", '
                     '"https://example.test/");')
        lines.append('user_pref("browser.cache.disk.enable", true);')
    lines.append('user_pref("network.proxy.type", 0);')
    lines.append('')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(lines))


def write_profile_marker(profile_dir):
    """Give the profile a places.sqlite marker so profile discovery accepts it.

    Copies the small checked-in Firefox fixture database (a valid schema); the
    cache-source verification only needs the marker file to exist.
    """
    destination = os.path.join(profile_dir, 'places.sqlite')
    if os.path.isfile(SHARED_PLACES):
        shutil.copyfile(SHARED_PLACES, destination)
    else:  # pragma: no cover - the shared fixture always ships in the repo
        import sqlite3
        conn = sqlite3.connect(destination)
        try:
            conn.execute('PRAGMA user_version = 80')
            conn.commit()
        finally:
            conn.close()


def build_case(base_dir, case):
    """Materialize one case under ``base_dir/<case>/root`` and return paths."""
    if case not in CASES:
        raise ValueError(f'unknown case {case!r}; expected one of {CASES}')
    root = os.path.abspath(os.path.join(base_dir, case, 'root'))
    profile_dirname = PROFILE_DIRNAMES[case]
    profile = os.path.join(root, 'profiles', profile_dirname)
    os.makedirs(profile, exist_ok=True)

    write_prefs(os.path.join(profile, 'prefs.js'), case)
    write_profile_marker(profile)

    info = {
        'case': case,
        'root': root,
        'profile': profile,
        'profile_dirname': profile_dirname,
        'entry_paths': [],
    }

    if case == 'redirect':
        cache_base = os.path.join(root, REDIRECT_LOGICAL_TAIL)
        entries = os.path.join(cache_base, 'cache2', 'entries')
        os.makedirs(entries, exist_ok=True)
        entry_name, url, etag = ENTRY_SPECS[case]
        entry_path = write_cache2_entry(os.path.join(entries, entry_name), url, etag)
        info['redirect_raw_value'] = REDIRECT_RAW_VALUE
        info['redirect_logical_base'] = REDIRECT_LOGICAL_TAIL
        info['entries_dir'] = entries
        info['entry_paths'].append(entry_path)
    elif case == 'empty':
        entries = os.path.join(profile, 'cache2', 'entries')
        os.makedirs(entries, exist_ok=True)  # intentionally empty
        info['entries_dir'] = entries
    elif case == 'excluded':
        entries = os.path.join(profile, 'cache2', 'entries')
        os.makedirs(entries, exist_ok=True)
        entry_name, url, etag = ENTRY_SPECS[case]
        entry_path = write_cache2_entry(os.path.join(entries, entry_name), url, etag)
        info['entries_dir'] = entries
        info['entry_paths'].append(entry_path)

    return info


def build_all(base_dir):
    """Build every case; return ``{case: info}``."""
    return {case: build_case(base_dir, case) for case in CASES}


if __name__ == '__main__':
    import json
    target = os.path.join(HERE, 'cases')
    built = build_all(target)
    print(json.dumps({case: {'root': info['root'], 'profile': info['profile'],
                             'entries_dir': info.get('entries_dir')}
                      for case, info in built.items()}, indent=2))
