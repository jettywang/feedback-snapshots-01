#!/usr/bin/env python3
"""Build the tiny Chrome profile stand-in for the download-correlation scenario.

The fixture arranges exactly the situation the investigation export answers:

* the *same* link is downloaded twice as two normal, completed tasks;
* the first download (GUID_A) leaves traces in BOTH sources -- the History
  SQLite ``downloads`` table and the ``shared_proto_db`` DownloadMetadata
  LevelDB -- joined by the stable download GUID;
* the second download (GUID_B) is present in History only in the readable
  region, while the shared_proto_db ``000003.log`` ends with a damaged
  zero-filled gap followed by a record the LevelDB reader skips (a possible
  second proto trace).  The proto source is therefore reported partial and
  every conclusion about it stays pending verification.

Everything is deterministic (fixed GUIDs, fixed PRTime integers, fixed LevelDB
sequence numbers), so the generated profile can be regenerated and re-checked
on its own::

    python tests/fixtures/chrome_download_correlation/make_fixture.py
    python tests/fixtures/chrome_download_correlation/make_fixture.py --out /tmp/regen-profile

The committed generated profile lives next to this script in ``profile/``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT))

from pyhindsight.lib.proto.components.download.database.proto.download_entry_pb2 import (  # noqa: E402
    DownloadDBEntry,
)

SHARED_URL = 'https://downloads.example.net/public/evidence-pack.zip'
REFERRER = 'https://portal.example.net/files'
SITE_URL = 'https://portal.example.net/'
TAB_URL = 'https://portal.example.net/downloads'

GUID_A = '7d2f9a4c-3b6e-4f2a-9c81-0a5e7d3b6f21'
GUID_B = '8e30a05d-4c7f-403b-9d92-1b6f8e4c7a32'

TARGET_A = '/Users/investigator/Downloads/evidence-pack.zip'
TARGET_B = '/Users/investigator/Downloads/evidence-pack (1).zip'
SIZE = 248_392

UTC = dt.timezone.utc
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)


def prtime(year, month, day, hour, minute, second, microsecond=0) -> int:
    """Chromium PRTime: integer microseconds since 1601-01-01 UTC (exact)."""
    moment = dt.datetime(year, month, day, hour, minute, second, microsecond, tzinfo=UTC)
    delta = moment - WEBKIT_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


START_A = prtime(2026, 11, 20, 9, 15, 7, 123_456)
END_A = START_A + 3_842_000          # 3.842 s transfer
START_B = prtime(2026, 11, 20, 14, 42, 31, 654_321)
END_B = START_B + 1_205_000          # 1.205 s transfer


def pickle_string16(text: str) -> bytes:
    """Serialize a string16 base::Pickle blob the way Chrome stores paths."""
    utf16 = text.encode('utf-16-le')
    char_count = len(text)
    return struct.pack('<II', 4 + len(utf16), char_count) + utf16


def varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def leveldb_log_record(sequence: int, key: bytes, value: bytes) -> bytes:
    """One LevelDB log block (full record) holding a one-Put write batch."""
    batch = (struct.pack('<QI', sequence, 1)          # WriteBatch: seq + count
             + b'\x01'                                # kTypeValue (Put)
             + varint(len(key)) + key
             + varint(len(value)) + value)
    # Block trailer: CRC32C (0 is accepted by the bundled reader in fixtures),
    # uint16 little-endian length, record type 1 = kFullType.
    return struct.pack('<IHB', 0, len(batch), 1) + batch


def build_history(profile_dir: Path) -> None:
    import sqlite3

    profile_dir.mkdir(parents=True, exist_ok=True)
    history_path = profile_dir / 'History'
    if history_path.exists():
        history_path.unlink()

    conn = sqlite3.connect(history_path)
    try:
        conn.executescript(
            """
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY,
                guid TEXT,
                current_path TEXT,
                target_path TEXT,
                start_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                end_time INTEGER,
                opened INTEGER,
                last_access_time INTEGER,
                danger_type INTEGER,
                interrupt_reason INTEGER,
                referrer TEXT,
                by_ext_id TEXT,
                by_ext_name TEXT,
                etag TEXT,
                last_modified TEXT,
                mime_type TEXT,
                original_mime_type TEXT,
                hash BLOB,
                http_method TEXT,
                site_url TEXT,
                tab_url TEXT,
                tab_referrer_url TEXT,
                transient INTEGER,
                by_web_app_id TEXT
            );
            CREATE TABLE downloads_url_chains (
                id INTEGER NOT NULL,
                chain_index INTEGER NOT NULL,
                url TEXT NOT NULL
            );
            -- Minimal supporting tables so the History URL parser's lowest
            -- compatibility query (urls JOIN visits) also reads cleanly with zero
            -- rows when the whole profile is parsed, instead of reporting a failed
            -- URL artifact.  The download scenario itself only needs downloads*.
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                visit_count INTEGER DEFAULT 0,
                typed_count INTEGER DEFAULT 0,
                last_visit_time INTEGER,
                hidden INTEGER DEFAULT 0,
                favicon_id INTEGER
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER,
                visit_time INTEGER,
                from_visit INTEGER,
                visit_duration INTEGER,
                transition INTEGER
            );
            -- sql::MetaTable version pin: History schema 65 is Chrome 115/116,
            -- which selects the v115 downloads query with every column used here.
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            """
        )
        conn.execute("INSERT INTO meta (key, value) VALUES ('version', '65')")
        downloads = [
            (1, GUID_A, TARGET_A, TARGET_A, START_A, SIZE, SIZE, 1, END_A, 0, None,
             0, 0, REFERRER, None, None, '"fixture-etag-0001"',
             'Wed, 18 Nov 2026 10:00:00 GMT', 'application/zip', 'application/zip',
             None, 'GET', SITE_URL, TAB_URL, REFERRER, 0, None),
            (2, GUID_B, TARGET_B, TARGET_B, START_B, SIZE, SIZE, 1, END_B, 0, None,
             0, 0, REFERRER, None, None, '"fixture-etag-0001"',
             'Wed, 18 Nov 2026 10:00:00 GMT', 'application/zip', 'application/zip',
             None, 'GET', SITE_URL, TAB_URL, REFERRER, 0, None),
        ]
        conn.executemany(
            """INSERT INTO downloads (
                id, guid, current_path, target_path, start_time, received_bytes,
                total_bytes, state, end_time, opened, last_access_time, danger_type,
                interrupt_reason, referrer, by_ext_id, by_ext_name, etag,
                last_modified, mime_type, original_mime_type, hash, http_method,
                site_url, tab_url, tab_referrer_url, transient, by_web_app_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            downloads)
        conn.executemany(
            'INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (?, ?, ?)',
            [(1, 0, SHARED_URL), (2, 0, SHARED_URL)])
        conn.commit()
    finally:
        conn.close()


def build_proto_entry(*, guid: str, download_id: int, start: int, end: int,
                     target: str, source: int = 1) -> bytes:
    entry = DownloadDBEntry()
    info = entry.download_info
    info.guid = guid
    info.id = download_id
    info.ukm_info.download_source = source  # 1 = Navigation
    progress = info.in_progress_info
    progress.url_chain.append(SHARED_URL)
    progress.referrer_url = REFERRER
    progress.site_url = SITE_URL
    progress.tab_url = TAB_URL
    progress.tab_referrer_url = REFERRER
    progress.etag = '"fixture-etag-0001"'
    progress.last_modified = 'Wed, 18 Nov 2026 10:00:00 GMT'
    progress.total_bytes = SIZE
    progress.received_bytes = SIZE
    progress.mime_type = 'application/zip'
    progress.original_mime_type = 'application/zip'
    progress.start_time = start
    progress.end_time = end
    progress.state = 1  # COMPLETE
    progress.danger_type = 0
    progress.interrupt_reason = 0
    progress.transient = 0
    path_blob = pickle_string16(target)
    progress.target_path = path_blob
    progress.current_path = path_blob
    return entry.SerializeToString()


def build_proto_log(profile_dir: Path) -> Path:
    ldb_dir = profile_dir / 'shared_proto_db'
    ldb_dir.mkdir(parents=True, exist_ok=True)
    log_path = ldb_dir / '000003.log'

    entry_a = build_proto_entry(
        guid=GUID_A, download_id=1, start=START_A, end=END_A, target=TARGET_A)
    record_a = leveldb_log_record(1, f'21_{GUID_A}'.encode('ascii'), entry_a)

    # A record for the second download's proto entry sits after a zero-filled
    # block header: the LevelDB reader skips that tail region and reports the
    # file as an unparsed source (the same damage shape as the repository's
    # tests/test_leveldb_damaged_log.py).  Its bytes are written so the scenario
    # is explicit, but they are not recovered by the parser.
    entry_b_lost = build_proto_entry(
        guid=GUID_B, download_id=2, start=START_B, end=END_B, target=TARGET_B)
    damaged_tail = b'\x00' * 7 + leveldb_log_record(
        2, f'21_{GUID_B}'.encode('ascii'), entry_b_lost)

    log_path.write_bytes(record_a + damaged_tail)
    return log_path


def make_fixture(out_dir: str | os.PathLike[str] | None = None) -> dict[str, str]:
    profile_dir = Path(out_dir) if out_dir else HERE / 'profile'
    build_history(profile_dir)
    log_path = build_proto_log(profile_dir)
    return {
        'profile': str(profile_dir),
        'history': str(profile_dir / 'History'),
        'proto_log': str(log_path),
        'shared_url': SHARED_URL,
        'guid_a': GUID_A,
        'guid_b': GUID_B,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', default=None,
                        help='Profile directory to write (default: <script dir>/profile)')
    args = parser.parse_args(argv)
    paths = make_fixture(args.out)
    print('Built download-correlation browser profile stand-in:')
    for key, value in paths.items():
        print(f'  {key}: {value}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
