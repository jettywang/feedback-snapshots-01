# encoding: UTF-8

"""
Tests for the trustworthy range diagnostic scanner.

These cover the three distinguishable termination states (clean end,
corruption gap, explicit truncation), ordered healthy prefixes, tombstones
that never resurrect after a reopen, and concurrency with a snapshot.
"""

import glob
import os
import shutil
import struct
import tempfile
import threading

import pytest

import plyvel
from plyvel import (
    Deleted,
    END,
    Entry,
    GAP,
    Gap,
    TRUNCATED,
    scan_range,
)
from plyvel.diagnostic import (
    _SortedKeys,
    _crc32c,
    _mask_crc,
)


@pytest.fixture
def db_dir(request):
    name = tempfile.mkdtemp()

    def finalize():
        shutil.rmtree(name, ignore_errors=True)

    request.addfinalizer(finalize)
    return name


@pytest.fixture
def compact_db(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True, compression=None)
    for i in range(100):
        db.put(('key-%04d' % i).encode(), ('value-%04d' % i).encode())
    db.delete(b'key-0010')
    db.delete(b'key-0090')
    db.compact_range()
    return db


def test_sorted_keys_membership_and_order():
    keys = _SortedKeys()
    assert b'x' not in keys
    for key in [b'a', b'b', b'c', b'd']:
        keys.add(key)
    assert b'a' in keys and b'd' in keys and b'z' not in keys
    assert list(keys) == [b'a', b'b', b'c', b'd']
    assert len(keys) == 4
    # A lookup after further inserts must not corrupt the boundary.
    keys.add(b'e')
    assert list(keys) == [b'a', b'b', b'c', b'd', b'e']
    assert b'e' in keys and b'f' not in keys


def test_crc32c_known_vector():
    # Conventional CRC32C check value for the standard test string.
    assert _crc32c(b'123456789') == 0xE3069283
    # Masking is reversible and changes the value.
    assert _mask_crc(0) == 0xA282EAD8


def test_clean_end_state(compact_db):
    result = compact_db.diagnostic_scan()
    events = result.to_list()
    assert result.state == END
    assert result.status_code == 'ok'
    assert result.counts['gap'] == 0

    entries = [e for e in events if isinstance(e, Entry)]
    deletes = [e for e in events if isinstance(e, Deleted)]
    assert result.counts['entry'] == 98
    assert result.counts['deleted'] == 2

    # Healthy range stays globally ordered across both event kinds.
    keys = [event.key for event in events]
    assert keys == sorted(keys)

    # Live entries match the ordinary iterator exactly.
    assert {e.key: e.value for e in entries} == dict(compact_db.iterator())

    # Tombstones are surfaced for keys the iterator no longer returns.
    delete_keys = {e.key for e in deletes}
    assert delete_keys == {b'key-0010', b'key-0090'}
    assert delete_keys.isdisjoint(e.key for e in entries)


def test_empty_healthy_range_is_end_not_gap(compact_db):
    result = compact_db.diagnostic_scan(start=b'zzz-absent')
    assert result.to_list() == []
    assert result.state == END


def test_range_bounds(compact_db):
    result = scan_range(compact_db, start=b'key-0005', stop=b'key-0008')
    events = result.to_list()
    assert result.state == END
    keys = [e.key for e in events]
    assert keys == [b'key-0005', b'key-0006', b'key-0007']


def test_truncated_state(compact_db):
    result = compact_db.diagnostic_scan(limit=4)
    events = result.to_list()
    assert len(events) == 4
    assert result.state == TRUNCATED


def test_deleted_key_does_not_resurrect_after_reopen(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True, compression=None)
    db.put(b'gone', b'temporary')
    db.delete(b'gone')
    db.put(b'kept', b'yes')
    db.compact_range()
    db.close()

    db = plyvel.DB(db_dir)
    result = db.diagnostic_scan()
    events = result.to_list()
    entries = [e for e in events if isinstance(e, Entry)]
    deletes = [e for e in events if isinstance(e, Deleted)]
    assert all(e.key != b'gone' for e in entries)
    assert any(e.key == b'gone' for e in deletes)
    assert any(e.key == b'kept' for e in entries)
    db.close()

    # Reopen a second time: the deletion is still not a live value.
    db = plyvel.DB(db_dir)
    result = db.diagnostic_scan()
    entries = [e for e in result.to_list() if isinstance(e, Entry)]
    assert all(e.key != b'gone' for e in entries)
    db.close()


def _data_block_handles(data):
    def varint(buf, pos):
        result = 0
        shift = 0
        while True:
            byte = buf[pos]
            pos += 1
            result |= (byte & 0x7f) << shift
            if not byte & 0x80:
                return result, pos
            shift += 7

    def handle(buf, pos):
        offset, pos = varint(buf, pos)
        size, pos = varint(buf, pos)
        return offset, size, pos

    _meta_offset, _meta_size, pos = handle(data, len(data) - 48)
    index_offset, index_size, _ = handle(data, pos)
    index = data[index_offset:index_offset + index_size]
    num_restarts = struct.unpack_from('<I', index, len(index) - 4)[0]
    end = len(index) - 4 * (num_restarts + 1)
    pos = 0
    last_key = bytearray()
    handles = []
    while pos < end:
        shared, pos = varint(index, pos)
        non_shared, pos = varint(index, pos)
        value_size, pos = varint(index, pos)
        key = bytes(last_key[:shared]) + index[pos:pos + non_shared]
        pos += non_shared
        value = index[pos:pos + value_size]
        pos += value_size
        last_key = bytearray(key)
        offset, size, _ = handle(value, 0)
        handles.append((offset, size))
    return handles


def test_corruption_is_reported_as_gap(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True, compression=None)
    for i in range(3000):
        db.put(('key-%06d' % i).encode(), ('value-%06d' % i).encode())
    db.delete(b'key-000500')
    db.compact_range()
    db.close()

    table = sorted(glob.glob(os.path.join(db_dir, '*.ldb')))[0]
    data = bytearray(open(table, 'rb').read())
    handles = _data_block_handles(data)
    assert len(handles) > 1
    offset, size = handles[len(handles) // 2]
    for i in range(offset + 10, min(offset + size - 10, offset + 40)):
        data[i] ^= 0xFF
    with open(table, 'wb') as handle:
        handle.write(bytes(data))

    db = plyvel.DB(db_dir)
    result = db.diagnostic_scan()
    events = result.to_list()

    assert result.state == GAP
    assert result.status_code == 'corruption'
    gaps = [e for e in events if isinstance(e, Gap)]
    assert len(gaps) == 1

    entry_keys = [e.key for e in events if isinstance(e, Entry)]
    assert entry_keys == sorted(entry_keys)
    # The healthy prefix must not include any key past the gap boundary.
    assert all(key <= gaps[0].key for key in entry_keys)
    db.close()


def test_snapshot_scan_is_stable_under_concurrent_writes(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True)
    for i in range(2000):
        db.put(('base-%06d' % i).encode(), b'v')

    stop = threading.Event()
    errors = []

    def writer():
        import random
        rng = random.Random(0)
        counter = 0
        while not stop.is_set():
            counter += 1
            key = ('hot-%05d' % rng.randrange(500)).encode()
            try:
                if counter % 5 == 0:
                    db.delete(key)
                else:
                    db.put(key, b'x')
                if counter % 1000 == 0:
                    db.compact_range()
            except Exception as exc:  # pragma: no cover - diagnostic only
                errors.append(exc)
                return

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        snapshot = db.snapshot()
        result = scan_range(
            db, start=b'base-000000', stop=b'base-001000', snapshot=snapshot)
        events = result.to_list()
        snapshot.close()

        assert result.state in (END, GAP)
        keys = [e.key for e in events if isinstance(e, Entry)]
        assert keys == sorted(keys)
        assert all(b'base-000000' <= key < b'base-001000' for key in keys)
    finally:
        stop.set()
        thread.join()
    assert not errors


def test_multi_table_merge_matches_native_view(db_dir):
    db = plyvel.DB(
        db_dir, create_if_missing=True,
        write_buffer_size=64 * 1024, compression=None)
    for batch in range(6):
        for i in range(2000):
            key = ('key-%05d' % i).encode()
            if (i + batch) % 11 == 0:
                db.delete(key)
            else:
                db.put(key, ('batch-%d' % batch).encode())
        db.compact_range(
            start=('key-%05d' % (batch * 1000)).encode(),
            stop=('key-%05d' % (batch * 1000 + 999)).encode())

    truth = dict(db.iterator())
    result = db.diagnostic_scan()
    events = result.to_list()
    scanned = {e.key: e.value for e in events if isinstance(e, Entry)}
    assert scanned == truth
    assert [e.key for e in events] == sorted(e.key for e in events)
    db.close()


def test_memtable_records_are_included(db_dir):
    # Data only in the WAL (never flushed) must still be visible.
    db = plyvel.DB(db_dir, create_if_missing=True,
                   write_buffer_size=8 * 1024 * 1024)
    for i in range(20):
        db.put(('mem-%04d' % i).encode(), b'pending')
    db.delete(b'mem-0010')

    truth = dict(db.iterator())
    result = db.diagnostic_scan()
    scanned = {e.key: e.value for e in result.to_list() if isinstance(e, Entry)}
    assert scanned == truth
    assert b'mem-0010' not in scanned
    assert any(
        isinstance(e, Deleted) and e.key == b'mem-0010'
        for e in result.to_list())
    db.close()


def test_native_iterator_status_distinguishes_end_from_error(db_dir):
    # A healthy iterator that simply reaches its end reports an ok status.
    db = plyvel.DB(db_dir, create_if_missing=True)
    db.put(b'a', b'1')
    iterator = db.iterator()
    assert iterator.native_status() == ('ok', '')
    assert iterator.failed() is False
    iterator.check_status()  # must not raise on a healthy iterator
    list(iterator)
    assert iterator.native_status()[0] == 'ok'
    iterator.close()
    db.close()


def test_corruption_before_first_key_yields_empty_prefix_gap(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True, compression=None)
    for i in range(3000):
        db.put(('key-%06d' % i).encode(), ('v%06d' % i).encode())
    db.compact_range()
    db.close()

    table = sorted(glob.glob(os.path.join(db_dir, '*.ldb')))[0]
    data = bytearray(open(table, 'rb').read())
    offset, size = _data_block_handles(data)[0]
    for i in range(offset + 5, offset + size - 5):
        data[i] ^= 0xFF
    with open(table, 'wb') as handle:
        handle.write(bytes(data))

    db = plyvel.DB(db_dir)
    result = db.diagnostic_scan()
    events = result.to_list()
    assert result.state == GAP
    assert result.counts['entry'] == 0
    gaps = [e for e in events if isinstance(e, Gap)]
    assert len(gaps) == 1
    assert gaps[0].key is None
    db.close()
