"""Regression tests for durable OID identity in SqliteStorage.

The storage used to allocate OIDs from a process-local counter seeded by
``max(id)``.  Two clients, or a client whose allocation crossed a crash,
could therefore be handed the same OID, and ``INSERT OR REPLACE`` would
silently overwrite a committed object with a different one.
"""

import sqlite3
import time

import pytest

from durus.connection import Connection, ROOT_OID
from durus.error import WriteConflictError
from durus.persistent_dict import PersistentDict
from durus.serialize import pack_record, split_oids, unpack_record
from durus.sqlite_storage import SqliteStorage
from durus.utils import int8_to_str, str_to_int8


def _tmp_db(tmp_path):
    return str(tmp_path / 'objects.sqlite')


def _rows(storage):
    """Return [(id:int, refs:[oid:str])] and the allocator state."""
    c = storage._conn.cursor()
    c.execute('SELECT id, refs FROM objects ORDER BY id')
    rows = [(int(row[0]), split_oids(row[1])) for row in c.fetchall()]
    c.execute('SELECT next_oid FROM oid_allocator')
    watermark = int(c.fetchone()[0])
    c.execute('SELECT id FROM oid_reserved')
    reserved = sorted(int(row[0]) for row in c.fetchall())
    return rows, watermark, reserved


def test_two_storages_never_share_a_new_oid(tmp_path):
    path = _tmp_db(tmp_path)
    a = SqliteStorage(path)
    assert a.new_oid() == ROOT_OID
    a.begin()
    a.store(ROOT_OID, pack_record(ROOT_OID, b'root', a.new_oid()))
    a.end()
    first = a.new_oid()
    a.begin()
    a.store(first, pack_record(first, b'first', b''))
    a.end()

    # A second process opens after A committed.
    b = SqliteStorage(path)
    assert str_to_int8(b.new_oid()) > str_to_int8(first)
    a.close()
    b.close()


def test_committed_root_refs_survive_reopen_with_a_pending_wal(tmp_path):
    path = _tmp_db(tmp_path)
    a = SqliteStorage(path)
    conn = Connection(a)
    root = conn.get_root()
    root['a'] = PersistentDict()
    root['b'] = PersistentDict()
    conn.commit()
    a_oid = root['a']._p_oid
    b_oid = root['b']._p_oid

    # B issues allocations but dies before committing them.
    b = SqliteStorage(path)
    x_oid, y_oid = b.new_oid(), b.new_oid()
    b.begin()
    b.store(x_oid, pack_record(x_oid, b'Bx', b''))
    b.store(y_oid, pack_record(y_oid, b'By', b''))
    b._conn.close()           # simulate an abrupt exit

    # Hold a reader open so the committed transaction is not checkpointed;
    # the data must still come back from the WAL on reopen.
    keeper = sqlite3.connect(path)
    keeper.execute('BEGIN')
    keeper.execute('SELECT count(*) FROM objects').fetchone()

    started = time.time()
    c = SqliteStorage(path)
    elapsed = time.time() - started
    assert elapsed < 2.0

    root_record = c.load(ROOT_OID)
    _, _, refs = unpack_record(root_record)
    assert set(split_oids(refs)) == {a_oid, b_oid}
    _, _, reserved = _rows(c)
    assert sorted(reserved) == sorted([str_to_int8(x_oid),
                                       str_to_int8(y_oid)])
    # Retrying B's pending ids makes them traceable objects, and fresh
    # ids stay above everything handed out.
    c.begin()
    c.store(x_oid, pack_record(x_oid, b'retry-x', b''))
    c.store(y_oid, pack_record(y_oid, b'retry-y', b''))
    c.end()
    assert c.load(x_oid) and c.load(y_oid)
    fresh = c.new_oid()
    assert str_to_int8(fresh) > max(str_to_int8(x_oid), str_to_int8(y_oid))
    keeper.rollback()
    keeper.close()
    a.close()
    c.close()


def test_reopen_order_does_not_change_identity(tmp_path):
    path = _tmp_db(tmp_path)
    setup = SqliteStorage(path)
    setup.new_oid()  # root
    setup.begin()
    setup.store(ROOT_OID, pack_record(ROOT_OID, b'root', b''))
    setup.end()
    setup.close()

    observed = []
    for _ in range(3):
        s = SqliteStorage(path)
        observed.append(str_to_int8(s.new_oid()))
        s.close()
    # Each reopen advances monotonically, regardless of who reconnects.
    assert observed[0] > 0
    assert observed[1] > observed[0]
    assert observed[2] > observed[1]


def test_unissued_oid_is_refused(tmp_path):
    path = _tmp_db(tmp_path)
    s = SqliteStorage(path)
    s.new_oid()
    s.begin()
    s.store(ROOT_OID, pack_record(ROOT_OID, b'root', b''))
    s.end()
    bogus = int8_to_str(9)
    s.begin()
    s.store(bogus, pack_record(bogus, b'never issued', b''))
    with pytest.raises(WriteConflictError):
        s.end()
    # Nothing was written under that identity.
    with pytest.raises(KeyError):
        s.load(bogus)
    s.close()


def test_fresh_allocation_cannot_overwrite_committed_object(tmp_path):
    path = _tmp_db(tmp_path)
    a = SqliteStorage(path)
    pending = a.new_oid()   # issued to A, not committed
    # Another writer commits that same identity first.
    b = SqliteStorage(path)
    b.begin()
    b.store(pending, pack_record(pending, b'from-B', b''))
    b.end()
    # A's stale write must be refused, leaving B's object intact.
    a.begin()
    a.store(pending, pack_record(pending, b'from-A', b''))
    with pytest.raises(WriteConflictError):
        a.end()
    _, data, _ = unpack_record(b.load(pending))
    assert data.startswith(b'from-B')
    a.close()
    b.close()


def test_legacy_database_gains_durable_allocator(tmp_path):
    path = _tmp_db(tmp_path)
    raw = sqlite3.connect(path)
    raw.execute('CREATE TABLE objects '
                '(id integer primary key, data blob, refs blob)')
    for i in range(4):
        raw.execute('INSERT INTO objects VALUES (?, ?, ?)',
                    (i, b'legacy-%d' % i, b''))
    raw.commit()
    raw.close()

    s = SqliteStorage(path)
    assert s._last_oid == 4
    oid = s.new_oid()
    assert str_to_int8(oid) == 4
    s.close()
