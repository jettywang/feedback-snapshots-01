"""
An sqlite-based storage module.  Uses a sqlite as the on-disc storage of
persistent data.

SqliteStorage compares favourably with ShelfStorage/FileStorage2 for
performance, based on limited tests. The main downside is that it does not
provide point-in-timem recovery, easy backups and asynchronous replication.
"""

import os
import sqlite3
from datetime import datetime
import collections
from durus.error import ConflictError, WriteConflictError
from durus.logger import log, is_logging
from durus.serialize import pack_record, unpack_record, split_oids
from durus.storage import Storage
from durus.utils import int8_to_str, str_to_int8, as_bytes
import durus.connection


_DB_SCHEMA = '''\
BEGIN TRANSACTION;
CREATE TABLE objects (
    id integer primary key,
    data blob,
    refs blob
    );
CREATE TABLE oid_allocator (
    id integer primary key check (id = 0),
    next_oid integer not null
    );
INSERT INTO oid_allocator (id, next_oid) VALUES (0, 0);
CREATE TABLE oid_reserved (
    id integer primary key
    );
COMMIT;
'''

# WAL lets commits survive in the write-ahead log until a later checkpoint,
# and gives independent readers/writers better concurrency.  The oid
# allocator below is the source of truth for identity, so it must be
# durable: synchronous=FULL fsyncs each allocator/commit transaction.
_PRAGMAS = '''\
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
'''


class SqliteStorage(Storage):
    """
    Provides a Sqlite storage backend for Durus.

    Object identity is made durable by an `oid_allocator` row that is
    advanced, in its own committed SQLite transaction, before an OID is
    handed out.  Because the watermark is part of the same database (and
    therefore of the same WAL/journal), a restart or crash recovery can
    never re-issue an OID that was already handed to a client, even if
    that client never committed it.  A commit that would write a freshly
    allocated OID over a different committed object is refused rather
    than allowed to produce a "same number, different object" record.

    Instance attributes:
      _conn: Sqlite connection
      _last_oid : int
        Next OID the allocator will hand out (for introspection).
      pending_records : [ (oid:str, record:str) ]
        Object records are accumulated here during a commit.
      allocated_oids : set([oid:str])
        OIDs handed out by new_oid() and not yet committed by this
        process.  Used to detect an allocation that collides with an
        already committed object.
      pack_extra : [oid:str] | None
        oids of objects that have been committed after the pack began.  It is
        None if a pack is not in progress.
      invalid : set([oid:str])
        set of oids removed by packs since the last call to sync().
    """

    _PACK_INCREMENT = 100 # number of records to pack before yielding

    def __init__(self, filename, readonly=False, repair=False):
        if readonly:
            raise NotImplementedError
        self.filename = filename
        self.pending_records = []      # [(oid, record)]
        self.allocated_oids = set()    # oids reserved but not yet committed
        self.pack_extra = None
        self.invalid = set()
        if not os.path.exists(filename):
            self._init()
        else:
            self._conn = self._connect(filename)
            self._conn.executescript(_PRAGMAS)  # recovers any WAL overlay
            self._ensure_schema_additions()
            self._last_oid = self._reserve_oid_watermark()

    def _connect(self, filename):
        conn = sqlite3.connect(filename)
        conn.isolation_level = None  # we issue BEGIN/COMMIT explicitly
        conn.text_factory = bytes
        return conn

    def _init(self):
        self._conn = self._connect(self.filename)
        self._conn.executescript(_PRAGMAS)
        c = self._conn.cursor()
        c.executescript(_DB_SCHEMA)
        self._last_oid = self._reserve_oid_watermark()

    def _ensure_schema_additions(self):
        """Create allocator bookkeeping if an older file lacks it.

        Idempotent, so opening a database left by an older version always
        succeeds and immediately gains durable OID allocation.  The common
        case (both tables already present) needs no write lock at all.
        """
        c = self._conn.cursor()
        c.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                  "AND name IN ('oid_allocator', 'oid_reserved')")
        if len(c.fetchall()) == 2:
            return
        self._conn.execute('BEGIN IMMEDIATE')
        try:
            c.execute('CREATE TABLE IF NOT EXISTS oid_allocator ('
                      'id integer primary key check (id = 0), '
                      'next_oid integer not null)')
            c.execute('INSERT OR IGNORE INTO oid_allocator (id, next_oid) '
                      'VALUES (0, 0)')
            c.execute('CREATE TABLE IF NOT EXISTS oid_reserved ('
                      'id integer primary key)')
            self._conn.execute('COMMIT')
        except:
            self._conn.execute('ROLLBACK')
            raise

    def get_filename(self):
        """() -> str
        Returns the full path name of the file that contains the data.
        """
        return self.filename

    def _get_last_oid(self):
        """() -> int
        Return the highest OID in the database as integer, or -1 if empty.
        """
        c = self._conn.cursor()
        c.execute('SELECT max(id) FROM objects')
        v = c.fetchone()
        if v is None or v[0] is None:
            return -1
        return v[0]

    def _read_watermark(self):
        """() -> int
        Return the allocator's next-unused OID.
        """
        c = self._conn.cursor()
        c.execute('SELECT next_oid FROM oid_allocator WHERE id = 0')
        return int(c.fetchone()[0])

    def _reserve_oid_watermark(self):
        """() -> int
        Raise the allocator watermark above every stored OID, if needed.

        This is the recovery step.  It runs on every open, so regardless of
        whether a committed transaction is still only in the WAL, the next
        OID handed out is at least max(stored ids) + 1 and at least the
        durable `next_oid` value.  Allocation is therefore monotonic across
        reopens and independent of reconnect order.  When the allocator is
        already ahead (the normal case) no write lock is taken.
        """
        watermark = self._read_watermark()
        needed = self._get_last_oid() + 1
        if watermark < needed:
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                # max() keeps a concurrent allocation from being undone.
                self._conn.execute(
                    'UPDATE oid_allocator SET next_oid = max(next_oid, ?) '
                    'WHERE id = 0', (needed,))
                self._conn.execute('COMMIT')
            except:
                self._conn.execute('ROLLBACK')
                raise
            watermark = max(watermark, needed)
        return watermark

    def load(self, oid):
        """(str) -> str
        Return object record identified by 'oid'.
        """
        c = self._conn.cursor()
        c.execute('SELECT id, data, refs FROM objects WHERE id = ?',
                (str_to_int8(oid),))
        v = c.fetchone()
        if v is None:
            raise KeyError(oid)
        return pack_record(int8_to_str(v[0]), v[1], v[2])

    def begin(self):
        del self.pending_records[:]

    def store(self, oid, record):
        """(str, str)"""
        self.pending_records.append((oid, record))

    def _reserved_ids(self, ids):
        """(ids:[int]) -> set([int])
        Return the subset of `ids` that were handed out by new_oid().
        Must be called while a write transaction is open.
        """
        result = set()
        c = self._conn.cursor()
        for start in range(0, len(ids), 400):
            chunk = ids[start:start + 400]
            placeholders = ','.join(['?'] * len(chunk))
            c.execute('SELECT id FROM oid_reserved WHERE id IN (%s)'
                      % placeholders, chunk)
            result.update(row[0] for row in c.fetchall())
        return result

    def _existing_ids(self, ids):
        """(ids:[int]) -> set([int])
        Return the subset of `ids` that already have a committed record.
        Must be called while a write transaction is open.
        """
        result = set()
        c = self._conn.cursor()
        # Stay well below sqlite's variable limit.
        for start in range(0, len(ids), 400):
            chunk = ids[start:start + 400]
            placeholders = ','.join(['?'] * len(chunk))
            c.execute('SELECT id FROM objects WHERE id IN (%s)'
                      % placeholders, chunk)
            result.update(row[0] for row in c.fetchall())
        return result

    def _validate_commit(self, oid_records, allow_adopt):
        """([(oid:str, record:str)], bool) -> [(int, bytes, bytes, oid:str)]
        Check every record's identity before anything is written.

        An OID is acceptable when it is not being used as a fresh
        allocation over some other object, and either
          * it already has a committed record (an ordinary update of that
            object), or
          * it has no committed record but was issued by new_oid(), in
            this process or a previous one (a retry of a pending object,
            with a durable reservation row to prove it).
        A fresh allocation whose OID now already exists, or an OID that
        was never issued by any process, means identity would be invented
        or stolen; both are rejected instead of writing a "same number,
        different object" record.
        """
        prepared = []
        for oid, record in oid_records:
            record_oid, data, refdata = unpack_record(record)
            if record_oid != oid:
                raise ConflictError([oid])
            prepared.append(
                (str_to_int8(oid), as_bytes(data), as_bytes(refdata), oid))
        ids = [item[0] for item in prepared]
        existing = self._existing_ids(ids)
        reserved = self._reserved_ids(ids)
        conflicts = []
        for id_int, data, refdata, oid in prepared:
            is_fresh = oid in self.allocated_oids
            if is_fresh:
                # Writing a new object: its identity may not already be
                # in use by someone else.
                if id_int in existing:
                    conflicts.append(oid)
            elif not (allow_adopt or id_int in existing
                      or id_int in reserved):
                # Not a new object, so it claims to be an update.  It must
                # either already exist or have been issued by new_oid() in
                # some process (a retry of a pending allocation after a
                # crash).  Otherwise the identity was simply invented.
                conflicts.append(oid)
        if conflicts:
            raise WriteConflictError(conflicts)
        return prepared

    def _store_records(self, oid_records, allow_adopt=False):
        prepared = list(oid_records)
        if not prepared and not allow_adopt:
            return
        self._conn.execute('BEGIN IMMEDIATE')
        try:
            # Check identities under the write lock so a concurrent writer
            # cannot insert between the check and the write.
            rows = self._validate_commit(prepared, allow_adopt)
            c = self._conn.cursor()
            c.executemany('INSERT OR REPLACE INTO objects (id, data, refs)'
                          ' VALUES (?, ?, ?)',
                          [(id_int, data, refdata)
                           for id_int, data, refdata, oid in rows])
            if rows:
                # Once stored, the objects are traceable from the database
                # and their "issued but pending" reservation is retired in
                # the same atomic transaction.
                c.executemany('DELETE FROM oid_reserved WHERE id = ?',
                              [(row[0],) for row in rows])
            self._conn.execute('COMMIT')
        except:
            self._conn.execute('ROLLBACK')
            raise
        for id_int, data, refdata, oid in rows:
            self.allocated_oids.discard(oid)
            if self.pack_extra is not None:
                # ensure object and refs are marked alive and not removed
                self.pack_extra.append(oid)
        if allow_adopt:
            # Imported ids become the new floor for future allocations.
            self._last_oid = self._reserve_oid_watermark()

    def end(self, handle_invalidations=None):
        try:
            self._store_records(self.pending_records)
        finally:
            # Never leave records of a refused transaction queued: a later
            # commit must not flush them under a different identity check.
            self.begin()
        if is_logging(20):
            log(20, "Transaction at [%s]" % datetime.now())

    def sync(self):
        """() -> [str]
        """
        result = list(self.invalid)
        self.invalid.clear()
        return result

    def _list_all_oids(self):
        c = self._conn.cursor()
        c.execute('SELECT id FROM objects ORDER BY id')
        for oid, in c.fetchall():
            yield int8_to_str(oid)

    def _gen_records(self):
        c = self._conn.cursor()
        c.execute('SELECT id, data, refs FROM objects ORDER BY id')
        for oid, data, refs in c.fetchall():
            yield int8_to_str(oid), pack_record(int8_to_str(oid), data, refs)

    def gen_oid_record(self, start_oid=None, **other):
        if start_oid is None:
            for item in self._gen_records():
                yield item
        else:
            todo = [start_oid]
            seen = set() # This eventually contains them all.
            while todo:
                oid = todo.pop()
                if oid in seen:
                    continue
                seen.add(oid)
                record = self.load(oid)
                record_oid, data, refdata = unpack_record(record)
                assert oid == record_oid
                todo.extend(split_oids(refdata))
                yield oid, record

    def new_oid(self):
        """() -> oid:str
        Hand out an OID that has never been used, and record the hand-out
        durably before returning.  This is what makes identity survive a
        crash even though the client may not commit for a while: after a
        reopen, an OID below the watermark that has a reservation row is
        recognisably "issued, still pending", so its retry is accepted as
        a new traceable object.
        """
        self._conn.execute('BEGIN IMMEDIATE')
        try:
            c = self._conn.cursor()
            # Never hand out a number that is already stored, even if an
            # external writer added rows since this storage was opened.
            c.execute('UPDATE oid_allocator SET next_oid = max(next_oid, ?) '
                      'WHERE id = 0', (self._get_last_oid() + 1,))
            c.execute('SELECT next_oid FROM oid_allocator WHERE id = 0')
            oid_int = int(c.fetchone()[0])
            c.execute('UPDATE oid_allocator SET next_oid = ? WHERE id = 0',
                      (oid_int + 1,))
            c.execute('INSERT OR IGNORE INTO oid_reserved (id) VALUES (?)',
                      (oid_int,))
            self._conn.execute('COMMIT')
        except:
            self._conn.execute('ROLLBACK')
            raise
        oid = int8_to_str(oid_int)
        self._last_oid = oid_int + 1
        self.allocated_oids.add(oid)
        return oid

    def is_temporary(self):
        return False

    def is_readonly(self):
        return False

    def _get_refs(self, oid):
        c = self._conn.cursor()
        c.execute('SELECT refs FROM objects WHERE id = ?',
                (str_to_int8(oid),))
        v = c.fetchone()
        if v is None:
            raise KeyError(oid)
        return split_oids(v[0])

    def _delete(self, oids):
        def gen_ids():
            for oid in oids:
                yield (str_to_int8(oid),)
        self._conn.execute('BEGIN IMMEDIATE')
        try:
            c = self._conn.cursor()
            c.executemany('DELETE FROM objects WHERE id = ?', gen_ids())
            self._conn.execute('COMMIT')
        except:
            self._conn.execute('ROLLBACK')
            raise


    def get_packer(self):
        if (self.pending_records or
            self.pack_extra is not None or
            self.is_temporary() or
            self.is_readonly()):
            return [x for x in []] # Don't pack.
        self.pack_extra = []
        alive = set() # will contain OIDs of all reachable from root
        def packer():
            yield "started %s" % datetime.now()
            n = 0
            # find all reachable objects.  Note that when we yield, new
            # commits may happen and pack_extra will contain new or modified
            # OIDs.
            pack_todo = collections.deque([durus.connection.ROOT_OID])
            while pack_todo or self.pack_extra:
                if self.pack_extra:
                    oid = self.pack_extra.pop()
                    # note we don't check 'alive' because it could be an
                    # object that got updated since the pack began and in
                    # that case we have to write the new record to the pack
                    # file
                else:
                    oid = pack_todo.popleft()
                    if oid in alive:
                        continue
                alive.add(oid)
                pack_todo.extend(self._get_refs(oid))
                n += 1
                if n % self._PACK_INCREMENT == 0:
                    yield None # allow server to do other work
            # identified all reachable objects, find dead ones
            # note we cannot yield while iterating over all OIDs because
            # new ones could get created
            dead = set()
            for oid in self._list_all_oids():
                if oid not in alive:
                    dead.add(oid)
            self.pack_extra = None
            # safe to yield now, we have finished identifying dead objects
            yield None
            self._delete(dead)
            yield "finished %s, %d live objects, %d removed" % (
                    datetime.now(), len(alive), len(dead))
        return packer()

    def pack(self):
        for iteration in self.get_packer():
            pass

    def close(self):
        self._conn.close()

    def __str__(self):
        return '%s(%r)' % (self.__class__.__name__, self.get_filename())

    def create_from_records(self, oid_records):
        assert self._get_last_oid() < 0, 'db not empty'
        self._store_records(list(oid_records), allow_adopt=True)
