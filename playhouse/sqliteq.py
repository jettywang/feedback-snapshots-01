import hashlib
import json
import logging
import os
import sqlite3
import time
import weakref
from threading import local as thread_local
from threading import Event
from threading import Lock
from threading import RLock
from threading import Thread
try:
    from Queue import Queue
except ImportError:
    from queue import Queue

try:
    import gevent
    from gevent import Greenlet as GThread
    from gevent.event import Event as GEvent
    from gevent.local import local as greenlet_local
    from gevent.queue import Queue as GQueue
except ImportError:
    GThread = GQueue = GEvent = None

from peewee import __deprecated__
from playhouse.sqlite_ext import SqliteExtDatabase


logger = logging.getLogger('peewee.sqliteq')


class ResultTimeout(Exception):
    pass

class WriterPaused(Exception):
    pass

class ShutdownException(Exception):
    pass


class AsyncCursor(object):
    __slots__ = ('sql', 'params', 'timeout',
                 '_event', '_cursor', '_exc', '_idx', '_rows', '_ready')

    def __init__(self, event, sql, params, timeout):
        self._event = event
        self.sql = sql
        self.params = params
        self.timeout = timeout
        self._cursor = self._exc = self._idx = self._rows = None
        self._ready = False

    def set_result(self, cursor, exc=None):
        self._cursor = cursor
        self._exc = exc
        self._idx = 0
        self._rows = cursor.fetchall() if exc is None else []
        self._event.set()
        return self

    def _wait(self, timeout=None):
        timeout = timeout if timeout is not None else self.timeout
        if not self._event.wait(timeout=timeout) and timeout:
            raise ResultTimeout('results not ready, timed out.')
        if self._exc is not None:
            raise self._exc
        self._ready = True

    def __iter__(self):
        if not self._ready:
            self._wait()
        if self._exc is not None:
            raise self._exc
        return self

    def next(self):
        if not self._ready:
            self._wait()
        try:
            obj = self._rows[self._idx]
        except IndexError:
            raise StopIteration
        else:
            self._idx += 1
            return obj
    __next__ = next

    @property
    def lastrowid(self):
        if not self._ready:
            self._wait()
        return self._cursor.lastrowid

    @property
    def rowcount(self):
        if not self._ready:
            self._wait()
        return self._cursor.rowcount

    @property
    def description(self):
        return self._cursor.description

    def close(self):
        self._cursor.close()

    def fetchall(self):
        return list(self)  # Iterating implies waiting until populated.

    def fetchone(self):
        if not self._ready:
            self._wait()
        try:
            return next(self)
        except StopIteration:
            return None

SHUTDOWN = StopIteration
QUERY = object()
PAUSE = object()
UNPAUSE = object()


class Writer(object):
    __slots__ = ('database', 'queue')

    def __init__(self, database, queue):
        self.database = database
        self.queue = queue

    def run(self):
        conn = self.database.connection()
        try:
            while True:
                try:
                    if conn is None:  # Paused.
                        if self.wait_unpause():
                            conn = self.database.connection()
                    else:
                        conn = self.loop(conn)
                except ShutdownException:
                    logger.info('writer received shutdown request, exiting.')
                    return
        finally:
            if conn is not None:
                self.database._close(conn)
                self.database._state.reset()

    def wait_unpause(self):
        op, obj = self.queue.get()
        if op is UNPAUSE:
            logger.info('writer unpaused - reconnecting to database.')
            obj.set()
            return True
        elif op is SHUTDOWN:
            raise ShutdownException()
        elif op is PAUSE:
            logger.error('writer received pause, but is already paused.')
            obj.set()
        else:
            obj.set_result(None, WriterPaused())
            logger.warning('writer paused, not handling %s', obj)

    def loop(self, conn):
        op, obj = self.queue.get()
        if op is QUERY:
            self.execute(obj)
        elif op is PAUSE:
            logger.info('writer paused - closing database connection.')
            self.database._close(conn)
            self.database._state.reset()
            obj.set()
            return
        elif op is UNPAUSE:
            logger.error('writer received unpause, but is already running.')
            obj.set()
        elif op is SHUTDOWN:
            raise ShutdownException()
        else:
            logger.error('writer received unsupported object: %s', obj)
        return conn

    def execute(self, obj):
        logger.debug('received query %s', obj.sql)
        try:
            cursor = self.database._execute(obj.sql, obj.params)
        except Exception as execute_err:
            cursor = None
            exc = execute_err  # python3 is so fucking lame.
        else:
            exc = None
        return obj.set_result(cursor, exc)


class SqliteQueueDatabase(SqliteExtDatabase):
    WAL_MODE_ERROR_MESSAGE = ('SQLite must be configured to use the WAL '
                              'journal mode when using this feature. WAL mode '
                              'allows one or more readers to continue reading '
                              'while another connection writes to the '
                              'database.')

    def __init__(self, database, use_gevent=False, autostart=True,
                 queue_max_size=None, results_timeout=None, *args, **kwargs):
        kwargs['check_same_thread'] = False

        # Lock around starting and stopping write thread operations.
        self._qlock = Lock()

        # Ensure that journal_mode is WAL. This value is passed to the parent
        # class constructor below.
        pragmas = self._validate_journal_mode(kwargs.pop('pragmas', None))

        # Reference to execute_sql on the parent class. Since we've overridden
        # execute_sql(), this is just a handy way to reference the real
        # implementation.
        Parent = super(SqliteQueueDatabase, self)
        self._execute = Parent.execute_sql

        # Call the parent class constructor with our modified pragmas.
        Parent.__init__(database, pragmas=pragmas, *args, **kwargs)

        self._autostart = autostart
        self._results_timeout = results_timeout
        self._is_stopped = True

        # Get different objects depending on the threading implementation.
        self._thread_helper = self.get_thread_impl(use_gevent)(queue_max_size)

        # Create the writer thread, optionally starting it.
        self._create_write_queue()
        if self._autostart:
            self.start()

    def get_thread_impl(self, use_gevent):
        return GreenletHelper if use_gevent else ThreadHelper

    def _validate_journal_mode(self, pragmas=None):
        if not pragmas:
            return {'journal_mode': 'wal'}

        if not isinstance(pragmas, dict):
            pragmas = dict((k.lower(), v) for (k, v) in pragmas)
        if pragmas.get('journal_mode', 'wal').lower() != 'wal':
            raise ValueError(self.WAL_MODE_ERROR_MESSAGE)

        pragmas['journal_mode'] = 'wal'
        return pragmas

    def _create_write_queue(self):
        self._write_queue = self._thread_helper.queue()

    def queue_size(self):
        return self._write_queue.qsize()

    def execute_sql(self, sql, params=None, commit=None, timeout=None):
        if commit is not None:
            __deprecated__('"commit" has been deprecated and is a no-op.')
        if sql.lower().startswith('select'):
            return self._execute(sql, params)

        cursor = AsyncCursor(
            event=self._thread_helper.event(),
            sql=sql,
            params=params,
            timeout=self._results_timeout if timeout is None else timeout)
        self._write_queue.put((QUERY, cursor))
        return cursor

    def start(self):
        with self._qlock:
            if not self._is_stopped:
                return False
            def run():
                writer = Writer(self, self._write_queue)
                writer.run()

            self._writer = self._thread_helper.thread(run)
            self._writer.start()
            self._is_stopped = False
            return True

    def stop(self):
        logger.debug('environment stop requested.')
        with self._qlock:
            if self._is_stopped:
                return False

            self._write_queue.put((SHUTDOWN, None))
            self._writer.join()

            # Empty queue of any remaining tasks.
            while not self._write_queue.empty():
                op, obj = self._write_queue.get()
                if op == PAUSE or op == UNPAUSE:
                    obj.set()
                elif op == QUERY:
                    obj.set_result(None, ShutdownException())

            self._is_stopped = True
            return True

    def is_stopped(self):
        with self._qlock:
            return self._is_stopped

    def pause(self):
        with self._qlock:
            if self._is_stopped:
                return False

            evt = self._thread_helper.event()
            self._write_queue.put((PAUSE, evt))

        evt.wait()

    def unpause(self):
        with self._qlock:
            if self._is_stopped:
                return False

            evt = self._thread_helper.event()
            self._write_queue.put((UNPAUSE, evt))

        evt.wait()

    def __unsupported__(self, *args, **kwargs):
        raise ValueError('This method is not supported by %r.' % type(self))
    atomic = transaction = savepoint = __unsupported__


class ThreadHelper(object):
    __slots__ = ('queue_max_size',)

    def __init__(self, queue_max_size=None):
        self.queue_max_size = queue_max_size

    def event(self): return Event()

    def queue(self, max_size=None):
        max_size = max_size if max_size is not None else self.queue_max_size
        return Queue(maxsize=max_size or 0)

    def thread(self, fn, *args, **kwargs):
        thread = Thread(target=fn, args=args, kwargs=kwargs)
        thread.daemon = True
        return thread


class GreenletHelper(ThreadHelper):
    __slots__ = ()

    def event(self): return GEvent()

    def queue(self, max_size=None):
        max_size = max_size if max_size is not None else self.queue_max_size
        return GQueue(maxsize=max_size or 0)

    def thread(self, fn, *args, **kwargs):
        def wrap(*a, **k):
            gevent.sleep()
            return fn(*a, **k)
        return GThread(wrap, *args, **kwargs)


# ---------------------------------------------------------------------------
# Durable write-confirmation queue
#
# The stock queue attaches its result event to the moment the writer thread
# finishes ``cursor.execute``.  A caller that hits ``results_timeout`` gets a
# ``ResultTimeout`` even though the task is still queued or executing, and
# the in-memory queue/receipts vanish with the process.  The layer below adds
# a durable receipt journal in the same WAL database so that every write can
# be reconciled after a crash:
#
#   * each submission carries a client idempotency key (``request_id``) and is
#     assigned a monotonic durable sequence (``seq``) when its intent is
#     committed; the receipt number therefore names the exact journal row;
#   * the writer commits a ``pending`` intent first, then applies the
#     idempotent mutation and marks the receipt ``confirmed`` in one atomic
#     transaction.  A kill between the two leaves a resolvable ``pending``
#     row; a kill before the intent commit leaves nothing durable;
#   * ``recover_database`` re-drives ``pending`` rows with the stored
#     descriptor (idempotent by ``request_id``) and ``classify_writes``
#     reconciles a client manifest into confirmed / pending / never executed
#     / failed / mismatch buckets with per-record evidence;
#   * repeated submissions of the same ``request_id`` reuse the live receipt
#     or adopt the durable journal row, so retries never add a second effect.
# ---------------------------------------------------------------------------

WQ_PENDING = 'pending'
WQ_CONFIRMED = 'confirmed'
WQ_FAILED = 'failed'
WQ_NEVER_EXECUTED = 'never_executed'
WQ_MISMATCH = 'mismatch'

DEFAULT_JOURNAL_TABLE = 'wq_receipts'
DEFAULT_ITEMS_TABLE = 'wq_items'

# Process-wide accounting for recovery connections, used by the connection
# leak check in the evidence runner and tests.
RECOVER_CONNECTION_STATE = {'active': 0, 'opened_total': 0, 'closed_total': 0}


def quote_identifier(name):
    return '"' + str(name).replace('"', '""') + '"'


def record_checksum(request_id, stream, ordinal, key, value):
    """Stable content fingerprint used to prove a visible row is the write."""
    material = '%s\x1f%s\x1f%s\x1f%s\x1f%s' % (
        request_id, stream, ordinal, key, value)
    return hashlib.sha256(material.encode('utf-8')).hexdigest()


def journal_schema_statements(journal_table=DEFAULT_JOURNAL_TABLE,
                               items_table=DEFAULT_ITEMS_TABLE):
    jt = quote_identifier(journal_table)
    it = quote_identifier(items_table)
    return [
        '''CREATE TABLE IF NOT EXISTS %s (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    stream TEXT NOT NULL,
    ord INTEGER,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT '%s',
    attempts INTEGER NOT NULL DEFAULT 0,
    result TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    accepted_at REAL,
    confirmed_at REAL,
    updated_at REAL,
    item_key TEXT,
    value TEXT,
    checksum TEXT
)''' % (jt, WQ_PENDING),
        '''CREATE TABLE IF NOT EXISTS %s (
    request_id TEXT PRIMARY KEY,
    stream TEXT NOT NULL,
    ord INTEGER NOT NULL,
    item_key TEXT NOT NULL UNIQUE,
    value TEXT NOT NULL,
    checksum TEXT NOT NULL,
    updated_at REAL NOT NULL
)''' % it,
    ]


def ensure_durable_schema(conn, journal_table=DEFAULT_JOURNAL_TABLE,
                          items_table=DEFAULT_ITEMS_TABLE):
    """Create the durable schema and add columns missing from older files."""
    for statement in journal_schema_statements(journal_table, items_table):
        conn.execute(statement)
    expected = {
        journal_table: ('updated_at', 'item_key', 'value', 'checksum'),
    }
    for table, columns in expected.items():
        quoted = quote_identifier(table)
        try:
            existing = {row[1] for row in conn.execute(
                'PRAGMA table_info(%s)' % quoted).fetchall()}
        except sqlite3.OperationalError:
            continue
        for column in columns:
            if column not in existing:
                column_type = 'REAL' if column == 'updated_at' else 'TEXT'
                conn.execute('ALTER TABLE %s ADD COLUMN %s %s'
                             % (quoted, column, column_type))


def apply_operation(conn, op, journal_table=DEFAULT_JOURNAL_TABLE,
                     items_table=DEFAULT_ITEMS_TABLE, request_id=None,
                     stream=None, ordinal=None):
    """Apply one stored write descriptor.

    ``kv_put`` is the built-in idempotent short-write operation: the row is
    keyed by ``request_id`` (with a unique ``item_key``) and uses an upsert,
    so re-driving the same descriptor after a crash or retry leaves exactly
    one visible row.  ``sql`` descriptors are executed verbatim and are only
    safe to replay when the supplied statement is itself idempotent.
    """
    if not isinstance(op, dict):
        raise ValueError('write descriptor must be a dict, got %r' % type(op))
    kind = op.get('kind', 'kv_put')
    if kind == 'kv_put':
        rid = request_id if request_id is not None else op.get('request_id')
        st = stream if stream is not None else op.get('stream')
        od = ordinal if ordinal is not None else op.get('ord', op.get('ordinal'))
        key = op['key']
        value = op['value']
        checksum = op.get('checksum') or record_checksum(
            rid, st, od, key, value)
        updated_at = op.get('updated_at') or time.time()
        conn.execute(
            'INSERT INTO %s (request_id, stream, ord, item_key, value, '
            'checksum, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) '
            'ON CONFLICT(request_id) DO UPDATE SET '
            'stream=excluded.stream, ord=excluded.ord, '
            'item_key=excluded.item_key, value=excluded.value, '
            'checksum=excluded.checksum, updated_at=excluded.updated_at'
            % quote_identifier(items_table),
            (rid, st, od, key, str(value), checksum, updated_at))
        return {'request_id': rid, 'key': key, 'checksum': checksum}
    if kind == 'sql':
        conn.execute(op['sql'], op.get('params') or ())
        return {'sql': op['sql']}
    raise ValueError('unsupported durable write kind: %r' % (kind,))


def operation_result(conn, op, items_table=DEFAULT_ITEMS_TABLE, request_id=None):
    if op.get('kind', 'kv_put') != 'kv_put':
        return {}
    row = conn.execute(
        'SELECT value, checksum FROM %s WHERE request_id=?'
        % quote_identifier(items_table), (request_id,)).fetchone()
    if row is None:
        return {'request_id': request_id, 'visible': False}
    return {'request_id': request_id, 'visible': True,
            'value': row[0], 'checksum': row[1]}


def _connect_recovery(path, busy_timeout):
    RECOVER_CONNECTION_STATE['active'] += 1
    RECOVER_CONNECTION_STATE['opened_total'] += 1
    conn = sqlite3.connect(path, timeout=max(busy_timeout, 1) / 1000.0,
                           isolation_level=None)
    try:
        conn.execute('PRAGMA busy_timeout=%d' % busy_timeout)
    except Exception:
        conn.close()
        RECOVER_CONNECTION_STATE['active'] -= 1
        RECOVER_CONNECTION_STATE['closed_total'] += 1
        raise
    return conn


def _close_recovery(conn):
    try:
        conn.close()
    finally:
        RECOVER_CONNECTION_STATE['active'] -= 1
        RECOVER_CONNECTION_STATE['closed_total'] += 1


def recover_database(path, journal_table=DEFAULT_JOURNAL_TABLE,
                     items_table=DEFAULT_ITEMS_TABLE, replay_pending=True,
                     checkpoint=True, integrity_check=True,
                     busy_timeout=10000):
    """Reopen a queue database and resolve every durable pending receipt.

    Opening the SQLite file performs WAL recovery (torn/unknown frames are
    truncated by SQLite).  Each ``pending`` journal row is then re-driven
    atomically with its stored descriptor and marked ``confirmed`` under the
    same ``seq``.  Returns a machine-readable recovery report.
    """
    started = time.perf_counter()
    report = {
        'path': os.path.abspath(str(path)),
        'replay_pending': replay_pending,
        'pending_before': 0,
        'pending_after': 0,
        'replayed': [],
        'failed': [],
        'unreplayed': [],
        'journal_counts_before': {},
        'journal_counts_after': {},
        'checkpoint': None,
        'integrity_check': None,
        'elapsed_seconds': None,
    }
    jt = quote_identifier(journal_table)
    conn = _connect_recovery(path, busy_timeout)
    try:
        ensure_durable_schema(conn, journal_table, items_table)

        counts = dict(conn.execute(
            'SELECT state, COUNT(*) FROM %s GROUP BY state' % jt).fetchall())
        report['journal_counts_before'] = counts
        report['pending_before'] = counts.get(WQ_PENDING, 0)

        rows = conn.execute(
            'SELECT seq, request_id, stream, ord, payload FROM %s '
            'WHERE state=? ORDER BY seq' % jt, (WQ_PENDING,)).fetchall()
        for seq, request_id, stream, ordinal, payload_text in rows:
            if not replay_pending:
                report['unreplayed'].append(
                    {'seq': seq, 'request_id': request_id})
                continue
            try:
                op = json.loads(payload_text)
                conn.execute('BEGIN IMMEDIATE')
                try:
                    apply_operation(conn, op, journal_table, items_table,
                                     request_id, stream, ordinal)
                    conn.execute(
                        'UPDATE %s SET state=?, attempts=attempts+1, '
                        'confirmed_at=?, updated_at=? WHERE seq=?' % jt,
                        (WQ_CONFIRMED, time.time(), time.time(), seq))
                    conn.execute('COMMIT')
                except Exception:
                    conn.execute('ROLLBACK')
                    raise
                report['replayed'].append({'seq': seq, 'request_id': request_id})
            except Exception as exc:
                report['failed'].append({
                    'seq': seq, 'request_id': request_id,
                    'error': '%s: %s' % (type(exc).__name__, exc)})
                try:
                    conn.execute(
                        'UPDATE %s SET state=?, error=?, updated_at=? '
                        'WHERE seq=?' % jt,
                        (WQ_FAILED, '%s: %s' % (type(exc).__name__, exc),
                         time.time(), seq))
                except Exception:
                    logger.exception('failed to mark receipt %s failed',
                                     request_id)

        if checkpoint:
            try:
                row = conn.execute('PRAGMA wal_checkpoint(PASSIVE)').fetchone()
                report['checkpoint'] = {
                    'busy': row[0], 'log_frames': row[1],
                    'checkpointed_frames': row[2]}
            except Exception as exc:
                report['checkpoint_error'] = '%s: %s' % (
                    type(exc).__name__, exc)

        if integrity_check:
            try:
                report['integrity_check'] = conn.execute(
                    'PRAGMA integrity_check').fetchone()[0]
            except Exception as exc:
                report['integrity_check'] = 'error: %s' % exc

        report['journal_counts_after'] = dict(conn.execute(
            'SELECT state, COUNT(*) FROM %s GROUP BY state' % jt).fetchall())
        report['pending_after'] = report['journal_counts_after'].get(
            WQ_PENDING, 0)
    finally:
        _close_recovery(conn)
    report['elapsed_seconds'] = time.perf_counter() - started
    return report


def classify_writes(path, records, journal_table=DEFAULT_JOURNAL_TABLE,
                    items_table=DEFAULT_ITEMS_TABLE, busy_timeout=10000):
    """Reconcile a client submission manifest against reopened state.

    ``records`` is an iterable of manifest dicts with at least
    ``request_id`` and the expected ``value``/``checksum``.  Every request is
    placed in exactly one bucket: ``confirmed`` (journal confirmed and the
    visible row matches byte-for-byte), ``pending`` (durable intent only),
    ``failed``, ``never_executed`` (no durable trace), or ``mismatch``
    (confirmed/visible evidence disagrees).
    """
    jt = quote_identifier(journal_table)
    it = quote_identifier(items_table)
    conn = _connect_recovery(path, busy_timeout)
    try:
        try:
            journal_rows = conn.execute(
                'SELECT seq, request_id, stream, ord, state, result, error '
                'FROM %s' % jt).fetchall()
        except sqlite3.OperationalError:
            journal_rows = []
        try:
            item_rows = conn.execute(
                'SELECT request_id, stream, ord, item_key, value, checksum '
                'FROM %s' % it).fetchall()
        except sqlite3.OperationalError:
            item_rows = []
    finally:
        _close_recovery(conn)

    journals = {}
    for seq, rid, stream, ordinal, state, result, error in journal_rows:
        journals[rid] = {'seq': seq, 'stream': stream, 'ord': ordinal,
                        'state': state, 'result': result, 'error': error}
    items = {}
    for rid, stream, ordinal, key, value, checksum in item_rows:
        items[rid] = {'stream': stream, 'ord': ordinal, 'key': key,
                     'value': value, 'checksum': checksum}

    buckets = {WQ_CONFIRMED: [], WQ_PENDING: [], WQ_FAILED: [],
               WQ_NEVER_EXECUTED: [], WQ_MISMATCH: []}
    evidence = []
    manifest_ids = set()
    for record in records:
        rid = record['request_id']
        manifest_ids.add(rid)
        journal = journals.get(rid)
        item = items.get(rid)
        expected_value = str(record.get('value', ''))
        expected_checksum = record.get('checksum')
        if expected_checksum is None:
            expected_checksum = record_checksum(
                rid, record.get('stream'), record.get('ord'),
                record.get('key'), expected_value)

        if journal is not None and journal['state'] == WQ_CONFIRMED:
            if (item is not None and str(item['value']) == expected_value and
                    item['checksum'] == expected_checksum):
                bucket = WQ_CONFIRMED
            else:
                bucket = WQ_MISMATCH
        elif journal is not None and journal['state'] == WQ_PENDING:
            bucket = WQ_PENDING
        elif journal is not None and journal['state'] == WQ_FAILED:
            bucket = WQ_FAILED
        elif item is not None:
            bucket = WQ_MISMATCH
        else:
            bucket = WQ_NEVER_EXECUTED

        entry = {
            'request_id': rid,
            'stream': record.get('stream'),
            'ord': record.get('ord'),
            'bucket': bucket,
            'receipt_seq': journal['seq'] if journal else None,
            'journal_state': journal['state'] if journal else None,
            'visible': item is not None,
            'visible_value': item['value'] if item else None,
            'expected_value': expected_value,
            'checksum_match': (item is not None and
                               item['checksum'] == expected_checksum),
            'journal_error': journal['error'] if journal else None,
        }
        evidence.append(entry)
        buckets[bucket].append(rid)

    extra_journal_ids = sorted(rid for rid in journals if rid not in manifest_ids)
    return {
        'path': os.path.abspath(str(path)),
        'total_manifest': len(manifest_ids),
        'counts': dict((bucket, len(ids)) for bucket, ids in buckets.items()),
        'buckets': buckets,
        'records': evidence,
        'journal_row_count': len(journals),
        'visible_item_count': len(items),
        'extra_journal_ids': extra_journal_ids,
    }


class DurableReceipt(object):
    """Handle for one durable write.

    Unlike :class:`AsyncCursor`, a timeout only stops the caller's wait: the
    receipt keeps its stable ``request_id``/``seq`` and can be waited on or
    refreshed against the durable journal afterwards.
    """

    __slots__ = ('db', 'request_id', 'stream', 'ord', 'payload', 'seq',
                 'state', 'event', 'result', 'error', 'submitted_at',
                 'accepted_at', 'confirmed_at')

    def __init__(self, db, request_id, stream, ordinal, payload):
        self.db = db
        self.request_id = request_id
        self.stream = stream
        self.ord = ordinal
        self.payload = payload
        self.seq = None
        self.state = 'queued'
        self.event = Event()
        self.result = None
        self.error = None
        self.submitted_at = time.time()
        self.accepted_at = None
        self.confirmed_at = None

    def wait(self, timeout=None):
        if not self.event.wait(timeout):
            raise ResultTimeout(
                'durable write %r (seq=%s, state=%s) not confirmed within '
                '%s seconds; the write remains queryable via '
                'DurableQueueDatabase.lookup_receipt()' % (
                    self.request_id, self.seq, self.state, timeout))
        if self.error is not None:
            raise self.error
        return self

    def adopt(self, seq, state=WQ_PENDING):
        self.seq = seq
        self.state = state
        if self.accepted_at is None:
            self.accepted_at = time.time()

    def complete(self, seq=None, result=None):
        if seq is not None:
            self.seq = seq
        self.state = WQ_CONFIRMED
        self.result = result if result is not None else {}
        self.confirmed_at = time.time()
        self.event.set()

    def fail(self, exc):
        self.state = WQ_FAILED
        self.error = exc
        self.confirmed_at = time.time()
        self.event.set()

    def refresh(self):
        row = self.db.lookup_receipt(self.request_id)
        if row is not None:
            if row['state'] == WQ_CONFIRMED and not self.event.is_set():
                self.complete(row['seq'], row.get('result') or {})
            elif row['state'] == WQ_FAILED and not self.event.is_set():
                self.fail(RuntimeError(row.get('error') or 'durable write failed'))
            elif self.seq is None:
                self.adopt(row['seq'], row['state'])
        return self.snapshot()

    def snapshot(self):
        return {
            'request_id': self.request_id,
            'stream': self.stream,
            'ord': self.ord,
            'seq': self.seq,
            'state': self.state,
            'submitted_at': self.submitted_at,
            'accepted_at': self.accepted_at,
            'confirmed_at': self.confirmed_at,
            'result': self.result,
            'error': str(self.error) if self.error is not None else None,
        }

    def __repr__(self):
        return '<DurableReceipt %s seq=%s state=%s>' % (
            self.request_id, self.seq, self.state)


class DurableTask(object):
    __slots__ = ('receipt', 'replay', 'delay')

    def __init__(self, receipt, replay=False, delay=0.0):
        self.receipt = receipt
        self.replay = replay
        self.delay = delay

    # Compatible with the queue shutdown drain in SqliteQueueDatabase.stop().
    def set_result(self, cursor=None, exc=None):
        if exc is not None:
            self.receipt.fail(exc)
        return self


class DurableWriter(Writer):
    def execute(self, task):
        conn = self.database.connection()
        try:
            self.database._execute_durable_task(task, conn)
        except Exception as exc:
            logger.exception('durable writer task failed: %s',
                             getattr(task.receipt, 'request_id', task))
            task.receipt.fail(exc)


class DurableQueueDatabase(SqliteQueueDatabase):
    """Write queue with durable receipts and crash recovery.

    Adds :meth:`submit` (idempotent, receipt-backed writes),
    :meth:`lookup_receipt` (durable terminal-state query) and
    :meth:`recover` (reopen/reconcile) on top of the stock queue.  The
    legacy ``execute_sql``/``AsyncCursor`` path is unchanged.
    """

    def __init__(self, database, journal_table=DEFAULT_JOURNAL_TABLE,
                 items_table=DEFAULT_ITEMS_TABLE, pragmas=None,
                 results_timeout=None, synchronous='NORMAL',
                 busy_timeout=5000, create_standard_tables=True,
                 confirmation='atomic', **kwargs):
        if confirmation not in ('atomic', 'intent'):
            raise ValueError(
                "confirmation must be 'atomic' or 'intent', got %r"
                % confirmation)
        self._journal_table = journal_table
        self._items_table = items_table
        self.confirmation = confirmation
        self._registry_lock = RLock()
        self._receipt_registry = {}
        self._reader_local = thread_local()
        self._reader_conns = []
        self._reader_conns_lock = Lock()
        self.crash_hook = None
        self._durable_closed = False

        if pragmas is None:
            pragmas = {'busy_timeout': busy_timeout,
                       'journal_mode': 'wal', 'synchronous': synchronous}
        else:
            pragmas = dict(pragmas)
            pragmas['journal_mode'] = 'wal'
            pragmas.setdefault('synchronous', synchronous)
            pragmas.setdefault('busy_timeout', busy_timeout)

        super(DurableQueueDatabase, self).__init__(
            database, autostart=False, results_timeout=results_timeout,
            pragmas=pragmas, **kwargs)

        if create_standard_tables:
            self._ensure_schema()
        self.start()

    def _ensure_schema(self):
        conn = self.connection()
        ensure_durable_schema(conn, self._journal_table, self._items_table)

    def start(self):
        with self._qlock:
            if not self._is_stopped:
                return False

            def run():
                writer = DurableWriter(self, self._write_queue)
                writer.run()

            self._writer = Thread(target=run, name='w26-durable-writer',
                                  daemon=True)
            self._writer.start()
            self._is_stopped = False
            return True

    def _reader_connection(self):
        conn = getattr(self._reader_local, 'conn', None)
        if conn is None:
            conn = sqlite3.connect(self.database, timeout=10.0,
                                   isolation_level=None,
                                   check_same_thread=False)
            conn.execute('PRAGMA busy_timeout=10000')
            conn.execute('PRAGMA query_only=ON')
            with self._reader_conns_lock:
                self._reader_conns.append(conn)
            self._reader_local.conn = conn
        return conn

    def lookup_receipt(self, request_id):
        """Return the durable journal row for ``request_id`` as a dict."""
        conn = self._reader_connection()
        cursor = conn.execute(
            'SELECT seq, request_id, stream, ord, kind, state, attempts, '
            'result, error FROM %s WHERE request_id=?'
            % quote_identifier(self._journal_table), (request_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        columns = [description[0] for description in cursor.description]
        result = dict(zip(columns, row))
        if result.get('result'):
            try:
                result['result'] = json.loads(result['result'])
            except (ValueError, TypeError):
                pass
        return result

    def submit(self, request_id, stream, payload, ordinal=None,
               delay=0.0):
        """Submit one idempotent durable write.

        Returns a :class:`DurableReceipt` immediately.  Submitting the same
        ``request_id`` again in this process returns the same receipt and does
        not enqueue a second task.  Duplicates arriving after a reopen are
        resolved atomically by the writer through the ``request_id`` UNIQUE
        constraint / upsert, so a retry never creates a second effect.  Use
        :meth:`lookup_receipt` or :meth:`DurableReceipt.refresh` to read the
        durable terminal state explicitly.
        """
        if not isinstance(request_id, str) or not request_id:
            raise ValueError('request_id must be a non-empty string')
        if not isinstance(payload, dict):
            raise ValueError('payload must be a write descriptor dict')

        with self._registry_lock:
            existing = self._receipt_registry.get(request_id)
            if existing is not None:
                return existing
            receipt = DurableReceipt(self, request_id, stream, ordinal, payload)
            self._receipt_registry[request_id] = receipt

        self._write_queue.put((QUERY, DurableTask(receipt, delay=delay)))
        return receipt

    def submit_and_wait(self, request_id, stream, payload, ordinal=None,
                        timeout=None, delay=0.0):
        return self.submit(request_id, stream, payload, ordinal,
                           delay=delay).wait(timeout)

    def receipts(self):
        with self._registry_lock:
            return list(self._receipt_registry.values())

    def recover(self, **kwargs):
        """Run :func:`recover_database` against this database file."""
        kwargs.setdefault('journal_table', self._journal_table)
        kwargs.setdefault('items_table', self._items_table)
        return recover_database(self.database, **kwargs)

    def _crash_point(self, point, task):
        hook = self.crash_hook
        if hook is not None:
            hook(point, task)

    def _mark_terminal_failure(self, conn, request_id, exc):
        try:
            conn.execute(
                'UPDATE %s SET state=?, error=?, updated_at=? '
                'WHERE request_id=?' % quote_identifier(self._journal_table),
                (WQ_FAILED, '%s: %s' % (type(exc).__name__, exc),
                 time.time(), request_id))
        except Exception:
            logger.exception('could not record failure for %s', request_id)

    def _execute_durable_task(self, task, conn):
        if self.confirmation == 'intent':
            self._execute_intent_task(task, conn)
        else:
            self._execute_atomic_task(task, conn)

    def _execute_atomic_task(self, task, conn):
        """One transaction: confirmed receipt row + business effect.

        The confirmation and the visible mutation commit atomically, so every
        confirmed receipt maps to exactly one committed visible transaction.
        A crash before COMMIT rolls the write back with no durable trace; the
        client retries with the same idempotency key.

        The built-in ``short_write`` descriptor is the lean hot path: the
        receipt row itself stores the key/value/checksum and is written in a
        single atomic statement, so a healthy short write costs the same
        order of work as an ordinary queued insert.
        """
        receipt = task.receipt
        op = receipt.payload or {}
        if op.get('kind') == 'short_write':
            self._execute_short_write(task, conn)
            return

        request_id = receipt.request_id
        now = time.time()

        if task.delay:
            time.sleep(task.delay)

        conn.execute('BEGIN IMMEDIATE')
        try:
            seq = receipt.seq
            if seq is None:
                cursor = conn.execute(
                    'INSERT INTO %s (request_id, stream, ord, kind, payload, '
                    'state, attempts, result, created_at, accepted_at, '
                    'confirmed_at, updated_at) '
                    'VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?) '
                    'ON CONFLICT(request_id) DO NOTHING'
                    % quote_identifier(self._journal_table),
                    (request_id, receipt.stream, receipt.ord,
                     op.get('kind', 'kv_put'),
                     json.dumps(op, sort_keys=True, separators=(',', ':')),
                     WQ_CONFIRMED,
                     json.dumps({'mode': 'atomic'}, sort_keys=True),
                     receipt.submitted_at, now, now, now))
                if cursor.rowcount and cursor.rowcount > 0:
                    seq = cursor.lastrowid
                else:
                    row = conn.execute(
                        'SELECT seq FROM %s WHERE request_id=?'
                        % quote_identifier(self._journal_table),
                        (request_id,)).fetchone()
                    seq = row[0] if row else None

            apply_operation(conn, op, self._journal_table, self._items_table,
                           request_id, receipt.stream, receipt.ord)
            result = operation_result(conn, op, self._items_table, request_id)

            if receipt.seq is not None:
                # Re-driving an adopted pending row (recovery retry).
                conn.execute(
                    'UPDATE %s SET state=?, attempts=attempts+1, result=?, '
                    'confirmed_at=?, updated_at=? WHERE request_id=?'
                    % quote_identifier(self._journal_table),
                    (WQ_CONFIRMED, json.dumps(result, sort_keys=True),
                     time.time(), time.time(), request_id))

            self._crash_point('atomic_before_commit', task)
            conn.execute('COMMIT')
        except Exception:
            conn.execute('ROLLBACK')
            raise

        receipt.complete(seq, result)
        self._crash_point('atomic_after_commit', task)

    def _execute_short_write(self, task, conn):
        """Lean receipt-record write: one atomic UPSERT into the journal.

        The ``wq_receipts`` row is both the durable receipt (monotonic
        ``seq``, stable ``request_id``) and the visible short-write record
        (``item_key``/``value``/``checksum``).  A single statement is itself
        atomic in autocommit mode, so the hot path has one commit and no
        second table mutation.
        """
        receipt = task.receipt
        op = receipt.payload or {}
        request_id = receipt.request_id
        now = time.time()

        if task.delay:
            time.sleep(task.delay)

        key = op['key']
        value = op['value']
        checksum = op.get('checksum') or record_checksum(
            request_id, receipt.stream, receipt.ord, key, value)
        payload = json.dumps(op, sort_keys=True, separators=(',', ':'))

        cursor = conn.execute(
            'INSERT INTO %s (request_id, stream, ord, kind, payload, state, '
            'attempts, result, created_at, accepted_at, confirmed_at, '
            'updated_at, item_key, value, checksum) '
            'VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?) '
            'ON CONFLICT(request_id) DO UPDATE SET '
            'stream=excluded.stream, ord=excluded.ord, kind=excluded.kind, '
            'payload=excluded.payload, state=excluded.state, '
            'attempts=attempts+1, result=excluded.result, '
            'confirmed_at=excluded.confirmed_at, updated_at=excluded.updated_at, '
            'item_key=excluded.item_key, value=excluded.value, '
            'checksum=excluded.checksum'
            % quote_identifier(self._journal_table),
            (request_id, receipt.stream, receipt.ord,
             op.get('kind', 'short_write'), payload, WQ_CONFIRMED,
             json.dumps({'mode': 'short_write'}, sort_keys=True),
             receipt.submitted_at, now, now, now, key, str(value), checksum))
        seq = cursor.lastrowid
        if not seq:
            row = conn.execute(
                'SELECT seq FROM %s WHERE request_id=?'
                % quote_identifier(self._journal_table),
                (request_id,)).fetchone()
            seq = row[0] if row else receipt.seq

        result = {'mode': 'short_write', 'visible': True, 'item_key': key,
                  'value': str(value), 'checksum': checksum}
        receipt.complete(seq, result)
        self._crash_point('short_write_committed', task)

    def _execute_intent_task(self, task, conn):
        receipt = task.receipt
        op = receipt.payload or {}
        request_id = receipt.request_id

        if task.delay:
            time.sleep(task.delay)

        seq = receipt.seq
        if seq is None:
            # Phase 1: durable intent.  Its commit is the point where the
            # receipt sequence becomes recoverable.
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._crash_point('t1_before_commit', task)
                cursor = conn.execute(
                    'INSERT INTO %s (request_id, stream, ord, kind, payload, '
                    'state, created_at, accepted_at) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?) '
                    'ON CONFLICT(request_id) DO NOTHING'
                    % quote_identifier(self._journal_table),
                    (request_id, receipt.stream, receipt.ord,
                     op.get('kind', 'kv_put'),
                     json.dumps(op, sort_keys=True, separators=(',', ':')),
                     WQ_PENDING, receipt.submitted_at, time.time()))
                if cursor.rowcount and cursor.rowcount > 0:
                    seq = cursor.lastrowid
                else:
                    row = conn.execute(
                        'SELECT seq, state FROM %s WHERE request_id=?'
                        % quote_identifier(self._journal_table),
                        (request_id,)).fetchone()
                    seq = row[0] if row else None
            except Exception:
                conn.execute('ROLLBACK')
                raise
            conn.execute('COMMIT')
            receipt.adopt(seq, WQ_PENDING)
            self._crash_point('after_intent', task)

        # Phase 2: idempotent effect + confirmation in one atomic tx.
        conn.execute('BEGIN IMMEDIATE')
        try:
            apply_operation(conn, op, self._journal_table, self._items_table,
                            request_id, receipt.stream, receipt.ord)
            result = operation_result(conn, op, self._items_table, request_id)
            self._crash_point('t2_before_commit', task)
            conn.execute(
                'UPDATE %s SET state=?, attempts=attempts+1, result=?, '
                'confirmed_at=?, updated_at=? WHERE request_id=?'
                % quote_identifier(self._journal_table),
                (WQ_CONFIRMED, json.dumps(result, sort_keys=True),
                 time.time(), time.time(), request_id))
            conn.execute('COMMIT')
        except Exception:
            conn.execute('ROLLBACK')
            raise

        receipt.complete(seq, result)
        self._crash_point('t2_after_commit', task)

    def close(self):
        try:
            if not self.is_stopped():
                self.stop()
        finally:
            with self._reader_conns_lock:
                for conn in self._reader_conns:
                    try:
                        conn.close()
                    except Exception:
                        pass
                self._reader_conns.clear()
            self._durable_closed = True
            try:
                super(DurableQueueDatabase, self).close()
            except Exception:
                logger.exception('error closing durable queue database')
