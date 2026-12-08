"""
Verifiable batch updates on top of SQLite's RETURNING support.

A "batch" wraps an ``UPDATE`` / ``INSERT`` / ``DELETE`` ... ``RETURNING``
query in a transaction and records exactly which primary-keys were handed
back to the caller, in the order they were returned. When the cursor is
consumed completely, a "committed" receipt is written in the same
transaction as the batch itself, so the receipt and the data are always
committed (or lost) together. If the cursor is closed early, or the
surrounding transaction is cancelled, the batch is rolled back and an
"aborted" receipt -- including the ids that *were* returned before the
abort -- is recorded afterwards, giving cancelled batches a definite,
durable receipt.

Because committed receipts only exist when the batch committed, a reader
that opens the database after a crash (WAL recovery) can always
distinguish a completed batch from one that was interrupted: the former
has a "committed" receipt, the latter has none.
"""
import itertools
import json
import os
import time

from peewee import Model
from peewee import SqliteDatabase
from peewee import TextField
from peewee import __exception_wrapper__
from peewee import sqlite3
from playhouse.sqlite_ext import JSONField


COMMITTED = 'committed'
ABORTED = 'aborted'
UNKNOWN = 'unknown'

_id_counter = itertools.count()


def _pid_hex():
    return '%x' % os.getpid()


_pid = _pid_hex()
if hasattr(os, 'register_at_fork'):
    # Recompute after fork so children do not reuse the parent's id prefix.
    os.register_at_fork(
        after_in_child=lambda: globals().update(_pid=_pid_hex()))


class BaseBatchReceipt(Model):
    # The receipt table is keyed by batch_id and stored WITHOUT ROWID, so
    # that writing a receipt is a single (append-mostly) b-tree insert.
    batch_id = TextField(primary_key=True)
    status = TextField()  # "committed" or "aborted".
    reason = TextField(null=True)  # Why an aborted batch was cancelled.
    ids = JSONField()  # Ids returned to the caller, in the original order.

    class Meta:
        without_rowid = True


def _generate_batch_id():
    # Monotonic-ish ids keep receipt inserts append-only, which keeps the
    # per-commit cost of the receipt small. The pid and counter make the
    # id unique across processes and callers.
    return '%s-%x-%x' % (_pid, time.time_ns(), next(_id_counter))


def default_key(row):
    # Extract the id from a row produced by a RETURNING cursor. Supports
    # model instances, dictionaries and tuples/lists.
    if isinstance(row, Model):
        return row.get_id()
    elif isinstance(row, dict):
        return next(iter(row.values()))
    return row[0]


class _BatchAbort(Exception):
    pass


class BatchReceipts(object):
    # Model class used as the base for the receipt table. Subclass and
    # rebind to customize.
    base_model = BaseBatchReceipt

    def __init__(self, db, table_name='batch_receipt'):
        self.db = db
        self.table_name = table_name
        self._cursor = None
        # Whether begin/commit/rollback are the stock SqliteDatabase
        # implementations, in which case BatchContext may use a cheaper
        # transaction fast-path with identical semantics.
        cls = type(db)
        self._stock_txn = (cls.begin is SqliteDatabase.begin and
                           cls.commit is SqliteDatabase.commit and
                           cls.rollback is SqliteDatabase.rollback)
        model = self.model
        fields = (model.batch_id, model.status, model.reason, model.ids)
        columns = ', '.join('"%s"' % field.column_name for field in fields)
        placeholders = ', '.join('?' * len(fields))
        statement = 'INSERT %%s INTO "%s" (%s) VALUES (%s)' % (
            model._meta.table_name, columns, placeholders)
        self._insert_sql = statement % ''
        self._replace_sql = statement % 'OR REPLACE'
        # Ids of batches that completed inside an outer transaction, keyed
        # by batch_id. Their receipts share the fate of the outer
        # transaction, so reconcile() can finalize them if it rolls back.
        self._pending = {}

    @property
    def model(self):
        if not hasattr(self, '_receipt_model'):
            # without_rowid is not an inheritable Meta option in peewee,
            # so mirror it explicitly from the base model.
            base_without_rowid = self.base_model._meta.without_rowid

            class BatchReceipt(self.base_model):
                class Meta:
                    database = self.db
                    table_name = self.table_name
                    without_rowid = base_without_rowid
            self._receipt_model = BatchReceipt
        return self._receipt_model

    def create_table(self, safe=True):
        self.db.create_tables([self.model], safe=safe)

    def batch(self, query, batch_id=None, key=None):
        return BatchContext(self, query, batch_id, key)

    def get_receipt(self, batch_id):
        return (self.model
                .select()
                .where(self.model.batch_id == batch_id)
                .first())

    def status(self, batch_id):
        # "committed", "aborted", or "unknown" (no receipt -- the batch was
        # interrupted before it could commit, e.g. the process crashed).
        receipt = self.get_receipt(batch_id)
        return receipt.status if receipt is not None else UNKNOWN

    def reconcile(self):
        # Finalize batches that completed inside an outer transaction whose
        # receipt did not survive (i.e. the outer transaction rolled back).
        # Returns the list of batch_ids marked aborted.
        finalized = []
        for batch_id, ids in list(self._pending.items()):
            if self.status(batch_id) == UNKNOWN:
                self._write(batch_id, ABORTED, 'transaction-cancelled', ids,
                            replace=True)
                finalized.append(batch_id)
            del self._pending[batch_id]
        return finalized

    def _execute(self, sql, params=()):
        # Executed with a cached cursor to keep the per-commit cost of the
        # receipt as small as possible.
        cursor = self._cursor
        with __exception_wrapper__:
            if cursor is not None:
                try:
                    cursor.execute(sql, params)
                    return
                except sqlite3.ProgrammingError:
                    pass  # Connection was closed; re-create the cursor.
            connection = self.db.connection()
            cursor = self._cursor = connection.cursor()
            cursor.execute(sql, params)

    def _write(self, batch_id, status, reason, ids, replace=False):
        sql = self._replace_sql if replace else self._insert_sql
        self._execute(sql, (batch_id, status, reason, json.dumps(ids)))


class BatchContext(object):
    __slots__ = ('receipts', 'db', 'query', 'batch_id', 'key', 'ids',
                 '_txn', '_cursor', '_exhausted', '_rollback', '_manual',
                 '_fast')

    def __init__(self, receipts, query, batch_id=None, key=None):
        self.receipts = receipts
        self.db = receipts.db
        self.query = query
        self.batch_id = batch_id or _generate_batch_id()
        self.key = key or default_key
        self.ids = []
        self._txn = None
        self._cursor = None
        self._exhausted = False
        self._rollback = False
        self._fast = receipts._stock_txn

    def __enter__(self):
        if self._fast and self.db.transaction_depth() == 0:
            # Fast path: begin a top-level transaction, registering it on
            # the database's transaction stack so that nested atomic()
            # blocks in the caller's code still work (via savepoints).
            self.receipts._execute('BEGIN')
            self.db.push_transaction(self)
            self._manual = True
        else:
            self._txn = self.db.atomic()
            self._txn.__enter__()
            self._manual = False
        try:
            self._cursor = self.query.execute(self.db)
        except Exception:
            self._rollback_txn()
            raise
        return self

    def __iter__(self):
        # Yields rows from the RETURNING cursor, recording each id in the
        # order it is returned to the caller.
        ids_append = self.ids.append
        key = self.key
        for row in self._cursor:
            ids_append(key(row))
            yield row
        self._exhausted = True

    def close(self):
        # Close the cursor early. The batch is treated as aborted when the
        # context exits, since the caller did not consume every row.
        close = getattr(self._cursor, 'close', None)
        if close is not None:
            close()

    def rollback(self):
        # Request an explicit rollback, e.g. after reading the whole cursor
        # but deciding not to apply the batch.
        self._rollback = True

    def _commit_txn(self):
        if self._manual:
            try:
                with __exception_wrapper__:
                    self.db.connection().commit()
            finally:
                self.db.pop_transaction()
        else:
            self._txn.__exit__(None, None, None)

    def _rollback_txn(self):
        if self._manual:
            try:
                with __exception_wrapper__:
                    self.db.connection().rollback()
            finally:
                self.db.pop_transaction()
        else:
            self._txn.__exit__(_BatchAbort, _BatchAbort('abort'), None)

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            status, reason = ABORTED, 'transaction-cancelled'
        elif self._rollback:
            status, reason = ABORTED, 'rollback'
        elif not self._exhausted:
            status, reason = ABORTED, 'cursor-closed'
        else:
            status, reason = COMMITTED, None

        if status == COMMITTED:
            # The receipt is written in the same transaction as the batch,
            # so a committed receipt proves the batch was applied in full.
            receipts = self.receipts
            try:
                receipts._execute(
                    receipts._insert_sql,
                    (self.batch_id, COMMITTED, None, json.dumps(self.ids)))
            except Exception:
                self._rollback_txn()
                raise
            self._commit_txn()
            if not self._manual and self.db.transaction_depth() > 0:
                # Nested inside an outer transaction: the receipt commits
                # or rolls back along with it. Track the batch so that
                # reconcile() can finalize it if the outer transaction is
                # cancelled.
                self.receipts._pending[self.batch_id] = list(self.ids)
        else:
            # Roll the batch back, then record the aborted receipt outside
            # the rolled-back transaction so cancelled batches still leave
            # a definite, durable receipt.
            self._rollback_txn()
            self.receipts._write(self.batch_id, ABORTED, reason, self.ids,
                                 replace=True)
        return False
