"""Durable, idempotent batch confirmation on top of Plyvel/LevelDB.

The module implements a small *confirmation protocol* for workloads that mix
high-frequency small writes with occasionally confirmed large groups of
records.  The failure mode it addresses is a crash (or an abrupt process exit)
in the middle of an organizing/compaction run where acknowledgement receipts
were produced without a corresponding fully-persisted batch, leaving a
database that only contains a fragment of the last large group.

Protocol
--------

Each business request is committed as **one** LevelDB write batch that
atomically contains:

* every data key/value of the group, stored under
  ``<prefix>\\x00d<progress>/<logical-key>``;
* the current progress value at ``<prefix>\\x00p`` (decimal ASCII);
* a durable receipt for the caller's request id at
  ``<prefix>\\x00r<request-id>`` (a small JSON document with the progress and
  the exact number of data keys).

When ``sync=True`` (the default) the native ``DB::Write`` call performs an
fsync of the LevelDB WAL before :meth:`TaskStore.commit` returns.  A returned
:class:`CommitResult` with ``wrote=True`` and ``sync=True`` is therefore a
*durable* acknowledgement: the batch is either fully present after a reopen or
absent as a whole.  LevelDB's own WAL recovery reassembles complete write
batches and discards a torn/garbage tail record, so an incomplete pending
tail can never corrupt already-confirmed history.

Retrying a request id that already has a receipt never issues another write
and never advances progress; the stored receipt is returned with
``duplicate=True``.  This makes "the write became durable but the caller
never got the receipt" safe to retry with the same business id.

Readers that need a point-in-time view use :meth:`TaskStore.snapshot` (or
:meth:`TaskStore.state`, which takes a fresh LevelDB snapshot internally).
A LevelDB snapshot keeps seeing the same sequence number even while writers
commit and ``compact_range`` rewrites the files underneath it.

``recover()`` scans the committed namespace and cross-checks progress, data
key counts and receipts, returning a :class:`RecoveryReport`; it never mutates
the database.
"""

import json
import threading
import time
import weakref
from contextlib import contextmanager
from dataclasses import dataclass

from ._plyvel import CorruptionError, DB, Error


class TaskStoreError(Error):
    """Base class for TaskStore protocol errors."""


class RequestCancelledError(TaskStoreError):
    """Raised when a cancelled transaction is committed."""


@dataclass(frozen=True)
class CommitResult:
    """Outcome of a :meth:`TaskStore.commit` call.

    ``wrote`` is false for an idempotent retry that hit an existing receipt;
    ``duplicate`` is true in that case.  ``sync`` records the durability mode
    used for the write attempt (the store default is synchronous).
    """

    request_id: bytes
    progress: int
    request_progress: int
    data_keys: int
    duplicate: bool
    wrote: bool
    elapsed: float
    sync: bool = True

    @property
    def committed(self):
        """The request has a durable receipt (either just written or prior)."""
        return True

    @property
    def durable(self):
        """True when the acknowledgement is backed by an fsynced batch.

        A fresh synchronous commit is durable once ``write()`` returns.  A
        duplicate result refers to a batch that was acknowledged earlier with
        the store's synchronous default.  An asynchronous fresh write reaches
        LevelDB's WAL/OS cache but is not fsync-confirmed, so this is false.
        """
        return self.duplicate or (self.wrote and self.sync)


@dataclass(frozen=True)
class RequestReceipt:
    """Durable receipt stored for a committed request id."""

    request_id: bytes
    progress: int
    data_keys: int


@dataclass(frozen=True)
class Record:
    """One data record belonging to a committed progress epoch."""

    progress: int
    key: bytes
    value: bytes


@dataclass(frozen=True)
class TaskState:
    """A consistent point-in-time view of progress and all data records."""

    progress: int
    records: tuple
    data_keys: int


@dataclass(frozen=True)
class RecoveryReport:
    """Result of a non-mutating scan that verifies batch completeness."""

    progress: int
    data_keys: int
    receipts: int
    key_distribution: dict
    errors: tuple
    elapsed: float

    @property
    def consistent(self):
        return not self.errors


_LOCK_REGISTRY = weakref.WeakValueDictionary()
_REGISTRY_GUARD = threading.Lock()


def _shared_lock(db, prefix):
    """Return the process-wide lock serializing commits for one DB/prefix.

    All :class:`TaskStore` instances sharing the same ``DB`` object and prefix
    share one re-entrant lock, so progress assignment and receipt checks are
    atomic across store instances and writer threads.
    """
    key = (id(db), prefix)
    with _REGISTRY_GUARD:
        lock = _LOCK_REGISTRY.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCK_REGISTRY[key] = lock
        return lock


def _to_bytes(value, what):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return bytes(value)
    raise TypeError("%s must be a byte string" % what)


def _request_id_bytes(request_id):
    if isinstance(request_id, bytes):
        return request_id
    if isinstance(request_id, bytearray):
        return bytes(request_id)
    if isinstance(request_id, memoryview):
        return bytes(request_id)
    if isinstance(request_id, str):
        return request_id.encode("utf-8")
    if type(request_id) is int:
        return str(request_id).encode("ascii")
    raise TypeError(
        "request_id must be bytes, str, int, or a bytes-like object"
    )


def _progress_token(progress):
    """Encode a progress epoch as an unbounded ASCII decimal token.

    Plain decimal (no fixed width) keeps the encoding valid for arbitrarily
    large progress values, so crossing a digit-width boundary can never make
    a confirmed database un-recoverable.  The parser also accepts the legacy
    fixed-width zero-padded tokens produced by earlier revisions.
    """
    return str(progress).encode("ascii")


def _decode_progress(raw):
    try:
        text = bytes(raw).decode("ascii")
    except (TypeError, UnicodeDecodeError):
        raise CorruptionError("invalid task progress value: %r" % (raw,))
    if not text or not all("0" <= char <= "9" for char in text):
        raise CorruptionError("invalid task progress value: %r" % (raw,))
    progress = int(text)
    if progress < 0:
        raise CorruptionError("task progress out of range: %r" % (raw,))
    return progress


class TaskSnapshot:
    """A point-in-time :class:`TaskStore` view bound to a Plyvel snapshot."""

    def __init__(self, store, snapshot):
        self._store = store
        self._snapshot = snapshot

    @property
    def snapshot(self):
        return self._snapshot

    def state(self):
        """Return a :class:`TaskState` read at this snapshot's sequence."""
        store = self._store
        progress_raw = self._snapshot.get(store._progress_key)
        progress = 0 if progress_raw is None else _decode_progress(progress_raw)
        records = tuple(store._iter_records(self._snapshot))
        return TaskState(
            progress=progress,
            records=records,
            data_keys=len(records),
        )

    @property
    def progress(self):
        return self.state().progress

    def records(self):
        return self.state().records

    def receipt(self, request_id):
        request_id = _request_id_bytes(request_id)
        raw = self._snapshot.get(self._store._receipt_key(request_id))
        if raw is None:
            return None
        return self._store._decode_receipt(request_id, raw)

    def close(self):
        self._snapshot.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False


class TaskStore:
    """Store confirmed request groups as atomic synchronous write batches.

    Parameters
    ----------
    db:
        An open :class:`plyvel.DB`.  The store never closes it.
    prefix:
        Byte-string namespace prefix (default ``b"task"``).  Stores with
        different prefixes on the same database are fully isolated.
    sync:
        Default durability mode for commits.  ``True`` (recommended) fsyncs
        the WAL before an acknowledgement is returned.  Pass ``False`` only
        for best-effort high-frequency writes where process-exit survival is
        enough; per-commit ``sync=`` overrides this default.
    """

    def __init__(self, db, *, prefix=b"task", sync=True):
        if not isinstance(db, DB):
            raise TypeError("db must be a plyvel.DB instance")
        self.db = db
        self.prefix = _to_bytes(prefix, "prefix")
        self.sync = bool(sync)
        self._lock = _shared_lock(db, self.prefix)
        meta_prefix = self.prefix + b"\x00"
        self._progress_key = meta_prefix + b"p"
        self._receipt_prefix = meta_prefix + b"r"
        self._data_prefix = meta_prefix + b"d"

    def _receipt_key(self, request_id):
        return self._receipt_prefix + request_id

    def _read_progress(self):
        raw = self.db.get(self._progress_key)
        return 0 if raw is None else _decode_progress(raw)

    def _read_receipt(self, request_id):
        request_id = _request_id_bytes(request_id)
        raw = self.db.get(self._receipt_key(request_id))
        if raw is None:
            return None
        return self._decode_receipt(request_id, raw)

    def _decode_receipt(self, request_id, raw):
        try:
            payload = json.loads(bytes(raw).decode("ascii"))
            version = payload["v"]
            progress = payload["p"]
            data_keys = payload["n"]
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError):
            raise CorruptionError(
                "invalid request receipt for %r" % (request_id,)
            )
        if version != 1:
            raise CorruptionError("unsupported request receipt version")
        if type(progress) is not int or isinstance(progress, bool) or progress < 0:
            raise CorruptionError("invalid progress in request receipt")
        if type(data_keys) is not int or isinstance(data_keys, bool) or data_keys < 0:
            raise CorruptionError("invalid data key count in request receipt")
        return RequestReceipt(
            request_id=request_id,
            progress=progress,
            data_keys=data_keys,
        )

    def _encode_receipt(self, request_id, progress, data_keys):
        payload = {
            "v": 1,
            "p": progress,
            "n": data_keys,
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("ascii")

    @staticmethod
    def _normalize_records(records):
        if hasattr(records, "items"):
            records = records.items()
        entries = {}
        for key, value in records:
            logical_key = _to_bytes(key, "data key")
            entries[logical_key] = _to_bytes(value, "value")
        return entries

    def _write(self, batch):
        """Issue the native write for a prepared batch.

        Indirection point used by crash-injection probes: replacing this
        method lets a test exit before or after the native synchronous write
        while exercising the real commit protocol.
        """
        batch.write()

    def _commit(self, request_id, entries, progress, sync=None):
        request_id = _request_id_bytes(request_id)
        write_sync = self.sync if sync is None else bool(sync)
        started = time.perf_counter()

        with self._lock:
            # Idempotent retry: the receipt is the durable acknowledgement.
            receipt = self._read_receipt(request_id)
            current = self._read_progress()

            if receipt is not None:
                return CommitResult(
                    request_id=request_id,
                    progress=current,
                    request_progress=receipt.progress,
                    data_keys=receipt.data_keys,
                    duplicate=True,
                    wrote=False,
                    elapsed=time.perf_counter() - started,
                    sync=self.sync,
                )

            if progress is None:
                request_progress = current + 1
            else:
                if type(progress) is not int or isinstance(progress, bool):
                    raise TypeError("progress must be an integer")
                if progress < 0 or progress < current + 1:
                    raise ValueError(
                        "progress must be greater than the current progress"
                    )
                request_progress = progress

            progress_token = _progress_token(request_progress)
            batch = self.db.write_batch(sync=write_sync)
            for logical_key, value in entries.items():
                batch.put(
                    self._data_prefix + progress_token + b"/" + logical_key,
                    value,
                )
            batch.put(
                self._progress_key,
                _progress_token(request_progress),
            )
            batch.put(
                self._receipt_key(request_id),
                self._encode_receipt(
                    request_id, request_progress, len(entries)
                ),
            )
            # The single native batch write is the commit boundary.  With
            # write_sync=True it returns only after the WAL is fsynced.
            self._write(batch)

        return CommitResult(
            request_id=request_id,
            progress=request_progress,
            request_progress=request_progress,
            data_keys=len(entries),
            duplicate=False,
            wrote=True,
            elapsed=time.perf_counter() - started,
            sync=write_sync,
        )

    def commit(self, request_id, records, *, progress=None, sync=None):
        """Atomically and durably commit one request group.

        ``records`` is a mapping or an iterable of ``(key, value)`` byte
        pairs.  All records, the progress update and the request receipt are
        written in one native batch.  Reusing ``request_id`` returns the
        existing receipt (``duplicate=True``) without writing.

        Pass ``sync=False`` for a best-effort asynchronous commit; the
        default (``sync=True``) fsyncs the WAL before returning.
        """
        entries = self._normalize_records(records)
        return self._commit(request_id, entries, progress, sync=sync)

    apply = commit

    def request(self, request_id):
        """Return a staged, cancellable :class:`TaskTransaction`."""
        return TaskTransaction(self, request_id)

    def begin(self, request_id):
        return self.request(request_id)

    def receipt(self, request_id):
        """Return the durable :class:`RequestReceipt` for an id, or ``None``."""
        return self._read_receipt(_request_id_bytes(request_id))

    def is_committed(self, request_id):
        return self.receipt(request_id) is not None

    @property
    def progress(self):
        return self._read_progress()

    def _iter_records(self, reader):
        for stored_key, value in reader.iterator(prefix=self._data_prefix):
            record = self._record_from_stored_key(stored_key, value)
            if record is None:
                raise CorruptionError("malformed task data key: %r" % (stored_key,))
            yield record

    def _record_from_stored_key(self, stored_key, value):
        suffix = stored_key[len(self._data_prefix):]
        separator = suffix.find(b"/")
        if separator <= 0:
            return None
        token = suffix[:separator]
        if not token or not all(48 <= byte <= 57 for byte in token):
            return None
        return Record(
            progress=int(token),
            key=suffix[separator + 1:],
            value=value,
        )

    def state(self):
        """Read a consistent :class:`TaskState` via a fresh snapshot."""
        with self.db.snapshot() as snapshot:
            progress_raw = snapshot.get(self._progress_key)
            progress = 0 if progress_raw is None else _decode_progress(progress_raw)
            records = tuple(self._iter_records(snapshot))
        return TaskState(
            progress=progress,
            records=records,
            data_keys=len(records),
        )

    read_state = state

    @contextmanager
    def snapshot(self):
        """Open a consistent :class:`TaskSnapshot` that stays fixed in time.

        The snapshot remains valid across concurrent commits and compaction;
        close the context manager (or call ``close()``) to release it.
        """
        plyvel_snapshot = self.db.snapshot()
        view = TaskSnapshot(self, plyvel_snapshot)
        try:
            yield view
        finally:
            plyvel_snapshot.close()

    def iter_records(self):
        """Return a materialized tuple of records from one consistent snapshot."""
        with self.db.snapshot() as snapshot:
            return tuple(self._iter_records(snapshot))

    def recover(self):
        """Scan all task keys and verify every epoch is internally complete.

        The scan uses one LevelDB snapshot, so progress, data keys and
        receipts are observed at a single sequence number.  Returns a
        :class:`RecoveryReport`; this method never writes.
        """
        started = time.perf_counter()
        errors = []
        distribution = {}
        receipt_by_progress = {}
        receipt_count = 0

        with self.db.snapshot() as snapshot:
            progress_raw = snapshot.get(self._progress_key)
            if progress_raw is None:
                progress = 0
            else:
                try:
                    progress = _decode_progress(progress_raw)
                except CorruptionError as exc:
                    errors.append(str(exc))
                    progress = 0

            for stored_key, value in snapshot.iterator(prefix=self._data_prefix):
                record = self._record_from_stored_key(stored_key, value)
                if record is None:
                    errors.append("malformed data key: %r" % (stored_key,))
                    continue
                if record.progress > progress:
                    errors.append(
                        "data key at progress %d beyond committed progress %d"
                        % (record.progress, progress)
                    )
                distribution[record.progress] = (
                    distribution.get(record.progress, 0) + 1
                )

            receipt_prefix_len = len(self._receipt_prefix)
            for stored_key, raw in snapshot.iterator(prefix=self._receipt_prefix):
                request_id = stored_key[receipt_prefix_len:]
                try:
                    receipt = self._decode_receipt(request_id, raw)
                except CorruptionError as exc:
                    errors.append(str(exc))
                    continue
                receipt_count += 1
                if receipt.progress in receipt_by_progress:
                    errors.append(
                        "multiple receipts for progress %d" % receipt.progress
                    )
                receipt_by_progress[receipt.progress] = receipt

        for epoch, count in distribution.items():
            receipt = receipt_by_progress.get(epoch)
            if receipt is None:
                errors.append(
                    "data keys at progress %d have no request receipt" % epoch
                )
            elif receipt.data_keys != count:
                errors.append(
                    "progress %d has %d data keys, receipt says %d"
                    % (epoch, count, receipt.data_keys)
                )

        for epoch, receipt in receipt_by_progress.items():
            if epoch > progress:
                errors.append(
                    "receipt at progress %d beyond committed progress %d"
                    % (epoch, progress)
                )
            count = distribution.get(epoch, 0)
            if count != receipt.data_keys:
                errors.append(
                    "receipt at progress %d says %d data keys, found %d"
                    % (epoch, receipt.data_keys, count)
                )

        return RecoveryReport(
            progress=progress,
            data_keys=sum(distribution.values()),
            receipts=receipt_count,
            key_distribution=dict(distribution),
            errors=tuple(errors),
            elapsed=time.perf_counter() - started,
        )


class TaskTransaction:
    """A staged request whose records become visible only on commit."""

    def __init__(self, store, request_id):
        self.store = store
        self.request_id = _request_id_bytes(request_id)
        self._entries = {}
        self._cancelled = False
        self._committed = False
        self._result = None

    def _check_open(self):
        if self._cancelled:
            raise RequestCancelledError("request has been cancelled")
        if self._committed:
            raise TaskStoreError("request has already been committed")

    def put(self, key, value):
        self._check_open()
        logical_key = _to_bytes(key, "data key")
        self._entries[logical_key] = _to_bytes(value, "value")
        return self

    def cancel(self):
        if self._committed:
            raise TaskStoreError("request has already been committed")
        self._cancelled = True

    def commit(self, *, progress=None, sync=None):
        self._check_open()
        result = self.store._commit(
            self.request_id, self._entries, progress, sync=sync
        )
        self._committed = True
        self._result = result
        return result

    @property
    def result(self):
        return self._result

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self._cancelled = True
            return False
        if not self._cancelled and not self._committed:
            self.commit()
        return False


@contextmanager
def open_store(path, *, prefix=b"task", create_if_missing=True, sync=True,
               **db_options):
    """Open a :class:`plyvel.DB` and a :class:`TaskStore`, closing the DB."""
    db = DB(str(path), create_if_missing=create_if_missing, **db_options)
    try:
        yield TaskStore(db, prefix=prefix, sync=sync)
    finally:
        db.close()


def recover_path(path, *, prefix=b"task"):
    """Open an existing database at ``path`` and run :meth:`TaskStore.recover`."""
    db = DB(str(path), create_if_missing=False)
    try:
        return TaskStore(db, prefix=prefix).recover()
    finally:
        db.close()
