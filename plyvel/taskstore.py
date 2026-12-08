"""Atomic, idempotent task checkpoints on top of a Plyvel database.

A task step is committed as a single LevelDB write batch containing all data
keys for that step, the new progress value, and a receipt for the caller's
request id.  The receipt is the durable acknowledgement used to make retries
idempotent.
"""

import json
import threading
import time
import weakref
from dataclasses import dataclass

from ._plyvel import CorruptionError, DB, Error


class TaskStoreError(Error):
    """Base error for task store operations."""


class RequestCancelledError(TaskStoreError):
    """Raised when a cancelled request is committed."""


@dataclass(frozen=True)
class CommitResult:
    """Outcome of a task commit."""

    request_id: bytes
    progress: int
    request_progress: int
    data_keys: int
    duplicate: bool
    wrote: bool
    elapsed: float

    @property
    def committed(self):
        return True


@dataclass(frozen=True)
class RequestReceipt:
    """Durable receipt for a committed request id."""

    request_id: bytes
    progress: int
    data_keys: int


@dataclass(frozen=True)
class Record:
    """A data record read from the task sequence."""

    progress: int
    key: bytes
    value: bytes


@dataclass(frozen=True)
class TaskState:
    """A consistent snapshot of progress and data records."""

    progress: int
    records: tuple
    data_keys: int


@dataclass(frozen=True)
class RecoveryReport:
    """Result of scanning a database for batch consistency."""

    progress: int
    data_keys: int
    receipts: int
    key_distribution: dict
    errors: tuple
    elapsed: float

    @property
    def consistent(self):
        return not self.errors


_PROGRESS_DIGITS = 12
_MAX_PROGRESS = 10 ** _PROGRESS_DIGITS - 1

_LOCK_REGISTRY = weakref.WeakValueDictionary()
_REGISTRY_GUARD = threading.Lock()


def _shared_lock(db, prefix):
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
    raise TypeError("request_id must be bytes, str, int, or a bytes-like object")


def _progress_prefix(progress):
    return ("%0*d" % (_PROGRESS_DIGITS, progress)).encode("ascii")


def _decode_progress(raw):
    try:
        progress = int(raw)
    except (TypeError, ValueError):
        raise CorruptionError("invalid task progress value: %r" % (raw,))
    if progress < 0 or progress > _MAX_PROGRESS:
        raise CorruptionError("task progress out of range: %r" % (raw,))
    return progress


class TaskStore:
    """Store task steps as atomic local write batches.

    All data keys, the progress key, and the request receipt are written with
    one ``DB.write_batch(sync=...)`` call.  A retry of an already committed
    request id returns the stored receipt without issuing another native
    write.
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
            payload = json.loads(raw.decode("ascii"))
            version = payload["v"]
            progress = payload["p"]
            data_keys = payload["n"]
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError):
            raise CorruptionError("invalid request receipt for %r" % (request_id,))
        if version != 1:
            raise CorruptionError("unsupported request receipt version")
        if type(progress) is not int or not 0 <= progress <= _MAX_PROGRESS:
            raise CorruptionError("invalid progress in request receipt")
        if type(data_keys) is not int or data_keys < 0:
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
        batch.write()

    def _commit(self, request_id, entries, progress):
        request_id = _request_id_bytes(request_id)
        started = time.perf_counter()

        with self._lock:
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
                )

            if progress is None:
                request_progress = current + 1
            else:
                if type(progress) is not int:
                    raise TypeError("progress must be an integer")
                if not current + 1 <= progress <= _MAX_PROGRESS:
                    raise ValueError(
                        "progress must be greater than the current progress"
                    )
                request_progress = progress

            request_progress_prefix = _progress_prefix(request_progress)
            batch = self.db.write_batch(sync=self.sync)
            for logical_key, value in entries.items():
                batch.put(
                    self._data_prefix + request_progress_prefix + b"/" + logical_key,
                    value,
                )
            batch.put(
                self._progress_key,
                str(request_progress).encode("ascii"),
            )
            batch.put(
                self._receipt_key(request_id),
                self._encode_receipt(
                    request_id, request_progress, len(entries)
                ),
            )
            self._write(batch)

        return CommitResult(
            request_id=request_id,
            progress=request_progress,
            request_progress=request_progress,
            data_keys=len(entries),
            duplicate=False,
            wrote=True,
            elapsed=time.perf_counter() - started,
        )

    def commit(self, request_id, records, *, progress=None):
        """Atomically commit a request, or return its existing receipt.

        ``records`` is a mapping or an iterable of ``(key, value)`` pairs.
        Reusing ``request_id`` never writes again and never advances progress.
        """
        entries = self._normalize_records(records)
        return self._commit(request_id, entries, progress)

    apply = commit

    def request(self, request_id):
        """Return a cancellable transaction for ``request_id``."""
        return TaskTransaction(self, request_id)

    def begin(self, request_id):
        return self.request(request_id)

    def receipt(self, request_id):
        """Return the durable receipt for ``request_id``, if present."""
        return self._read_receipt(_request_id_bytes(request_id))

    def is_committed(self, request_id):
        return self.receipt(request_id) is not None

    @property
    def progress(self):
        return self._read_progress()

    def _iter_records(self, snapshot):
        for stored_key, value in snapshot.iterator(prefix=self._data_prefix):
            record = self._record_from_stored_key(stored_key, value)
            if record is None:
                raise CorruptionError("malformed task data key: %r" % (stored_key,))
            yield record

    def _record_from_stored_key(self, stored_key, value):
        suffix = stored_key[len(self._data_prefix):]
        separator = suffix.find(b"/")
        if separator <= 0:
            return None
        try:
            progress = int(suffix[:separator])
        except ValueError:
            return None
        if progress < 0 or progress > _MAX_PROGRESS:
            return None
        return Record(
            progress=progress,
            key=suffix[separator + 1:],
            value=value,
        )

    def state(self):
        """Read a consistent snapshot of progress and the data sequence."""
        with self.db.snapshot() as snapshot:
            progress = _decode_progress(snapshot.get(self._progress_key) or b"0")
            records = tuple(self._iter_records(snapshot))
        return TaskState(
            progress=progress,
            records=records,
            data_keys=len(records),
        )

    read_state = state

    def iter_records(self):
        """Return a snapshot-based iterator over the data sequence."""
        snapshot = self.db.snapshot()
        try:
            records = tuple(self._iter_records(snapshot))
        finally:
            snapshot.close()
        return iter(records)

    def recover(self):
        """Scan all task keys and verify that batches are internally complete."""
        started = time.perf_counter()
        errors = []
        distribution = {}
        receipts = {}
        receipt_data_keys = {}

        with self.db.snapshot() as snapshot:
            progress = _decode_progress(snapshot.get(self._progress_key) or b"0")

            for stored_key, value in snapshot.iterator(prefix=self._data_prefix):
                record = self._record_from_stored_key(stored_key, value)
                if record is None:
                    errors.append("malformed data key: %r" % (stored_key,))
                    continue
                record_progress = record.progress
                if record_progress > progress:
                    errors.append(
                        "data key at progress %d beyond committed progress %d"
                        % (record_progress, progress)
                    )
                distribution[record_progress] = (
                    distribution.get(record_progress, 0) + 1
                )

            receipt_prefix_len = len(self._receipt_prefix)
            for stored_key, raw in snapshot.iterator(prefix=self._receipt_prefix):
                request_id = stored_key[receipt_prefix_len:]
                try:
                    receipt = self._decode_receipt(request_id, raw)
                except CorruptionError as exc:
                    errors.append(str(exc))
                    continue
                if receipt.progress in receipts:
                    errors.append(
                        "multiple receipts for progress %d" % receipt.progress
                    )
                receipts[receipt.progress] = receipt
                receipt_data_keys[receipt.progress] = receipt.data_keys

        for record_progress, count in distribution.items():
            expected = receipt_data_keys.get(record_progress)
            if expected is None:
                errors.append(
                    "data keys at progress %d have no request receipt"
                    % record_progress
                )
            elif expected != count:
                errors.append(
                    "progress %d has %d data keys, receipt says %d"
                    % (record_progress, count, expected)
                )

        for receipt_progress, count in receipt_data_keys.items():
            if receipt_progress > progress:
                errors.append(
                    "receipt at progress %d beyond committed progress %d"
                    % (receipt_progress, progress)
                )
            if distribution.get(receipt_progress, 0) != count:
                errors.append(
                    "receipt at progress %d says %d data keys, found %d"
                    % (receipt_progress, count, distribution.get(receipt_progress, 0))
                )

        return RecoveryReport(
            progress=progress,
            data_keys=sum(distribution.values()),
            receipts=len(receipts),
            key_distribution=dict(distribution),
            errors=tuple(errors),
            elapsed=time.perf_counter() - started,
        )


class TaskTransaction:
    """A staged request that only becomes visible on commit."""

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

    def commit(self, *, progress=None):
        self._check_open()
        result = self.store._commit(self.request_id, self._entries, progress)
        self._committed = True
        self._result = result
        return result

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self._cancelled = True
            return False
        if not self._cancelled and not self._committed:
            self.commit()
        return False
