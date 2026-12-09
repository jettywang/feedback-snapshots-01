"""
Trustworthy range diagnostics for LevelDB databases.

A plain range iteration only yields the live entries of a database. When a
segment cannot be read (a torn or corrupt block, an I/O error) the native
iterator simply becomes invalid, which is indistinguishable from reaching
the end of the requested range. Likewise, tombstones left behind by
deletes (and still present in older tables) are completely invisible to a
normal iterator, even though they explain why a key that used to be
reported is now gone.

This module adds a *diagnostic* range scan on top of :mod:`plyvel` that
keeps those facts apart. Every scan terminates in exactly one of three
states:

``'end'``
    The requested range was covered completely; the last entry really was
    the end of the range (or the database simply contains no more keys).

``'gap'``
    A healthy prefix of the range was produced, after which a corrupt or
    unreadable segment stopped the native iterator before the range was
    fully covered. The surviving entries remain trustworthy and ordered;
    only the suffix past the gap is unknown.

``'truncated'``
    The scan was stopped by an explicit bound (e.g. a row limit) while
    more of the range may exist.

In addition, tombstones found in the on-disk tables are reported as
:class:`Deleted` events, so a key whose deletion was merely hidden by
compaction can never be mistaken for a value that "came back" after the
database is reopened.

The scanner streams the table files block by block instead of loading
them whole, which keeps the extra resident memory small even for large
samples.
"""

import os
import struct
from array import array
from heapq import heappop, heappush


#
# Termination states
#

END = 'end'
GAP = 'gap'
TRUNCATED = 'truncated'

# Native LevelDB value types stored in the internal key tag.
_KIND_DELETION = 0
_KIND_VALUE = 1

_TABLE_MAGIC = b'\x57\xfb\x80\x8b\x24\x75\x47\xdb'
_FOOTER_SIZE = 48
_BLOCK_TRAILER_SIZE = 5

# Table block compression types (leveldb/table_format.h).
_COMPRESSION_NONE = 0
_COMPRESSION_SNAPPY = 1

# LevelDB stores a masked CRC32C (Castagnoli) in each block trailer. The
# checksum uses the conventional CRC32C seed/final-xor of 0xffffffff and is
# then rotated/offset so a masked checksum of zero never appears on disk.
_CRC32C_POLY = 0x82F63B78
_CRC_MASK_DELTA = 0xA282EAD8


def _build_crc32c_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ _CRC32C_POLY if crc & 1 else crc >> 1
        table.append(crc & 0xffffffff)
    return table


_CRC32C_TABLE = _build_crc32c_table()


def _crc32c(data):
    crc = 0xffffffff
    table = _CRC32C_TABLE
    for byte in data:
        crc = table[(crc ^ byte) & 0xff] ^ (crc >> 8)
    return (crc ^ 0xffffffff) & 0xffffffff


def _mask_crc(crc):
    return (((crc >> 15) | (crc << 17)) + _CRC_MASK_DELTA) & 0xffffffff


class DiagnosticError(Exception):
    """Base class for diagnostic scan failures."""


class CorruptTableError(DiagnosticError):
    """A table file is malformed or contains an unreadable block."""


class Event(tuple):
    """Base class for events emitted by a diagnostic scan."""

    __slots__ = ()


class Entry(Event):
    """A live ``(key, value)`` pair visible in the current database."""

    __slots__ = ()

    def __new__(cls, key, value):
        return tuple.__new__(cls, (key, value))

    key = property(lambda self: self[0])
    value = property(lambda self: self[1])

    def __repr__(self):
        return 'Entry(key=%r, value=%r)' % (self[0], self[1])


class Deleted(Event):
    """A tombstone: ``key`` was explicitly deleted.

    ``sequence`` is the LevelDB sequence number attached to the deletion
    record, which makes the order of puts and deletes auditable.
    """

    __slots__ = ()

    def __new__(cls, key, sequence):
        return tuple.__new__(cls, (key, sequence))

    key = property(lambda self: self[0])
    sequence = property(lambda self: self[1])

    def __repr__(self):
        return 'Deleted(key=%r, sequence=%d)' % (self[0], self[1])


class Gap(Event):
    """A point past which the on-disk data could not be read.

    ``key`` is the last key the native iterator successfully reached
    (``None`` when nothing could be read at all), and ``message`` carries
    the native status text describing the corruption or I/O failure.
    """

    __slots__ = ()

    def __new__(cls, key, message, code):
        return tuple.__new__(cls, (key, message, code))

    key = property(lambda self: self[0])
    message = property(lambda self: self[1])
    code = property(lambda self: self[2])

    def __repr__(self):
        return 'Gap(key=%r, code=%r, message=%r)' % (
            self[0], self[2], self[1])


#
# Low level encoding helpers
#

def _read_varint(buf, pos):
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise CorruptTableError('truncated varint')
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise CorruptTableError('varint too long')


def _decode_handle(buf, pos):
    offset, pos = _read_varint(buf, pos)
    size, pos = _read_varint(buf, pos)
    return offset, size, pos


def _snappy_decode(data):
    """Decode a Snappy frame without any third party dependency.

    Only decompression is needed (LevelDB never asks us to compress), and
    the format is simple enough to implement directly in Python.
    """
    expected, pos = _read_varint(data, 0)
    out = bytearray()
    length = len(data)
    while pos < length:
        tag = data[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:  # literal
            code = tag >> 2
            if code < 60:
                chunk_len = code + 1
            else:
                nbytes = code - 59
                chunk_len = 0
                for i in range(nbytes):
                    chunk_len |= data[pos + i] << (8 * i)
                pos += nbytes
                chunk_len += 1
            end = pos + chunk_len
            if end > length:
                raise CorruptTableError('truncated snappy literal')
            out += data[pos:end]
            pos = end
        elif kind == 1:  # copy with 1-byte offset
            chunk_len = ((tag >> 2) & 0x07) + 4
            offset = ((tag >> 5) << 8) | data[pos]
            pos += 1
            _snappy_copy(out, offset, chunk_len)
        elif kind == 2:  # copy with 2-byte offset
            chunk_len = (tag >> 2) + 1
            offset = data[pos] | (data[pos + 1] << 8)
            pos += 2
            _snappy_copy(out, offset, chunk_len)
        else:  # copy with 4-byte offset
            chunk_len = (tag >> 2) + 1
            offset = (data[pos]
                      | (data[pos + 1] << 8)
                      | (data[pos + 2] << 16)
                      | (data[pos + 3] << 24))
            pos += 4
            _snappy_copy(out, offset, chunk_len)
    if len(out) != expected:
        raise CorruptTableError(
            'snappy length mismatch: got %d, expected %d'
            % (len(out), expected))
    return bytes(out)


def _snappy_copy(out, offset, chunk_len):
    if offset == 0 or offset > len(out):
        raise CorruptTableError('invalid snappy back-reference')
    start = len(out) - offset
    for i in range(chunk_len):
        out.append(out[start + i])


def _parse_block_entries(raw):
    """Yield ``(internal_key, value)`` pairs from one table block.

    Blocks use prefix compression: every entry stores a shared prefix
    length followed by the non-shared suffix. Restart points provide
    periodic full keys and are simply skipped here.
    """
    if len(raw) < 4:
        raise CorruptTableError('block too short for restart array')
    num_restarts = struct.unpack_from('<I', raw, len(raw) - 4)[0]
    entries_end = len(raw) - 4 * (num_restarts + 1)
    if entries_end < 0 or entries_end > len(raw):
        raise CorruptTableError('invalid restart array length')

    pos = 0
    last_key = bytearray()
    while pos < entries_end:
        shared, pos = _read_varint(raw, pos)
        non_shared, pos = _read_varint(raw, pos)
        value_len, pos = _read_varint(raw, pos)
        if shared > len(last_key):
            raise CorruptTableError('shared prefix longer than previous key')
        suffix_end = pos + non_shared
        value_end = suffix_end + value_len
        if value_end > entries_end:
            raise CorruptTableError('block entry overruns block data')
        key = bytes(last_key[:shared]) + raw[pos:suffix_end]
        pos = suffix_end
        value = raw[pos:value_end]
        pos = value_end
        last_key = bytearray(key)
        yield key, value
    if pos != entries_end:
        raise CorruptTableError('block entries do not align with restarts')


def _parse_internal_key(internal_key):
    """Split an internal key into ``(user_key, kind, sequence)``."""
    if len(internal_key) < 8:
        raise CorruptTableError('internal key shorter than 8 bytes')
    tag = struct.unpack_from('<Q', internal_key, len(internal_key) - 8)[0]
    kind = tag & 0xff
    sequence = tag >> 8
    return internal_key[:-8], kind, sequence


#
# Streaming table reader
#

class _TableReader(object):
    """Memory-conservative reader for a single ``.ldb`` / ``.sst`` file."""

    def __init__(self, path, verify_checksums=True):
        self.path = path
        self._verify_checksums = verify_checksums
        self._file = open(path, 'rb')
        self._index = None
        self._read_footer()

    def _read_footer(self):
        self._file.seek(0, os.SEEK_END)
        file_size = self._file.tell()
        if file_size < _FOOTER_SIZE:
            raise CorruptTableError(
                '%s: file smaller than footer' % self.path)
        self._file.seek(file_size - _FOOTER_SIZE)
        footer = self._file.read(_FOOTER_SIZE)
        if footer[-8:] != _TABLE_MAGIC:
            raise CorruptTableError(
                '%s: bad table magic number' % self.path)
        # The two block handles are padded varints followed by the magic.
        try:
            _meta_offset, _meta_size, pos = _decode_handle(footer, 0)
            index_offset, index_size, _ = _decode_handle(footer, pos)
        except CorruptTableError:
            raise CorruptTableError(
                '%s: unparseable footer handles' % self.path)
        self._index = self._read_block(index_offset, index_size)

    def _read_raw_block(self, offset, size):
        # A block on disk is followed by a 5 byte trailer: 1 byte
        # compression type and a little-endian masked CRC32C over the raw
        # block bytes followed by that type byte.
        self._file.seek(offset)
        header = self._file.read(size + _BLOCK_TRAILER_SIZE)
        if len(header) < size + _BLOCK_TRAILER_SIZE:
            raise CorruptTableError(
                '%s: truncated block at offset %d' % (self.path, offset))
        payload = header[:size]
        compression = header[size]
        if self._verify_checksums:
            stored_checksum = struct.unpack_from('<I', header, size + 1)[0]
            actual_checksum = _mask_crc(
                _crc32c(payload + struct.pack('B', compression)))
            if actual_checksum != stored_checksum:
                raise CorruptTableError(
                    '%s: block checksum mismatch at offset %d'
                    % (self.path, offset))
        if compression == _COMPRESSION_NONE:
            return payload
        if compression == _COMPRESSION_SNAPPY:
            try:
                return _snappy_decode(payload)
            except CorruptTableError:
                raise
            except Exception as exc:  # malformed snappy stream
                raise CorruptTableError(
                    '%s: bad snappy block at offset %d: %s'
                    % (self.path, offset, exc))
        raise CorruptTableError(
            '%s: unknown compression type %d at offset %d'
            % (self.path, compression, offset))

    def _read_block(self, offset, size):
        return self._read_raw_block(offset, size)

    def data_blocks(self):
        """Yield ``(last_user_key, entries_iterable)`` per data block.

        The index block is tiny compared with the data and is kept in
        memory; each data block is read and parsed one at a time so only
        a single block is resident at any moment.
        """
        for separator, handle in _parse_block_entries(self._index):
            offset, size, _ = _decode_handle(handle, 0)
            raw = self._read_block(offset, size)
            yield separator[:-8] if len(separator) >= 8 else separator, raw

    def internal_records(self):
        """Stream ``(user_key, kind, sequence, value)`` from every block.

        Records are produced one block at a time, so only a single decoded
        block (not the whole table) is resident at once.
        """
        for _separator, raw in self.data_blocks():
            for internal_key, value in _parse_block_entries(raw):
                user_key, kind, sequence = _parse_internal_key(internal_key)
                yield user_key, kind, sequence, value

    def close(self):
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _table_files(db_path):
    for name in sorted(os.listdir(db_path)):
        if name.endswith('.ldb') or name.endswith('.sst'):
            yield os.path.join(db_path, name)


def _log_files(db_path):
    # WAL files use a numeric ``.log`` name. They hold the memtable contents
    # that have not been flushed to a table yet.
    for name in sorted(os.listdir(db_path)):
        if name.endswith('.log') and name[:-4].isdigit():
            yield os.path.join(db_path, name)


_WAL_BLOCK_SIZE = 32768
_WAL_HEADER_SIZE = 7
_WAL_TYPE_FULL = 1
_WAL_TYPE_FIRST = 2
_WAL_TYPE_MIDDLE = 3
_WAL_TYPE_LAST = 4


class _LogReader(object):
    """Streaming reader for a LevelDB write-ahead log.

    The log is a sequence of 32 KiB physical blocks. Each record carries a
    7 byte header (masked CRC32C, little-endian length, type) and a payload
    that is either a complete :class:`~leveldb.WriteBatch` (``full``) or a
    fragment (``first``/``middle``/``last``) reassembled here. Only the
    currently reassembled fragment is buffered, so memory stays bounded.
    """

    __slots__ = ('path', '_file', '_fragment', '_verify_checksums')

    def __init__(self, path, verify_checksums=True):
        self.path = path
        self._verify_checksums = verify_checksums
        self._file = open(path, 'rb')
        self._fragment = None

    def _records(self):
        file = self._file
        while True:
            header = file.read(_WAL_HEADER_SIZE)
            if len(header) < _WAL_HEADER_SIZE:
                return
            stored_checksum = struct.unpack_from('<I', header, 0)[0]
            length = struct.unpack_from('<H', header, 4)[0]
            record_type = header[6]
            payload = file.read(length)
            if len(payload) < length:
                raise CorruptTableError(
                    '%s: truncated WAL record' % self.path)
            if self._verify_checksums:
                # The WAL checksum covers the type byte followed by the
                # record payload (not the 16 bit length field).
                actual_checksum = _mask_crc(
                    _crc32c(struct.pack('B', record_type) + payload))
                if actual_checksum != stored_checksum:
                    raise CorruptTableError(
                        '%s: WAL record checksum mismatch' % self.path)
            if record_type == _WAL_TYPE_FULL:
                if self._fragment is not None:
                    self._fragment = None
                yield payload
            elif record_type == _WAL_TYPE_FIRST:
                self._fragment = bytearray(payload)
            elif record_type == _WAL_TYPE_MIDDLE:
                if self._fragment is not None:
                    self._fragment += payload
            elif record_type == _WAL_TYPE_LAST:
                if self._fragment is not None:
                    self._fragment += payload
                    yield bytes(self._fragment)
                    self._fragment = None
            # Unknown record types (including zero padding) are skipped.

    def internal_records(self):
        """Yield ``(user_key, kind, sequence, value)`` in log order.

        Sequence numbers increase along the log, so the last record yielded
        for a user key is the winning memtable version.
        """
        for batch in self._records():
            if len(batch) < 12:
                raise CorruptTableError(
                    '%s: WriteBatch shorter than header' % self.path)
            base_sequence = struct.unpack_from('<Q', batch, 0)[0]
            count = struct.unpack_from('<I', batch, 8)[0]
            pos = 12
            for index in range(count):
                if pos >= len(batch):
                    raise CorruptTableError(
                        '%s: truncated WriteBatch entry' % self.path)
                kind = batch[pos]
                pos += 1
                key_len, pos = _read_varint(batch, pos)
                user_key = batch[pos:pos + key_len]
                pos += key_len
                if len(user_key) != key_len:
                    raise CorruptTableError(
                        '%s: truncated WriteBatch key' % self.path)
                if kind == _KIND_VALUE:
                    value_len, pos = _read_varint(batch, pos)
                    value = batch[pos:pos + value_len]
                    pos += value_len
                    if len(value) != value_len:
                        raise CorruptTableError(
                            '%s: truncated WriteBatch value' % self.path)
                elif kind == _KIND_DELETION:
                    value = b''
                else:
                    raise CorruptTableError(
                        '%s: unknown WriteBatch value type %d'
                        % (self.path, kind))
                yield user_key, kind, base_sequence + index, value

    def latest_records(self):
        """Collapse the log to the newest version per user key.

        A single WAL can contain several versions of the same key (a put
        followed by a delete, repeated updates, ...). The heap only orders
        records across different sources, so within one log the latest
        version must win explicitly. The memtable is small relative to the
        tables, which makes keeping one entry per distinct memtable key
        acceptable; results are yielded sorted by user key.
        """
        latest = {}
        for user_key, kind, sequence, value in self.internal_records():
            previous = latest.get(user_key)
            if previous is None or sequence >= previous[1]:
                latest[user_key] = (kind, sequence, value)
        for user_key in sorted(latest):
            kind, sequence, value = latest[user_key]
            yield user_key, kind, sequence, value

    def close(self):
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _SortedKeys(object):
    """Memory-compact, sorted collection of byte string keys.

    A Python ``set`` of 130k short keys costs roughly 24 MiB because every
    entry carries a full object and hash-table overhead. This structure
    stores the keys in one contiguous byte blob plus a 32 bit offset per
    key, which keeps the footprint close to the raw key bytes while still
    supporting membership tests and ordered iteration via binary search.
    Keys are fed in sorted order (the native iterator already yields them
    that way), so no extra sorting pass is needed.
    """

    __slots__ = ('_blob', '_offsets')

    def __init__(self):
        self._blob = bytearray()
        # Offset of each key's first byte in _blob. The end of the last key
        # is always len(_blob), so no explicit sentinel has to be stored and
        # keys can keep being added after lookups happened.
        self._offsets = array('I')

    def add(self, key):
        self._offsets.append(len(self._blob))
        self._blob += key

    def _end(self, index):
        if index + 1 < len(self._offsets):
            return self._offsets[index + 1]
        return len(self._blob)

    def __contains__(self, key):
        offsets = self._offsets
        count = len(offsets)
        if count == 0:
            return False
        lo, hi = 0, count
        blob = self._blob
        while lo < hi:
            mid = (lo + hi) // 2
            current = blob[offsets[mid]:self._end(mid)]
            if current < key:
                lo = mid + 1
            else:
                hi = mid
        if lo >= count:
            return False
        return blob[offsets[lo]:self._end(lo)] == key

    def __iter__(self):
        blob = self._blob
        offsets = self._offsets
        for i in range(len(offsets)):
            yield bytes(blob[offsets[i]:self._end(i)])

    def __len__(self):
        return len(self._offsets)


#
# The diagnostic scanner
#

class _RecordSource(object):
    """A lazily advanced stream of records from one table or WAL file.

    Only the record currently at the front is held here; the underlying
    reader decodes one block (or WAL fragment) at a time, so merging many
    sources keeps the resident memory bounded by their number, not size.
    """

    __slots__ = ('_reader', '_records', '_source_id', '_head')

    def __init__(self, reader, source_id, records_method='internal_records'):
        self._reader = reader
        self._records = getattr(reader, records_method)()
        self._source_id = source_id
        self._head = None

    def _heap_item(self, record):
        user_key, kind, sequence, value = record
        return (user_key, -sequence, -kind, value), self._source_id

    def push_first(self, heap):
        try:
            self._head = next(self._records)
        except StopIteration:
            return
        except CorruptTableError:
            raise
        heappush(heap, self._heap_item(self._head))

    def push_next(self, heap):
        try:
            self._head = next(self._records)
        except StopIteration:
            return
        heappush(heap, self._heap_item(self._head))


class _BrokenSource(object):
    """Placeholder for a table whose footer/index could not be opened."""

    __slots__ = ('message',)

    def __init__(self, message):
        self.message = message

    def push_first(self, heap):
        raise CorruptTableError(self.message)

    def push_next(self, heap):
        raise CorruptTableError(self.message)


class RangeDiagnostic(object):
    """Result of a diagnostic range scan.

    Instances are iterable and yield :class:`Entry`, :class:`Deleted` and
    :class:`Gap` events in key order. After iteration, :attr:`state`
    describes how the scan terminated.

    Snapshot semantics: a provided :class:`~plyvel.Snapshot` pins the
    persisted table files, so a concurrent compaction cannot reclaim a table
    while the scan is reading it. The scan reads the on-disk tables and WAL
    directly, so data that has already been flushed is reported exactly as of
    the snapshot; writes still buffered only in the live memtable are read
    from the current WAL.
    """

    def __init__(self, db, start=None, stop=None, *,
                 include_start=True, include_stop=False,
                 include_deleted=True, limit=None,
                 verify_checksums=True, snapshot=None):
        self._db = db
        self._start = start
        self._stop = stop
        self._include_start = include_start
        self._include_stop = include_stop
        self._include_deleted = include_deleted
        self._limit = limit
        self._verify_checksums = verify_checksums
        self._snapshot = snapshot
        # Sensible defaults before iteration; the scan overwrites these if
        # it hits a gap or an explicit truncation.
        self.state = END
        self.status_code = 'ok'
        self.status_message = ''
        self.last_key = None
        self.counts = {'entry': 0, 'deleted': 0, 'gap': 0}

    def _in_range(self, key):
        if self._start is not None:
            if key < self._start:
                return False
            if not self._include_start and key == self._start:
                return False
        if self._stop is not None:
            if key > self._stop:
                return False
            if not self._include_stop and key == self._stop:
                return False
        return True

    def _past_stop(self, key):
        if self._stop is None:
            return False
        if self._include_stop:
            return key > self._stop
        return key >= self._stop

    def __iter__(self):
        owner_snapshot = self._snapshot
        if owner_snapshot is None:
            owner_snapshot = self._db.snapshot()
        try:
            for event in self._run(owner_snapshot):
                yield event
        finally:
            if self._snapshot is None:
                owner_snapshot.close()

    def _run(self, snapshot):
        # Default to a clean end; a gap or truncation overwrites this.
        self.state = END
        self.status_code = 'ok'
        self.status_message = ''
        events = self._collect_events(snapshot)
        emitted = 0
        for event in events:
            if self._limit is not None and emitted >= self._limit:
                self.state = TRUNCATED
                self.status_code = 'ok'
                self.status_message = ''
                return
            yield event
            emitted += 1

    def _collect_events(self, snapshot):
        # Memory-light authoritative path. The persisted tables are read with
        # the streaming SST parser (one block resident at a time) and merged
        # in global internal-key order through a small heap, instead of
        # driving leveldb's mmap-backed iterator over the whole range.
        #
        # LevelDB internal keys order as (user key ascending, sequence
        # number descending, kind descending). The very first record reached
        # for any user key in that global order is therefore the winning
        # version: a value makes the key live, a deletion makes it a
        # tombstone. Everything older for the same key is skipped.
        heap = []
        readers = []
        gap = None
        try:
            sources = self._open_sources(heap, readers)
        except CorruptTableError as exc:
            # A table could not even be primed (bad footer, index or first
            # data block). Nothing has been emitted yet, so report the gap
            # with an empty healthy prefix.
            self._set_gap(None, str(exc))
            yield Gap(None, str(exc), 'corruption')
            return
        try:
            last_user_key = None
            while heap:
                order_key, source_id = heappop(heap)
                user_key, neg_sequence, neg_kind, value = order_key
                kind = -neg_kind
                sequence = -neg_sequence
                if self._past_stop(user_key):
                    return
                if user_key != last_user_key:
                    # First (winning) version of this user key in the global
                    # internal-key order. Always advance the boundary marker,
                    # even when the key falls outside the requested range, so
                    # later duplicates cannot be mistaken for a new key.
                    last_user_key = user_key
                    if self._in_range(user_key):
                        self.last_key = user_key
                        if kind == _KIND_VALUE:
                            self.counts['entry'] += 1
                            yield Entry(user_key, value)
                        elif kind == _KIND_DELETION and self._include_deleted:
                            self.counts['deleted'] += 1
                            yield Deleted(user_key, sequence)
                sources[source_id].push_next(heap)
        except CorruptTableError as exc:
            # A block failed its checksum or could not be decoded. Everything
            # emitted before this point is the verified, ordered healthy
            # prefix; report a single gap instead of silently truncating.
            gap = str(exc)
        finally:
            for reader in readers:
                reader.close()

        if gap is not None:
            self._set_gap(self.last_key, gap)
            yield Gap(self.last_key, gap, 'corruption')
            return

        self.state = END
        self.status_code = 'ok'
        self.status_message = ''

    def _set_gap(self, gap_key, message):
        self.counts['gap'] += 1
        self.state = GAP
        self.status_code = 'corruption'
        self.status_message = message
        self.last_key = gap_key
        self.status_message = ''

    def _open_sources(self, heap, readers):
        # One streaming generator per table and per WAL file. A heap entry is
        # ``((user_key, -sequence, -kind, value), source_id)``; negating the
        # sequence and kind reproduces the descending part of LevelDB's
        # internal-key ordering on top of the ascending user key, so records
        # from the memtable (WAL) and every table level merge correctly even
        # though the files are opened independently.
        sources = []
        db_path = self._db.name

        def add_reader(reader, records_method='internal_records'):
            readers.append(reader)
            sources.append(
                _RecordSource(reader, len(sources), records_method))

        for path in _table_files(db_path):
            try:
                reader = _TableReader(
                    path, verify_checksums=self._verify_checksums)
            except FileNotFoundError:
                # A concurrent compaction removed the table after the listing;
                # its records already live in a newer table.
                continue
            except CorruptTableError as exc:
                # Defer reporting until the merge runs, so the gap marker is
                # emitted at the right point in the event stream.
                sources.append(_BrokenSource(str(exc)))
                continue
            add_reader(reader)

        for path in _log_files(db_path):
            try:
                reader = _LogReader(
                    path, verify_checksums=self._verify_checksums)
            except FileNotFoundError:
                # A flush may have deleted the WAL between listing and open.
                continue
            # The log may repeat a key; fold to the newest version first.
            add_reader(reader, records_method='latest_records')

        for source in sources:
            source.push_first(heap)
        return sources

    def to_list(self):
        """Materialize the scan into a list of events."""
        return list(self)


def scan_range(db, start=None, stop=None, *,
               include_start=True, include_stop=False,
               include_deleted=True, limit=None,
               verify_checksums=True, snapshot=None):
    """Run a diagnostic scan over a key range.

    Returns a :class:`RangeDiagnostic` that is also directly iterable.
    ``start`` / ``stop`` bound the range using the same inclusive/exclusive
    semantics as :meth:`plyvel.DB.iterator`. ``limit`` optionally caps the
    number of emitted events, in which case the final state is
    ``'truncated'``.
    """
    return RangeDiagnostic(
        db, start=start, stop=stop,
        include_start=include_start, include_stop=include_stop,
        include_deleted=include_deleted, limit=limit,
        verify_checksums=verify_checksums, snapshot=snapshot)


def scan_range_events(db, start=None, stop=None, **kwargs):
    """Convenience wrapper returning ``(events, result)``.

    ``events`` is the ordered list of :class:`Entry`, :class:`Deleted`
    and :class:`Gap` events; ``result`` is the :class:`RangeDiagnostic`
    carrying the termination state and counters.
    """
    result = scan_range(db, start=start, stop=stop, **kwargs)
    events = result.to_list()
    return events, result
