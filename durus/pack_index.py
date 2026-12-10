"""
A compact, crash-tolerant index for Shelf files.

The index is stored next to the shelf file with an ".idx" suffix.  It maps
object ids to the positions of their current records in the shelf file.  The
mapping only covers a prefix of the shelf file ("covered_size").  Any
transactions past that point are read normally when the Shelf is opened, so a
stale index is always safe.

Each index file starts with a fixed size header and is followed by an array of
big-endian 64 bit positions.  The array is indexed by object id.  A position
of 2**64-1 means that the object has no record in the file.  Keeping the array
out of memory is important for large databases, both while opening and while
packing.
"""
from durus.utils import int8_to_str
import mmap
import os
import struct
import tempfile

MAGIC = b'SHELFIDX1\n'
BLANK = 2 ** 64 - 1
HEADER_FORMAT = '>10s5Q'
HEADER_SIZE = 128
# magic, source device, source inode, covered size, capacity, count
assert struct.calcsize(HEADER_FORMAT) <= HEADER_SIZE


class IndexError_(Exception):
    pass


class Header(object):
    __slots__ = ('source_dev', 'source_ino', 'covered_size', 'capacity',
                 'count')

    def __init__(self, source_dev=0, source_ino=0, covered_size=0,
                 capacity=0, count=0):
        self.source_dev = source_dev
        self.source_ino = source_ino
        self.covered_size = covered_size
        self.capacity = capacity
        self.count = count

    def pack(self):
        return struct.pack(
            HEADER_FORMAT, MAGIC, self.source_dev, self.source_ino,
            self.covered_size, self.capacity, self.count).ljust(
                HEADER_SIZE, b'\0')

    @classmethod
    def unpack(cls, data):
        values = struct.unpack(HEADER_FORMAT, data[:struct.calcsize(
            HEADER_FORMAT)])
        if values[0] != MAGIC:
            raise IndexError_('bad index magic')
        result = cls()
        (result.source_dev, result.source_ino, result.covered_size,
         result.capacity, result.count) = values[1:]
        return result


def _stat_key(path):
    s = os.stat(path)
    return s.st_dev, s.st_ino


class MappedIndex(object):
    """A read-only index backed by an mmap of an index file."""
    def __init__(self, path, source_path=None):
        self.path = path
        self._file = open(path, 'rb')
        try:
            size = os.fstat(self._file.fileno()).st_size
            if size < HEADER_SIZE:
                raise IndexError_('short index')
            self._map = mmap.mmap(
                self._file.fileno(), 0, access=mmap.ACCESS_READ)
            self.header = Header.unpack(self._map[:HEADER_SIZE])
            end = HEADER_SIZE + 8 * self.header.capacity
            if size < end:
                raise IndexError_('short index array')
            if source_path is not None:
                dev, ino = _stat_key(source_path)
                if (dev, ino) != (self.header.source_dev,
                                  self.header.source_ino):
                    raise IndexError_('index is for another file')
                if os.path.getsize(source_path) < self.header.covered_size:
                    raise IndexError_('index is past the end of the file')
        except Exception:
            self._file.close()
            raise

    def get(self, oid):
        j = int(oid) if isinstance(oid, int) else int(oid.hex(), 16)
        if 0 <= j < self.header.capacity:
            start = HEADER_SIZE + 8 * j
            value = struct.unpack_from('>Q', self._map, start)[0]
            if value != BLANK and value < self.header.covered_size:
                return value
        return None

    def items(self):
        start = HEADER_SIZE
        end = start + 8 * self.header.capacity
        data = self._map
        covered = self.header.covered_size
        for j in range(self.header.capacity):
            value = struct.unpack_from('>Q', data, start + 8 * j)[0]
            if value != BLANK and value < covered:
                yield int8_to_str(j), value

    def __len__(self):
        return self.header.count

    @property
    def capacity(self):
        return self.header.capacity

    def close(self):
        m = getattr(self, '_map', None)
        if m is not None:
            m.close()
            self._map = None
        f = getattr(self, '_file', None)
        if f is not None:
            f.close()
            self._file = None


def load(path, source_path):
    """Return a MappedIndex, or None if there is no usable index."""
    if not path or not os.path.exists(path):
        return None
    try:
        return MappedIndex(path, source_path=source_path)
    except (IOError, OSError, IndexError_, ValueError):
        return None


class WritableMappedIndex(object):
    """A writable index stored in a temporary file.

    The index is filled through an mmap so that the amount of anonymous
    memory needed does not grow with the number of objects.  The header is
    only valid once flush() or finish() has been called.
    """
    def __init__(self, path, capacity=None, source_dev=0, source_ino=0):
        if capacity is None:
            existing = os.path.exists(path) and os.path.getsize(path) > 0
            if existing:
                self.path = path
                self._file = open(path, 'r+b')
                self._map = mmap.mmap(self._file.fileno(), 0)
                self._closed = False
                try:
                    self.header = Header.unpack(self._map[:HEADER_SIZE])
                except IndexError_:
                    # The previous attempt died before publishing a header.
                    # Nothing has been checkpointed for this index yet.
                    size = len(self._map)
                    capacity = max((size - HEADER_SIZE) // 8, 0)
                    self.header = Header(capacity=capacity)
                    self._blank(HEADER_SIZE, HEADER_SIZE + 8 * capacity)
                    self.flush_header()
                return
            capacity = 1024
        self.path = path
        self.header = Header(
            source_dev=source_dev, source_ino=source_ino, covered_size=0,
            capacity=max(capacity, 0), count=0)
        self._file = open(path, 'w+b')
        self._file.truncate(HEADER_SIZE + 8 * self.header.capacity)
        self._map = mmap.mmap(self._file.fileno(), 0)
        self._blank(HEADER_SIZE, HEADER_SIZE + 8 * self.header.capacity)
        self._closed = False

    def flush_header(self):
        self._map[0:HEADER_SIZE] = self.header.pack()
        self._map.flush()
        self._file.flush()

    def _blank(self, start, end):
        chunk = b'\xff' * (1024 * 1024)
        while start < end:
            n = min(len(chunk), end - start)
            self._map[start:start + n] = chunk[:n]
            start += n

    def grow(self, capacity):
        if capacity <= self.header.capacity:
            return
        old_capacity = self.header.capacity
        self._map.close()
        self.header.capacity = capacity
        self._file.truncate(HEADER_SIZE + 8 * capacity)
        self._map = mmap.mmap(self._file.fileno(), 0)
        self._blank(HEADER_SIZE + 8 * old_capacity,
                    HEADER_SIZE + 8 * capacity)

    def get(self, oid):
        j = int(oid) if isinstance(oid, int) else int(oid.hex(), 16)
        if 0 <= j < self.header.capacity:
            value = struct.unpack_from(
                '>Q', self._map, HEADER_SIZE + 8 * j)[0]
            if value != BLANK and value < self.header.covered_size:
                return value
        return None

    def set(self, oid, position):
        j = int(oid) if isinstance(oid, int) else int(oid.hex(), 16)
        if j >= self.header.capacity:
            self.grow(max(j + 1, int(self.header.capacity * 1.25) + 1))
        start = HEADER_SIZE + 8 * j
        if struct.unpack_from('>Q', self._map, start)[0] == BLANK:
            self.header.count += 1
        struct.pack_into('>Q', self._map, start, position)

    def items(self):
        covered = self.header.covered_size
        for j in range(self.header.capacity):
            start = HEADER_SIZE + 8 * j
            value = struct.unpack_from('>Q', self._map, start)[0]
            if value != BLANK and value < covered:
                yield int8_to_str(j), value

    def __len__(self):
        return self.header.count

    def _count(self):
        count = 0
        covered = self.header.covered_size
        for j in range(self.header.capacity):
            start = HEADER_SIZE + 8 * j
            value = struct.unpack_from('>Q', self._map, start)[0]
            if value != BLANK and value < covered:
                count += 1
        return count

    def finish(self, dest_path, covered_size):
        """Flush and atomically move the index to dest_path."""
        self.header.covered_size = covered_size
        self.header.count = self._count()
        self.flush_header()
        self._map.flush()
        self._file.flush()
        os.fsync(self._file.fileno())
        self._map.close()
        self._map = None
        self._file.close()
        self._file = None
        self._closed = True
        os.replace(self.path, dest_path)
        directory = os.path.dirname(dest_path) or '.'
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._map is not None:
            self._map.close()
            self._map = None
        if self._file is not None:
            self._file.close()
            self._file = None

    def discard(self):
        self.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


def read_state(path):
    """Read a pack state file.  Return None if it is missing or invalid.

    The state is rewritten at most once per checkpoint, so a torn or partial
    file simply means that the pack starts over from the retained journal.
    """
    try:
        import pickle
        with open(path, 'rb') as fp:
            state = pickle.load(fp)
        if not isinstance(state, dict):
            return None
        version = state.get('version')
        if version == 2:
            if (state.get('phase') not in ('base', 'tail', 'handoff') or
                    not isinstance(state.get('covered'), int)):
                return None
        elif version == 1:
            if not isinstance(state.get('covered_size'), int):
                return None
            if not isinstance(state.get('frontier'), list):
                return None
        else:
            return None
        return state
    except Exception:
        return None


def write_state(path, state):
    """Atomically write a pack state file.

    Recovery only accepts a state whose covered prefix is present in the
    pack file, so a state written before its records are durable cannot
    cause data to be trusted that is not on disk.
    """
    import pickle
    directory = os.path.dirname(path) or '.'
    fd, tmp_path = tempfile.mkstemp(prefix=os.path.basename(path) + '.',
                                    dir=directory)
    try:
        with os.fdopen(fd, 'wb') as fp:
            pickle.dump(state, fp, 2)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_path, path)
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
        except OSError:
            pass
        else:
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def stat_key(path):
    return _stat_key(path)



def reset_file(path):
    """Remove a stale file at path."""
    try:
        os.unlink(path)
    except OSError:
        pass


class SeenSet(object):
    """A durable set of object numbers, used while traversing for a pack.

    The set lives in a memory mapped file so the amount of anonymous memory
    used does not grow with the number of objects.
    """
    def __init__(self, path, create=False):
        self.path = path
        if create or not os.path.exists(path):
            self._file = open(path, 'w+b')
            self._file.truncate(1024 * 1024)
            self._map = mmap.mmap(self._file.fileno(), 0)
            self._map[:] = b'\0' * (1024 * 1024)
        else:
            self._file = open(path, 'r+b')
            self._map = mmap.mmap(self._file.fileno(), 0)

    def _ensure(self, number):
        size = len(self._map)
        if number // 8 + 1 <= size:
            return
        new_size = max(number // 8 + 1, size * 2)
        self._map.close()
        self._file.truncate(new_size)
        self._map = mmap.mmap(self._file.fileno(), 0)
        self._map[size:new_size] = b'\0' * (new_size - size)

    def add(self, number):
        byte = number // 8
        if byte < len(self._map) and self._map[byte] & (1 << (number % 8)):
            return False
        self._ensure(number)
        self._map[byte] = self._map[byte] | (1 << (number % 8))
        return True

    def discard(self, number):
        byte = number // 8
        if byte < len(self._map):
            self._map[byte] = self._map[byte] & ~(1 << (number % 8))

    def contains(self, number):
        byte = number // 8
        if byte >= len(self._map):
            return False
        return bool(self._map[byte] & (1 << (number % 8)))

    def __contains__(self, number):
        return self.contains(number)

    def flush(self):
        self._map.flush()
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self):
        self._map.close()
        self._file.close()


def write_entries(dest_path, source_path, entries, covered_size, capacity):
    """Write a compact index for source_path from (oid, position) pairs."""
    source_dev, source_ino = _stat_key(source_path)
    out = WritableMappedIndex(
        dest_path + '.tmp', max(capacity, 1024), source_dev=source_dev,
        source_ino=source_ino)
    try:
        for oid, position in entries:
            out.set(oid, position)
        out.finish(dest_path, covered_size)
    except Exception:
        out.discard()
        raise
