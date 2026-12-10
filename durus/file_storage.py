"""
$URL$
$Id$
"""
from datetime import datetime
import heapq
from durus.error import DurusKeyError
from durus.file import File
from durus.logger import log, is_logging
from durus.serialize import unpack_record, split_oids
from durus.shelf import Shelf
from durus.storage import Storage
from durus.utils import int8_to_str, str_to_int8, IntSet, iteritems
from durus.utils import read_int8, write_int8, write, ShortRead
from durus.shelf import OffsetMap, read_transaction_offsets
import durus.connection
import durus.pack_index
import os

# Number of bytes written between durable pack checkpoints.
PACK_CHECKPOINT_BYTES = 2 * 1024 * 1024


class FileStorage (Storage):
    """
    A ShelfStorage us a FileStorage that uses the Shelf format for the data.
    The offset index of a shelf is stored in a format that makes it usable
    directly from the disk.  This offers some advantage in startup time
    and memory usage.

    This FileStorage implementation is experimental in Durus 3.7,
    and standard in Durus 3.8.

    Instance attributes:
      shelf : Shelf
        Contains the stored records.  This wraps a file.
        See Shelf docs for details of the file format.
      allocated_unused_oids : set([string])
        Contains the oids that have been allocated but not yet used.
      pending_records : { oid:str : record:str }
        Object records are accumulated here during a commit.
      pack_extra : set([oid:str]) | None
        oids of objects that have been committed after the pack began.  It is
        None if a pack is not in progress.
      invalid : set([oid:str])
        set of oids removed by packs since the last call to sync().
      shelf.base_index : durus.pack_index.MappedIndex | None
        Compact reopen index ("<file>.idx") recording every object position
        at shelf.index_covered_size.  Only the journal past that point is
        read when the storage is opened.
    """
    def __init__(self, filename=None, readonly=False, repair=False):
        if filename is not None and not readonly:
            recover_handoff(filename)
        self.shelf = Shelf(filename, readonly=readonly, repair=repair)
        self.pending_records = {}
        self.allocated_unused_oids = set()
        self.pack_extra = None
        self.invalid = set()

    @classmethod
    def has_format(klass, file):
        """(File) -> bool
        Does the given file contain the expected header string?
        """
        return Shelf.has_format(file)

    def get_filename(self):
        """() -> str
        Returns the full path name of the file that contains the data.
        """
        return self.shelf.get_file().get_name()

    def load(self, oid):
        """(str) -> str"""
        result = self.shelf.get_value(oid)
        if result is None:
            raise DurusKeyError(oid)
        return result

    def begin(self):
        self.pending_records.clear()

    def store(self, oid, record):
        """(str, str)"""
        self.pending_records[oid] = record
        if (oid not in self.allocated_unused_oids and
            oid not in self.shelf and
            oid != int8_to_str(0)):
            self.begin()
            raise ValueError("oid %r is a surprise" % oid)

    def end(self, handle_invalidations=None):
        self.shelf.store(iteritems(self.pending_records))
        self._maybe_refresh_index()
        if is_logging(20):
            shelf_file = self.shelf.get_file()
            shelf_file.seek_end()
            pos = shelf_file.tell()
            log(20, "Transaction at [%s] end=%s" % (datetime.now(), pos))
        if self.pack_extra is not None:
            self.pack_extra.update(self.pending_records)
        self.allocated_unused_oids -= set(self.pending_records)
        self.begin()

    def sync(self):
        """() -> [str]
        """
        result = list(self.invalid)
        self.invalid.clear()
        return result

    def gen_oid_record(self, start_oid=None, seen=None, **other):
        if start_oid is None:
            for item in iteritems(self.shelf):
                yield item
        else:
            todo = [start_oid]
            if seen is None:
                seen = IntSet() # This eventually contains them all.
            while todo:
                oid = heapq.heappop(todo)
                if str_to_int8(oid) in seen:
                    continue
                seen.add(str_to_int8(oid))
                record = self.load(oid)
                record_oid, data, refdata = unpack_record(record)
                assert oid == record_oid
                for ref_oid in split_oids(refdata):
                    heapq.heappush(todo, ref_oid)
                yield oid, record

    def new_oid(self):
        while True:
            name = self.shelf.next_name()
            if name in self.allocated_unused_oids:
                continue
            if name in self.invalid:
                continue
            self.allocated_unused_oids.add(name)
            return name

    def get_packer(self):
        if (self.pending_records or
            self.pack_extra is not None or
            self.shelf.get_file().is_temporary() or
            self.shelf.get_file().is_readonly()):
            return (x for x in []) # Don't pack.
        self.pack_extra = set()
        file_path = self.shelf.get_file().get_name()
        # Make reopening after a crash cheap even if the pack never
        # completes: record the current positions compactly first.
        try:
            self._open_index()
        except Exception:
            pass
        state = self._load_pack_state(file_path)
        def packer():
            yield "started %s" % datetime.now()
            try:
                for step in self._pack(file_path, state):
                    yield step
            finally:
                self.pack_extra = None
        return packer()

    # --- Incremental pack with durable progress -------------------------

    def _load_pack_state(self, file_path):
        """Return checkpoint state for an interrupted pack, or None."""
        state_path = file_path + '.pack-state'
        state = durus.pack_index.read_state(state_path)
        if state is None:
            self._discard_pack_files(file_path)
            return None
        try:
            dev, ino = durus.pack_index.stat_key(file_path)
            old_size = os.path.getsize(file_path)
        except OSError:
            return None
        if (state.get('version') != 2 or
                state.get('phase') not in ('base', 'tail') or
                (state.get('old_dev'), state.get('old_ino')) != (dev, ino) or
                not 0 < state.get('old_start', -1) <= old_size):
            self._discard_pack_files(file_path)
            return None
        pack_path = file_path + '.pack'
        if (not os.path.exists(pack_path) or
                os.path.getsize(pack_path) < state.get('covered', 0)):
            self._discard_pack_files(file_path)
            return None
        return state

    def _discard_pack_files(self, file_path):
        for suffix in ('.pack', '.pack-state', '.pack-idx', '.pack-seen'):
            try:
                os.unlink(file_path + suffix)
            except OSError:
                pass

    def _pack(self, file_path, state):
        pack_path = file_path + '.pack'
        state_path = file_path + '.pack-state'
        old_path = file_path + '.prepack'
        if state is None:
            durus.pack_index.reset_file(pack_path)
            seen = durus.pack_index.SeenSet(
                file_path + '.pack-seen', create=True)
            index = durus.pack_index.WritableMappedIndex(
                file_path + '.pack-idx', self._index_capacity())
            index.flush_header()
            dev, ino = durus.pack_index.stat_key(file_path)
            state = {
                'version': 2,
                'phase': 'base',
                'old_start': os.path.getsize(file_path),
                'old_dev': dev,
                'old_ino': ino,
                'covered': 0,
                'base_end': 0,
                'heap': [durus.connection.ROOT_OID],
                'max_key': 0,
                'max_offset': 0,
            }
            self._pack_old_start = state['old_start']
            pack_file = File(pack_path)
            pack_file.seek(0)
            write(pack_file, b'SHELF-1\n')
            write_int8(pack_file, 0)
            pack_file.flush()
            pack_file.fsync()
            pack_file.close()
            state['covered'] = 16
            durus.pack_index.write_state(state_path, state)
        else:
            self._pack_old_start = state['old_start']
            seen = durus.pack_index.SeenSet(file_path + '.pack-seen')
            index = durus.pack_index.WritableMappedIndex(
                file_path + '.pack-idx')
            index.header.covered_size = state['covered']
        file = File(pack_path)
        try:
            if state['phase'] == 'base':
                # Records written after the last checkpoint were never
                # acknowledged.  Re-queue their oids so traversal restarts
                # from the durable frontier.
                heap = list(state['heap'])
                size = os.path.getsize(pack_path)
                file.seek(state['covered'])
                while file.tell() + 8 <= size:
                    start = file.tell()
                    try:
                        n = read_int8(file)
                    except ShortRead:
                        break
                    if n == 0 or start + 8 + n > size:
                        break
                    oid = file.read(8)
                    if len(oid) != 8:
                        break
                    file.seek(start + 8 + n)
                    seen.discard(str_to_int8(oid))
                    heap.append(oid)
                state['heap'] = heap
                file.seek(state['covered'])
                file.truncate()
                for step in self._pack_base(
                        file, state, state_path, seen, index):
                    yield step
                yield "base written %s" % datetime.now()
                file.flush()
                file.fsync()
                file.seek(0, 2)
                covered = file.tell()
                index.header.covered_size = covered
                index.flush_header()
                # Records that were removed from the object graph.
                shelf = Shelf(pack_path, readonly=True)
                for hole in shelf.get_offset_map().gen_holes():
                    oid = int8_to_str(hole)
                    if (self.shelf.get_position(oid) is not None and
                            shelf.get_position(oid) is None):
                        self.invalid.add(oid)
                shelf.close()
                state['phase'] = 'tail'
                state['base_end'] = covered
                state['covered'] = covered
                state['heap'] = []
                durus.pack_index.write_state(state_path, state)
            else:
                covered = state['base_end']
                file.seek(covered)
                file.truncate()
                file.flush()
                file.fsync()
                state['covered'] = covered
                index.header.covered_size = covered
                index.flush_header()
                durus.pack_index.write_state(state_path, state)

            # Stop at the base.  Commits made after the pack started are
            # replayed from the retained journal when the new file is
            # installed.
            covered = file.tell()
            index.header.covered_size = covered
            index.flush_header()
        finally:
            file.close()

        # The graph is complete.  Switch to the packed file now and leave
        # the old journal beside it.  Reopening replays the journal from
        # old_start, so commits made while packing are preserved even if
        # the process dies right here.
        self._install_packed(file_path, old_path, index, covered)
        # Replay and clean up before yielding, so no commit can be appended
        # to the new file and then discarded by the replay.  The journal is
        # kept as "<file>.prepack", matching the historical behaviour.
        recover_handoff(file_path, keep_journal=True)
        # The replay appended transactions to the file.  Reopen so that
        # they are visible to this process, then rebuild the compact index.
        self.shelf.close()
        self.shelf = Shelf(file_path)
        self._open_index()
        yield "invalidations identified %s" % datetime.now()
        yield "finished %s" % datetime.now()
        seen.close()
        index.close()

    def _install_packed(self, file_path, old_path, index, covered):
        """Make the packed file current, retaining the old journal.

        The old journal is kept as "<file>.prepack" so that commits made
        during the pack can be replayed when the storage is next opened.
        """
        old_start = self._pack_old_start
        old_size = os.path.getsize(file_path)
        old = self.shelf.get_file()
        old.close()
        if os.path.exists(old_path):
            os.unlink(old_path)
        if not old.is_temporary():
            os.replace(file_path, old_path)
        os.replace(file_path + '.pack', file_path)
        try:
            self._finish_index(file_path, index, covered)
        except Exception:
            pass
        # Publish the handoff state before the packed file is used.  If the
        # process dies before the replay below, the next open repeats it.
        # A small state file is always left so that recovery can find the
        # retained journal even if the state was lost.
        durus.pack_index.write_state(file_path + '.pack-state', {
            'version': 2,
            'phase': 'handoff',
            'old_start': old_start,
            'covered': covered,
        })
        self.shelf = Shelf(file_path)

    def _index_capacity(self):
        capacity = self.shelf.get_offset_map().get_array_size()
        for oid in self.shelf.memory_index:
            capacity = max(capacity, str_to_int8(oid) + 1)
        return max(capacity, 1024)

    def _pack_base(self, file, state, state_path, seen, index):
        heap = []
        for oid in state['heap']:
            heapq.heappush(heap, oid)
        written = 0
        max_key = state['max_key']
        max_offset = state['max_offset']
        checkpoint_bytes = PACK_CHECKPOINT_BYTES
        while heap:
            oid = heapq.heappop(heap)
            number = str_to_int8(oid)
            if not seen.add(number):
                continue
            record = self.load(oid)
            record_oid, data, refdata = unpack_record(record)
            assert oid == record_oid
            for ref_oid in split_oids(refdata):
                if not seen.contains(str_to_int8(ref_oid)):
                    heapq.heappush(heap, ref_oid)
            position = file.tell()
            write_int8(file, len(record) + 8)
            write(file, oid)
            write(file, record)
            index.set(oid, position)
            max_key = max(max_key, number)
            max_offset = max(max_offset, position)
            written += len(record) + 8
            if written >= checkpoint_bytes:
                written = 0
                file.flush()
                file.fsync()
                state['covered'] = file.tell()
                state['heap'] = sorted(heap)
                state['max_key'] = max_key
                state['max_offset'] = max_offset
                seen.flush()
                index.header.covered_size = state['covered']
                index.flush_header()
                durus.pack_index.write_state(state_path, state)
                yield None
        end = file.tell()
        file.seek(8)
        write_int8(file, end - 16) # base transaction length
        file.seek(end)
        for step in OffsetMap.generate(file, max_key, max_offset):
            yield step
        offset_map = OffsetMap(file)
        file.seek(0, 2)
        index.header.covered_size = end
        for oid, position in index.items():
            offset_map[str_to_int8(oid)] = position
        file.seek(0, 2)
        for hole in offset_map.gen_stitch():
            yield hole
        file.seek(0, 2)
        file.flush()
        file.fsync()
        base_end = file.tell()
        index.header.covered_size = base_end
        index.flush_header()
        state['base_end'] = base_end
        state['covered'] = base_end
        state['heap'] = []

    def _finish_index(self, file_path, index, covered_size):
        """Atomically install the compact index for the finished pack."""
        dest = file_path + '.idx'
        try:
            durus.pack_index.write_entries(
                dest, file_path, index.items(), covered_size, index.capacity)
        except Exception:
            try:
                os.unlink(dest)
            except OSError:
                pass

    def _open_index(self):
        """Write a compact index covering the current file contents.

        This makes the next open avoid reading the whole journal.  It is
        done after a pack and on close, so a clean shutdown leaves an index
        for the next open.
        """
        shelf = self.shelf
        if (shelf.get_file().is_temporary() or
                shelf.get_file().is_readonly()):
            return
        index_path = shelf.get_index_path()
        if index_path is None:
            return
        end = os.path.getsize(self.get_filename())
        if end <= 16:
            return
        # Never let the index describe bytes that are not durable.
        shelf.get_file().fsync()
        try:
            durus.pack_index.write_entries(
                index_path, self.get_filename(), shelf.iterindex(), end,
                self._index_capacity())
        except Exception:
            return
        shelf.index_covered_size = end

    def _maybe_refresh_index(self):
        """Keep the reopen index within a bounded distance of the journal.

        This limits the work done when a process is restarted without a
        clean close, while keeping index writes amortised.
        """
        shelf = self.shelf
        if (shelf.get_index_path() is None or shelf.get_base_index() is None
                or shelf.get_file().is_temporary()
                or shelf.get_file().is_readonly()):
            return
        end = os.path.getsize(shelf.get_file().get_name())
        if end - shelf.index_covered_size < 8 * 1024 * 1024:
            return
        self._open_index()

    def pack(self):
        for iteration in self.get_packer():
            pass

    def close(self):
        self._open_index()
        self.shelf.close()

    def __str__(self):
        return '%s(%r)' % (self.__class__.__name__, self.get_filename())


def recover_handoff(file_path, keep_journal=False):
    """Replay commits made during a pack whose handoff was not finished.

    A pack installs the packed file and leaves the old journal as
    "<file>.prepack" together with a "handoff" state file.  The packed file
    may be missing commits that were acknowledged while the pack was
    running.  Replay the old journal tail, then remove the leftovers.
    """
    old_path = file_path + '.prepack'
    state = durus.pack_index.read_state(file_path + '.pack-state')
    if state is None or state.get('phase') != 'handoff':
        return
    if not os.path.exists(old_path):
        return
    old_start = state.get('old_start', 0)
    covered = state.get('covered', 0)
    try:
        if os.path.getsize(file_path) < covered:
            covered = 0
        old_size = os.path.getsize(old_path)
        if old_start > old_size:
            old_start = old_size
        old = open(old_path, 'r+b')
        new = open(file_path, 'r+b')
        try:
            # Make replay idempotent: drop any bytes appended by an earlier
            # interrupted replay, then copy complete transactions again.
            if covered:
                new.truncate(covered)
            old.seek(old_start)
            chunks = []
            while old.tell() < old_size:
                start = old.tell()
                try:
                    offsets = read_transaction_offsets(old)
                except ShortRead:
                    break
                if offsets is None:
                    break
                end = old.tell()
                old.seek(start)
                chunks.append(old.read(end - start))
            if chunks:
                new.seek(0, 2)
                write(new, b''.join(chunks))
            new.flush()
            os.fsync(new.fileno())
        finally:
            old.close()
            new.close()
    except Exception:
        return
    suffixes = ['.pack-state', '.pack-idx', '.pack-seen']
    if not keep_journal:
        suffixes.append('.prepack')
    for suffix in suffixes:
        try:
            os.unlink(file_path + suffix)
        except OSError:
            pass


def TempFileStorage():
    """
    This is just a more explicit way of opening a storage that uses a temporary
    file for the data.  This type of storage can be useful for testing.
    """
    return FileStorage()
