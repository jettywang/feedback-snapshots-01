"""
$URL$
$Id$
"""
from durus.file import File
from durus.utils import int8_to_str, str_to_int8, read_int8_str, IntArray
from durus.utils import iteritems, next, as_bytes
from durus.utils import read, read_int8, write, write_int8, ShortRead, xrange
from struct import Struct
from zlib import crc32
import sys


# Transactions appended by this version are self-describing frames:
#
#   header: start magic, transaction serial, payload length
#   payload: int8 record length, oid, record (repeated)
#   footer: end magic, transaction serial, record count, payload length, CRC
#
# The footer is written last and acts as the commit marker.  A frame is
# applied to the in-memory index only after the header, every record, the
# footer, and the CRC have all been validated.  Consequently an interrupted
# append can only leave an incomplete final frame, never a partially visible
# group of records.  Files written by older versions are still read using the
# original length-prefixed transaction format.
FRAME_MAGIC = as_bytes("SHLF2TXN")
FRAME_END = as_bytes("SHLF2END")
HEADER = Struct(">8sQQ")
HEADER_SIZE = HEADER.size
FOOTER = Struct(">8sQQQI")
FOOTER_SIZE = FOOTER.size
_CRC_CHUNK = 1024 * 1024


def _checksum(file, position, length):
    """(File, int, int) -> int
    Compute the CRC-32 of `length` bytes starting at `position`.
    """
    file.seek(position)
    checksum = 0
    remaining = length
    while remaining > 0:
        chunk = read(file, min(remaining, _CRC_CHUNK))
        checksum = crc32(chunk, checksum)
        remaining -= len(chunk)
    return checksum & 0xffffffff


class _IncompleteFrame(Exception):
    """The final frame is shorter than its own framing says it should be."""

    def __init__(self, start):
        self.start = start


class _InvalidFrame(Exception):
    """A frame is complete but its contents do not validate."""

    def __init__(self, start, reason):
        self.start = start
        self.reason = reason


class Shelf (object):
    """
    A Shelf wraps a file and uses it to hold a mapping.
    Each item in the mapping associates a string "name"
    with a string "value".  It would be like an ordinary mapping,
    except that the Shelf also maintains and provides outside
    access to the "position" for each name, which can be used
    directly to lookup the current value for a name. 
    When new values are assigned to a set of names, the changes
    occur in batches.  
    
    The Shelf class is written for use by ShelfStorage.
    The names of the Shelf are oids.
    The values of the Shelf are object records.
    The batches of changes are transactions.
    
    Here is the sequence of parts in a Shelf file:
    1) a prefix string that distinguishes the file format from that of other 
       file storages;
    2) an initial transaction;
    3) an offset mapping;
    4) a sequence of zero or more additional transactions.
    
    A transaction consists of the following:
    1) an number of bytes remaining in this transaction;
    2) a sequence of zero or more object records.

    Transactions appended after the offset mapping may instead use the
    self-validating frame format written by this version of Durus.  See the
    module-level constants for the frame layout.  Both formats can be read
    from the same file, which keeps existing databases usable.

    An offset mapping consists of the following:
    1) the number of bytes remaining in this offset mapping; 
    2) the number of bytes in each entry in the mapping;
    3) the number of entries in the mapping.
 
    An object record consists of the following:
    1) the number of bytes in rest of the record;
    2) the record, as produced by durus.serialize.pack_record().

    A record produced by durus.serialize.pack_record() is as follows:
        1) an 8 byte oid;
        2) the number (4-byte, unsigned, big-endian int) of bytes in the 
           following;
        3) the pickle of the object's class followed by the (possibly zlib 
           compressed) pickle of the object's state (pickles produced in 
           sequence using the same pickler, with pickle protocol 2);
        4) a sequence of zero or more oids of persistent objects referenced 
           in the pickled object state.
    
    Except as noted, all numbers are stored as 8-byte unsigned big-endian ints.

    After the initial construction of a Shelf is completed, all subsequent
    writing happens at the end of the file.
    """
    prefix = as_bytes("SHELF-1\n")
    # If true, force committed transactions to stable storage before commit()
    # returns.  The atomicity guarantee does not depend on this: the commit
    # marker is written last, so an interrupted append is always discarded as
    # a unit.  It only controls durability across an operating system crash
    # or power loss.
    synchronous = False

    def __init__(self, file=None, items=None, repair=False, readonly=False,
                 synchronous=None):
        """(File:str:None, [(str:str)], boolean)
        """
        if synchronous is not None:
            self.synchronous = synchronous
        if file is None:
            file = File()
            assert not readonly
            assert not repair
        elif not hasattr(file, 'seek'):
            file = File(file, readonly=readonly)
        if not readonly:
            file.obtain_lock()
        file.seek(0, 2) # seek end
        if file.tell() == 0:
            # The file is empty.
            for result in self.generate_shelf(file=file, items=items or []):
                pass
        else:
            assert items is None
        # The file is not empty.
        assert self.has_format(file)
        self.file = file
        self.file.seek(len(self.prefix))
        n = read_int8(self.file) # bytes in first transaction
        self.file.seek(self.file.tell() + n)
        self.offset_map = OffsetMap(self.file)
        # Initialize the memory index.  Appended transactions are applied
        # atomically; an incomplete or invalid final transaction is ignored
        # and never masks the transactions committed before it.
        self.memory_index = {}
        self.next_transaction_serial = 0
        # True while no partial transaction is left at the end of file.
        self.tail_is_complete = True
        transaction_end = self._load_appended_transactions(repair=repair)
        if not readonly and not self.tail_is_complete:
            # Truncate the incomplete tail so new appends cannot be confused
            # with a half-written frame.  A read-only opener leaves the file
            # untouched; it simply stops at the last complete transaction.
            self.file.seek(transaction_end)
            self.file.truncate()
        self.file.seek_end()
        self.unused_name_generator = None

    def _load_appended_transactions(self, repair=False):
        """Read the transactions after the offset map, in order.

        Returns the offset immediately after the last complete transaction.
        Sets self.tail_is_complete to False if the final transaction is
        incomplete or invalid.
        """
        complete_end = self.file.tell()
        while True:
            start = self.file.tell()
            try:
                offsets, new_end = self._read_next_transaction(start)
            except (_IncompleteFrame, _InvalidFrame):
                # A framed append was interrupted.  Keep every transaction
                # that completed before it and discard only the partial one.
                self.tail_is_complete = False
                self.file.seek(complete_end)
                return complete_end
            except ShortRead:
                # An incomplete transaction in the original, unframed format.
                # Older Durus required an explicit repair for this.
                if not repair:
                    raise
                self.tail_is_complete = False
                self.file.seek(complete_end)
                return complete_end
            if offsets is None:
                # No more transactions (clean end of file).
                self.tail_is_complete = True
                self.file.seek(complete_end)
                return complete_end
            self.memory_index.update(offsets)
            complete_end = new_end
            self.file.seek(complete_end)

    def _read_next_transaction(self, start):
        """(start:int) -> ({oid:position}|None, end:int)

        Read one appended transaction starting at `start`.  Returns
        (None, start) at a clean end of file.  Raises _IncompleteFrame or
        _InvalidFrame if a frame has started but cannot be used.
        """
        magic = self._read_upto(start, len(FRAME_MAGIC))
        if not magic:
            return None, start
        if magic != FRAME_MAGIC:
            if FRAME_MAGIC.startswith(magic):
                # Only part of a frame header reached the file.
                raise _IncompleteFrame(start)
            # A transaction written by an older Durus release, or bytes left
            # by an interrupted append.  Only accept it if it parses as a
            # complete legacy transaction.
            return self._read_legacy_transaction(start)
        header = self._read_upto(start, HEADER_SIZE)
        if len(header) < HEADER_SIZE:
            raise _IncompleteFrame(start)
        magic, serial, payload_length = HEADER.unpack(header)
        payload_start = start + HEADER_SIZE
        payload_end = payload_start + payload_length
        footer = self._read_upto(payload_end, FOOTER_SIZE)
        if len(footer) < FOOTER_SIZE:
            raise _IncompleteFrame(start)
        end_magic, end_serial, count, end_length, checksum = \
            FOOTER.unpack(footer)
        if (end_magic != FRAME_END or end_serial != serial or
                end_length != payload_length):
            raise _InvalidFrame(start, "footer mismatch")
        if serial != self.next_transaction_serial:
            raise _InvalidFrame(start, "transaction serial mismatch")
        offsets = self._index_payload(start, payload_start, payload_end, count)
        calculated = _checksum(self.file, payload_start, payload_length)
        if calculated != checksum:
            raise _InvalidFrame(start, "checksum mismatch")
        self.next_transaction_serial = serial + 1
        return offsets, payload_end + FOOTER_SIZE

    def _index_payload(self, start, payload_start, payload_end, count):
        """Return {oid: position} for the records in one frame payload."""
        if payload_end < payload_start:
            raise _InvalidFrame(start, "implausible payload length")
        payload_length = payload_end - payload_start
        offsets = {}
        position = 0
        for unused in xrange(count):
            # A record starts with an int8 length and an 8 byte oid.
            head = self._read_upto(payload_start + position, 16)
            if len(head) < 16:
                raise _InvalidFrame(start, "short record")
            record_length = str_to_int8(head[:8])
            record_end = position + 8 + record_length
            if record_end > payload_length:
                raise _InvalidFrame(start, "record overruns transaction")
            offsets[head[8:16]] = payload_start + position
            position = record_end
        if position != payload_length:
            raise _InvalidFrame(start, "trailing bytes in transaction")
        return offsets

    def _read_legacy_transaction(self, start):
        self.file.seek(start)
        offsets = read_transaction_offsets(self.file, repair=False)
        if offsets is None:
            return None, start
        return offsets, self.file.tell()

    def _read_upto(self, position, n):
        """(position:int, n:int) -> bytes

        Return up to n bytes at position.  Fewer are returned at end of file.
        """
        self.file.seek(position)
        return self.file.read(n)

    @classmethod
    def has_format(klass, file):
        file.seek(0)
        try:
            prefix = read(file, len(klass.prefix))
        except ShortRead:
            return False
        return klass.prefix == prefix

    @classmethod
    def generate_shelf(klass, file, items):
        """(File, [(str, str)])
        This returns a generator that writes a new Shelf into file,
        iterating once through the given items.
        The use of an iterator makes it possible to build a new Shelf 
        incrementally.
        """
        file.seek_end()
        if not file.tell() == 0:
            raise ValueError("Expected %s to be empty." % file)
        write(file, klass.prefix)
        if not items:
            # Just write an empty transaction.
            write_int8(file, 0)
            # Write an empty index array.
            offset_map = OffsetMap(file)
        else:
            # Write a transaction here with the given items.
            transaction_start = file.tell()
            # Write a placeholder for the length.
            write_int8(file, 0)
            # Loop over the items, writing their records.
            # Keep track of max_key and max_offset.
            max_key = 0
            max_offset = 0
            n = 0
            for name, value in items:
                max_key = max(max_key, str_to_int8(name))
                max_offset = max(max_offset, file.tell())
                write_int8(file, len(name) + len(value))
                write(file, name)
                write(file, value)
                n += 1
                yield n
            transaction_end = file.tell()
            # Write the correct transaction length.
            file.seek(transaction_start)
            write_int8(file, transaction_end - transaction_start - 8)
            # Write the empty array with the calculated dimensions.
            file.seek(transaction_end)
            for step in OffsetMap.generate(file, max_key, max_offset):
                yield step
            offset_map = OffsetMap(file)
            # Now read through the records and record the offsets in the array.
            file.seek(transaction_start + 8)
            while file.tell() < transaction_end:
                position = file.tell()
                record_length = read_int8(file)
                name = read(file, 8)
                k = str_to_int8(name)
                offset_map[k] = position
                file.seek(position + 8 + record_length)
                n -= 1
                yield n
        for index in offset_map.gen_stitch():
            yield index

    def next_name(self):
        """() -> str
        Return the next element in a sequence of names.
        Names returned have not been used, and they have not been returned
        by previous calls to this function.
        """
        if self.unused_name_generator is None:
            def generate_unused_names():
                for j in self.offset_map.gen_holes():
                    name = int8_to_str(j)
                    if name not in self.memory_index:
                        yield name
                # Now continue with values above those in the offset map.
                j = self.offset_map.get_array_size()
                while True:
                    name = int8_to_str(j)
                    if name not in self.memory_index:
                        yield name
                    j += 1
            self.unused_name_generator = generate_unused_names()
        return next(self.unused_name_generator)

    def store(self, name_value_sequence):
        """([(str, str)]) -> [(str, int|None, int)]
        Record all of the items in the sequence as one transaction.
        Return a list of triples, each giving a name, an old position (or None
        if this is a new name), and a new position.
        """
        self.file.seek_end()
        start = self.file.tell()
        if not self.tail_is_complete:
            # An earlier append was left incomplete.  It must not be allowed
            # to become part of this transaction.
            self.file.truncate()
        serial = self.next_transaction_serial
        result = []
        index = {}
        position = start + HEADER_SIZE
        checksum = 0
        count = 0
        try:
            # The payload length is not known until the records are written,
            # so reserve the header and fill it in before the footer.  The
            # footer is the commit marker and is written last.
            write(self.file, b'\0' * HEADER_SIZE)
            for name, value in name_value_sequence:
                record = b''.join(
                    [int8_to_str(len(name) + len(value)), name, value])
                checksum = crc32(record, checksum)
                old_position = self.get_position_unchecked(name)
                result.append((name, old_position, position))
                index[name] = position
                write(self.file, record)
                position += len(record)
                count += 1
            payload_length = position - start - HEADER_SIZE
            header = HEADER.pack(FRAME_MAGIC, serial, payload_length)
            self.file.seek(start)
            write(self.file, header)
            self.file.seek(position)
            footer = FOOTER.pack(
                FRAME_END, serial, count, payload_length,
                checksum & 0xffffffff)
            write(self.file, footer)
            self.file.flush()
            if self.synchronous:
                self.file.fsync()
        except:
            # Revert before raising.
            self.file.seek(start)
            self.file.truncate()
            raise
        self.next_transaction_serial = serial + 1
        self.tail_is_complete = True
        self.memory_index.update(index)
        return result

    def get_position(self, name):
        """(str) -> int
        Return the position of the most recent value with this name.
        """
        if len(name) != 8:
            raise ValueError("Expected a string with 8 bytes.")
        p = self.memory_index.get(name, None)
        if p is not None:
            return p
        current = self.file.tell()
        result = self.offset_map.get(str_to_int8(name), None)
        self.file.seek(current)
        if result is None or result >= self.offset_map.get_start():
            return None
        else:
            return result

    def get_position_unchecked(self, name):
        """(str) -> int|None
        Like get_position(), but only consult the in-memory index.  Used
        while writing a new transaction, where the file may be positioned
        in the middle of the records being written.
        """
        return self.memory_index.get(name, None)

    def get_item_at_position(self, position):
        """(int) -> str, str
        """
        self.file.seek(position)
        record = read_int8_str(self.file)
        return record[:8], record[8:]

    def get_value(self, name):
        position = self.get_position(name)
        if position is None:
            return None
        else:
            item = self.get_item_at_position(position)
            assert item[0] == name
            return item[1]

    def iterindex(self):
        for n, position in iteritems(self.offset_map):
            if position < self.offset_map.get_start():
                name = int8_to_str(n)
                if name not in self.memory_index:
                    yield name, position
        for item in list(self.memory_index.items()):
            yield item

    def __iter__(self):
        for name, position in self.iterindex():
            yield name

    def iteritems(self):
        for name, position in self.iterindex():
            item = self.get_item_at_position(position)
            assert item[0] == name, (name, item)
            yield item

    items = iteritems

    def __contains__(self, name):
        return self.get_position(name) != None

    def get_offset_map(self):
        return self.offset_map

    def get_file(self):
        return self.file

    def close(self):
        self.file.close()


def read_transaction_offsets(file, repair=False):
    """
    Read the offsets of one (Shelf-format) transaction in the file.
    If repair is True and the file ends in something other than a well
    formed transaction, the file is truncated to remove the ugly
    ending.  This ugliness might occur if the power fails in the middle 
    of writing a transaction.
    """
    transaction_start = transaction_end = position = file.tell()
    try:
        transaction_length = read_int8(file)
        transaction_end = transaction_start + 8 + transaction_length
        transaction_offsets = {}
        while file.tell() < transaction_end:
            position = file.tell()
            record_length = read_int8(file)
            identifier = read(file, 8)
            transaction_offsets[identifier] = position
            file.seek(position + 8 + record_length)
        if file.tell() != transaction_end:
            raise ShortRead
        return transaction_offsets
    except ShortRead:
        position = file.tell()
        if position > transaction_start:
            if repair:
                file.seek(transaction_start)
                file.truncate()
            else:
                e = sys.exc_info()[1]
                e.args = repr(dict(
                    transaction_start=transaction_start,
                    transaction_end = transaction_end,
                    position=position))
                raise
        return None


class OffsetMap (object):
    """
    An offset map holds the offsets for a set of oids.
    It uses an inner array to hold the offsets.  It does not actually
    store any oids.  Instead it uses oids as indices into an array
    that is big enough to hold all oids.  The array will probably have
    more slots than we have oids.  We call the unused slots holes, and
    this class gives us a way to iterate over the holes, so that they
    can be allocated when oids are needed for new objects.
    """
    def __init__(self, file, max_oid=-2, max_offset=0):
        self.start = file.tell()
        file.seek(0, 2)
        if file.tell() == self.start:
            for step in self.__class__.generate(file, max_oid, max_offset):
                pass
        file.seek(self.start)
        self.int_array = IntArray(file=file)

    @staticmethod
    def generate(file, max_oid=-2, max_offset=0):
        start = file.tell()
        assert max_offset < start
        for step in IntArray.generate(file=file, number_of_ints=max_oid + 2,
            maximum_int=start + max_oid + 2):
            yield step
        file.seek(start)

    def get_start(self):
        return self.start

    def get(self, j, default=None):
        result = self.int_array.get(j, default=None)
        if result is None or result >= self.start:
            return default
        else:
            return result

    def __getitem__(self, j):
        result = self.get(j)
        if result is None:
            raise IndexError(j)
        else:
            return result

    def __setitem__(self, j, value):
        """
        Note that this is not called after self.gen_stitch() is consumed.
        We don't overwrite any non-blank values.
        """
        assert self.get(j) is None
        self.int_array[j] = value

    def __iter__(self):
        for j, number in enumerate(self.int_array):
            if number < self.start:
                yield j

    def iteritems(self):
        for j, number in enumerate(self.int_array):
            if number < self.start:
                yield j, number

    items = iteritems

    def get_array_size(self):
        """() -> int
        Note that this is the total capacity of the array.
        """
        return len(self.int_array)

    def gen_stitch(self):
        """
        Return a generator that does the following as it is consumed.
        Build the linked list of holes.
        Each value is the index of the next hole plus self.start.
        The offset is added so that we can distinguish ordinary offsets,
        which are less than self.start, from elements of this linked list.
        """
        last_index = len(self.int_array) - 1
        for index in xrange(0, len(self.int_array)):
            if self.get(index) is None:
                self.int_array[index] = last_index + self.start
                last_index = index
            yield index

    def gen_holes(self):
        """Generate the sequence of holes."""
        last_index = len(self.int_array) - 1
        if last_index >= 0:
            j = last_index
            while True:
                new_j = self.int_array[j] - self.start
                yield new_j
                if new_j == last_index:
                    break
                j = new_j

