# $Id$
# -*- coding: utf-8 -*-
"""Snoop file format."""
from __future__ import absolute_import

import time
from abc import abstractmethod

from . import dpkt
from .compat import intround

# RFC 1761

SNOOP_MAGIC = 0x736E6F6F70000000

SNOOP_VERSION = 2

SDL_8023 = 0
SDL_8024 = 1
SDL_8025 = 2
SDL_8026 = 3
SDL_ETHER = 4
SDL_HDLC = 5
SDL_CHSYNC = 6
SDL_IBMCC = 7
SDL_FDDI = 8
SDL_OTHER = 9

dltoff = {SDL_ETHER: 14}

# Number of leading octets of each stored frame that the Snoop preview shows.
# Everything beyond this offset inside a record is hidden by the preview even
# though the bytes are still present in the file.
PREVIEW_OCTETS = 32

# Per-frame disposition, derived only from the three lengths of one record.
# The full frame was captured and the whole stored record fits in the preview.
FRAME_FULL = 'full'
# Every byte was captured, but the preview stops before the stored record ends.
# The hidden bytes are still on disk: nothing was lost at capture time.
FRAME_PREVIEW_CLIPPED = 'preview-clipped'
# The capture itself truncated the frame (incl_len < orig_len).  The missing
# tail was never written to disk and cannot be reconstructed from this file.
FRAME_CAPTURE_TRUNCATED = 'capture-truncated'

# Disposition of the gap between two adjacent records (or a file boundary).
# cum_drops increased across the gap: the collector skipped frames on purpose.
INTERVAL_CAPTURE_DROPS = 'capture-drops'
# cum_drops did not increase, so the file gives no evidence about frames that
# might have existed during the gap (or before the first / after the last record).
INTERVAL_UNOBSERVED = 'unobserved'


class PktHdr(dpkt.Packet):
    """snoop packet header.

    TODO: Longer class information....

    Attributes:
        __hdr__: Header fields of snoop packet header.
        TODO.
    """

    __byte_order__ = '!'
    __hdr__ = (
        # 32-bit unsigned integer representing the length in octets of the
        # captured packet as received via a network.
        ('orig_len', 'I', 0),
        # 32-bit unsigned integer representing the length of the Packet Data
        # field.  This is the number of octets of the captured packet that are
        # included in this packet record.  If the received packet was
        # truncated, the Included Length field will be less than the Original
        # Length field.
        ('incl_len', 'I', 0),
        # 32-bit unsigned integer representing the total length of this packet
        # record in octets.  This includes the 24 octets of descriptive
        # information, the length of the Packet Data field, and the length of
        # the Pad field.
        ('rec_len', 'I', 0),
        # 32-bit unsigned integer representing the number of packets that were
        # lost by the system that created the packet file between the first
        # packet record in the file and this one.  Packets may be lost because
        # of insufficient resources in the capturing system, or for other
        # reasons.  Note: some implementations lack the ability to count
        # dropped packets.  Those implementations may set the cumulative drops
        # value to zero.
        ('cum_drops', 'I', 0),
        # 32-bit unsigned integer representing the time, in seconds since
        # January 1, 1970, when the packet arrived.
        ('ts_sec', 'I', 0),
        # 32-bit unsigned integer representing microsecond resolution of packet
        # arrival time.
        ('ts_usec', 'I', 0),
    )


class FileHdr(dpkt.Packet):
    """snoop file header.

    TODO: Longer class information....

    Attributes:
        __hdr__: Header fields of snoop file header.
        TODO.
    """

    __byte_order__ = '!'
    __hdr__ = (
        ('magic', 'Q', SNOOP_MAGIC),
        ('v', 'I', SNOOP_VERSION),
        ('linktype', 'I', SDL_ETHER),
    )


class FileWriter(object):
    def __init__(self, fileobj):
        self._f = fileobj
        self.write = self._f.write

    def close(self):
        self._f.close()

    def writepkt(self, pkt, ts=None):
        """Write single packet and optional timestamp to file.

        Args:
            pkt: `bytes` will be called on this and written to file.
            ts (float): Timestamp in seconds. Defaults to current time.
       """
        if ts is None:
            ts = time.time()

        self.writepkt_time(bytes(pkt), ts)

    @abstractmethod
    def writepkt_time(self, pkt, ts):
        """Write single packet and its timestamp to file.

        Args:
            pkt (bytes): Some `bytes` to write to the file
            ts (float): Timestamp in seconds
        """
        pass


class Writer(FileWriter):
    """Simple snoop dumpfile writer.

    TODO: Longer class information....

    Attributes:
        TODO.
    """
    precision_multiplier = 1000000

    def __init__(self, fileobj, linktype=SDL_ETHER):
        super(Writer, self).__init__(fileobj)
        fh = FileHdr(linktype=linktype)

        self._PktHdr = PktHdr()
        self._pack_hdr = self._PktHdr._pack_hdr

        self.write(bytes(fh))

    def writepkt_time(self, pkt, ts):
        """Write single packet and its timestamp to file.

        Args:
            pkt (bytes): Some `bytes` to write to the file
            ts (float): Timestamp in seconds
       """
        pkt_len = len(pkt)
        pad_len = (4 - pkt_len) & 3

        pkt_header = self._pack_hdr(
            pkt_len,
            pkt_len,
            PktHdr.__hdr_len__ + pkt_len + pad_len,
            0,
            int(ts),
            intround(ts % 1 * self.precision_multiplier),
        )
        self.write(pkt_header + pkt + b'\x00' * pad_len)

    def writepkts(self, pkts):
        """Write an iterable of packets to file.

        Timestamps should be in seconds.
        Packets must be of type `bytes` as they will not be cast.

        Args:
            pkts: iterable containing (ts, pkt)
        """
        # take local references to these variables so we don't need to
        # dereference every time in the loop
        write = self.write
        pack_hdr = self._pack_hdr

        for ts, pkt in pkts:
            pkt_len = len(pkt)
            pad_len = (4 - pkt_len) & 3

            pkt_header = pack_hdr(
                pkt_len,
                pkt_len,
                PktHdr.__hdr_len__ + pkt_len + pad_len,
                0,
                int(ts),
                intround(ts % 1 * self.precision_multiplier),
            )
            write(pkt_header + pkt + b'\x00' * pad_len)


class FileReader(object):
    def __init__(self, fileobj):
        self.name = getattr(fileobj, 'name', '<%s>' % fileobj.__class__.__name__)
        self._f = fileobj
        self.filter = ''

    @property
    def fd(self):
        return self._f.fileno()

    def fileno(self):
        return self.fd

    def setfilter(self, value, optimize=1):
        raise NotImplementedError

    def readpkts(self):
        return list(self)

    def dispatch(self, cnt, callback, *args):
        """Collect and process packets with a user callback.

        Return the number of packets processed, or 0 for a savefile.

        Arguments:

        cnt      -- number of packets to process;
                    or 0 to process all packets until EOF
        callback -- function with (timestamp, pkt, *args) prototype
        *args    -- optional arguments passed to callback on execution
       """
        processed = 0
        if cnt > 0:
            for _ in range(cnt):
                try:
                    ts, pkt = next(self)
                except StopIteration:
                    break
                callback(ts, pkt, *args)
                processed += 1
        else:
            for ts, pkt in self:
                callback(ts, pkt, *args)
                processed += 1
        return processed

    def loop(self, callback, *args):
        """
        Convenience method which will apply the callback to all packets.

        Returns the number of packets processed.

        Arguments:

        callback -- function with (timestamp, pkt, *args) prototype
        *args    -- optional arguments passed to callback on execution
        """
        return self.dispatch(0, callback, *args)

    def __iter__(self):
        return self


class SnoopRecord(object):
    """One captured frame together with everything its snoop record records.

    Unlike the ``(timestamp, buf)`` tuple returned by iterating a
    :class:`Reader`, this keeps the descriptive fields on disk, which is what
    lets a caller tell preview clipping apart from capture-time truncation.

    Attributes:
        index: zero-based position of the record within the file.
        ts: arrival time in seconds (``ts_sec`` plus ``ts_usec``).
        data: the stored packet data, exactly ``incl_len`` octets.
        orig_len: length in octets of the frame as received on the wire.
        incl_len: number of those octets actually stored in this record.
        rec_len: total length of the record (header, data and padding).
        cum_drops: packets lost on the capture host from the first record up
            to this one.  Evidence about an interval, never about a frame.
    """

    __slots__ = ('index', 'ts', 'data', 'orig_len', 'incl_len',
                 'rec_len', 'cum_drops')

    def __init__(self, index, ts, data, hdr):
        self.index = index
        self.ts = ts
        self.data = data
        self.orig_len = hdr.orig_len
        self.incl_len = hdr.incl_len
        self.rec_len = hdr.rec_len
        self.cum_drops = hdr.cum_drops

    @property
    def preview_len(self):
        """Number of stored octets the Snoop preview actually displays."""
        return min(self.incl_len, PREVIEW_OCTETS)

    @property
    def preview_range(self):
        """Half-open byte range ``[start, end)`` of the stored data previewed."""
        return (0, self.preview_len)

    @property
    def stored_hidden_len(self):
        """Stored octets past the preview window; still present on disk."""
        return self.incl_len - self.preview_len

    @property
    def unsaved_len(self):
        """Wire octets that were never stored because the frame was truncated."""
        return self.orig_len - self.incl_len

    @property
    def is_capture_truncated(self):
        return self.unsaved_len > 0

    @property
    def is_preview_clipped(self):
        return self.stored_hidden_len > 0

    def __repr__(self):
        return '%s(index=%d, orig_len=%d, incl_len=%d, cum_drops=%d)' % (
            self.__class__.__name__, self.index, self.orig_len,
            self.incl_len, self.cum_drops)


class Reader(FileReader):
    """Simple pypcap-compatible snoop file reader.

    TODO: Longer class information....

    Attributes:
        TODO.
    """

    def __init__(self, fileobj):
        super(Reader, self).__init__(fileobj)

        buf = self._f.read(FileHdr.__hdr_len__)
        self._fh = FileHdr(buf)
        self._ph = PktHdr

        if self._fh.magic != SNOOP_MAGIC:
            raise ValueError('invalid snoop header')

        self.dloff = dltoff[self._fh.linktype]
        self._record_index = 0

    def datalink(self):
        return self._fh.linktype

    def _read_record(self):
        """Read the next on-disk record, or raise ``StopIteration`` at EOF."""
        buf = self._f.read(self._ph.__hdr_len__)
        if not buf:
            raise StopIteration

        hdr = self._ph(buf)
        body = self._f.read(hdr.rec_len - self._ph.__hdr_len__)
        data = body[:hdr.incl_len]
        record = SnoopRecord(
            self._record_index,
            hdr.ts_sec + (hdr.ts_usec / 1000000.0),
            data,
            hdr,
        )
        self._record_index += 1
        return record

    def iter_records(self):
        """Yield every record as a :class:`SnoopRecord`, in file order."""
        while True:
            try:
                yield self._read_record()
            except StopIteration:
                return

    def __next__(self):
        record = self._read_record()
        return (record.ts, record.data)
    next = __next__


class FrameAudit(object):
    """Disposition of one stored frame, kept in its original record position.

    All three lengths are reported so the report can show, per frame, how long
    the frame was on the wire, how much of it reached disk and how much the
    preview reveals.  No content is ever invented for the unsaved octets.
    """

    __slots__ = ('index', 'ts', 'orig_len', 'incl_len', 'rec_len',
                 'preview_start', 'preview_end', 'stored_hidden_len',
                 'unsaved_len', 'cum_drops', 'status')

    def __init__(self, record):
        preview_start, preview_end = record.preview_range
        self.index = record.index
        self.ts = record.ts
        self.orig_len = record.orig_len
        self.incl_len = record.incl_len
        self.rec_len = record.rec_len
        self.preview_start = preview_start
        self.preview_end = preview_end
        self.stored_hidden_len = record.stored_hidden_len
        self.unsaved_len = record.unsaved_len
        self.cum_drops = record.cum_drops
        if record.is_capture_truncated:
            self.status = FRAME_CAPTURE_TRUNCATED
        elif record.is_preview_clipped:
            self.status = FRAME_PREVIEW_CLIPPED
        else:
            self.status = FRAME_FULL

    def __repr__(self):
        return 'FrameAudit(index=%d, status=%s)' % (self.index, self.status)


class IntervalAudit(object):
    """A span that contains no stored record.

    ``drop_delta`` only states how the collector's cumulative drop counter
    moved across the span.  A positive value proves frames were missed at
    capture time; a zero value makes the span unobserved rather than empty,
    because the file cannot prove nothing was transmitted.  It must never be
    used to fabricate a frame.
    """

    __slots__ = ('position', 'start_index', 'end_index', 'start_ts',
                 'end_ts', 'drop_delta', 'status')

    def __init__(self, position, start_index, end_index, start_ts,
                 end_ts, drop_delta):
        self.position = position
        self.start_index = start_index
        self.end_index = end_index
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.drop_delta = drop_delta
        self.status = (
            INTERVAL_CAPTURE_DROPS if drop_delta > 0 else INTERVAL_UNOBSERVED
        )

    def __repr__(self):
        return 'IntervalAudit(position=%s, status=%s, drop_delta=%d)' % (
            self.position, self.status, self.drop_delta)


def iter_audit(reader):
    """Yield :class:`FrameAudit` and :class:`IntervalAudit` rows in file order.

    Frame rows and the gaps around them alternate so the report preserves the
    relationship to the original events.  The cumulative drops counter is read
    on each frame and only used to classify the preceding interval.
    """
    previous = None
    for record in reader.iter_records():
        if previous is None:
            yield IntervalAudit(
                'before-first', None, record.index, None, record.ts, 0)
        else:
            yield IntervalAudit(
                'between', previous.index, record.index, previous.ts,
                record.ts, record.cum_drops - previous.cum_drops)
        yield FrameAudit(record)
        previous = record

    if previous is not None:
        yield IntervalAudit(
            'after-last', previous.index, None, previous.ts, None, 0)


def test_snoop_pkt_header():
    from binascii import unhexlify

    buf = unhexlify(
        '000000010000000200000003000000040000000500000006'
    )

    pkt = PktHdr(buf)
    assert pkt.orig_len == 1
    assert pkt.incl_len == 2
    assert pkt.rec_len == 3
    assert pkt.cum_drops == 4
    assert pkt.ts_sec == 5
    assert pkt.ts_usec == 6
    assert bytes(pkt) == buf


def test_snoop_file_header():
    from binascii import unhexlify

    buf = unhexlify(
        '000000000000000b000000160000014d'
    )
    hdr = FileHdr(buf)
    assert hdr.magic == 11
    assert hdr.v == 22
    assert hdr.linktype == 333


class TestSnoopWriter(object):
    @classmethod
    def setup_class(cls):
        from .compat import BytesIO
        from binascii import unhexlify

        cls.fobj = BytesIO()
        # write the file header only
        cls.writer = Writer(cls.fobj)

        cls.file_header = unhexlify(
            '736e6f6f700000000000000200000004'
        )

        cls.pkt = unhexlify(
            '000000010000000200000003000000040000000500000006'
        )

        cls.pkt_and_header = unhexlify(
            '00000018'  # orig_len
            '00000018'  # incl_len
            '00000030'  # rec_len
            '00000000'  # cum_drops
            '00000000'  # ts_sec
            '00000000'  # ts_usec

            # data
            '000000010000000200000003000000040000000500000006'
        )

    def test_snoop_file_writer_filehdr(self):
        # jump to the start and read the file header
        self.fobj.seek(0)
        buf = self.fobj.read()
        assert buf == self.file_header

    def test_writepkt(self):
        loc = self.fobj.tell()
        self.writer.writepkt(self.pkt)

        # jump back to just before the writing of the packet
        self.fobj.seek(loc)
        # read the packet back in
        buf = self.fobj.read()
        # compare everything except the timestamp
        assert buf[:16] == self.pkt_and_header[:16]
        assert buf[24:] == self.pkt_and_header[24:]

    def test_writepkt_time(self):
        loc = self.fobj.tell()
        self.writer.writepkt_time(self.pkt, 0)
        self.fobj.seek(loc)
        # read the packet we just wrote
        buf = self.fobj.read()
        assert buf == self.pkt_and_header

    def test_writepkts(self):
        loc = self.fobj.tell()
        self.writer.writepkts([
            (0, self.pkt),
            (1, self.pkt),
            (2, self.pkt),
        ])
        self.fobj.seek(loc)
        buf = self.fobj.read()

        pkt_len = len(self.pkt_and_header)
        # chunk up the file and check each packet
        for idx in range(0, 3):
            pkt = buf[idx * pkt_len:(idx + 1) * pkt_len]

            assert pkt[:16] == self.pkt_and_header[:16]
            assert pkt[16:20] == dpkt.struct.pack('>I', idx)
            assert pkt[20:] == self.pkt_and_header[20:]

    def test_snoop_writer_close(self):
        assert not self.fobj.closed

        # check that the underlying file object is closed
        self.writer.close()
        assert self.fobj.closed


class TestSnoopReader(object):
    @classmethod
    def setup_class(cls):
        from binascii import unhexlify

        cls.header = unhexlify(
            '736e6f6f700000000000000200000004'
        )

        cls.pkt_header = unhexlify(
            '00000018'  # orig_len
            '00000018'  # incl_len
            '00000030'  # rec_len
            '00000000'  # cum_drops
            '00000000'  # ts_sec
            '00000000'  # ts_usec
        )

        cls.pkt_bytes = unhexlify(
            # data
            '000000010000000200000003000000040000000500000006'
        )

    def setup_method(self):
        from .compat import BytesIO

        self.fobj = BytesIO(
            self.header + self.pkt_header + self.pkt_bytes
        )
        self.reader = Reader(self.fobj)

    def test_open(self):
        assert self.reader.dloff == 14
        assert self.reader.datalink() == SDL_ETHER

    def test_invalid_magic(self):
        import pytest

        self.fobj.seek(0)
        self.fobj.write(b'\x00' * 4)
        self.fobj.seek(0)

        with pytest.raises(ValueError, match='invalid snoop header'):
            Reader(self.fobj)

    def test_read_pkt(self):
        ts, pkt = next(self.reader)
        assert ts == 0
        assert pkt == self.pkt_bytes

    def test_readpkts(self):
        pkts = self.reader.readpkts()
        assert len(pkts) == 1
        ts, buf = pkts[0]
        assert ts == 0
        assert buf == self.pkt_bytes


class TestFileWriter(object):
    def setup_method(self):
        from .compat import BytesIO

        self.fobj = BytesIO()
        self.writer = FileWriter(self.fobj)

    def test_write(self):
        buf = b'\x01' * 10
        self.writer.write(buf)
        self.fobj.seek(0)
        assert self.fobj.read() == buf

    def test_close(self):
        assert not self.fobj.closed
        self.writer.close()
        assert self.fobj.closed


class TestFileReader(object):
    """
    Testing for the FileReader superclass which Reader inherits from.
    """
    pkts = [
        (0, b'000001'),
        (1, b'000002'),
        (2, b'000003'),
    ]

    class SampleReader(FileReader):
        """
        Very simple class which returns index as timestamp, and
        unparsed buffer as packet
        """
        def __init__(self, fobj):
            super(TestFileReader.SampleReader, self).__init__(fobj)

            self._iter = iter(TestFileReader.pkts)

        def __next__(self):
            return next(self._iter)
        next = __next__

    def setup_method(self):
        import tempfile

        self.fd = tempfile.TemporaryFile()
        self.reader = self.SampleReader(self.fd)

    def test_attributes(self):
        import pytest

        assert self.reader.name == self.fd.name
        assert self.reader.fd == self.fd.fileno()
        assert self.reader.fileno() == self.fd.fileno()
        assert self.reader.filter == ''

        with pytest.raises(NotImplementedError):
            self.reader.setfilter(1, 2)

    def test_readpkts_list(self):
        pkts = self.reader.readpkts()
        print(len(pkts))
        for idx, (ts, buf) in enumerate(pkts):
            assert ts == idx
            assert buf == self.pkts[idx][1]

    def test_readpkts_iter(self):
        for idx, (ts, buf) in enumerate(self.reader):
            assert ts == idx
            assert buf == self.pkts[idx][1]

    def test_dispatch_all(self):
        assert self.reader.dispatch(0, lambda ts, pkt: None) == 3

    def test_dispatch_some(self):
        assert self.reader.dispatch(2, lambda ts, pkt: None) == 2

    def test_dispatch_termination(self):
        assert self.reader.dispatch(20, lambda ts, pkt: None) == 3

    def test_loop(self):
        class Count:
            counter = 0

            @classmethod
            def inc(cls):
                cls.counter += 1

        assert self.reader.loop(lambda ts, pkt: Count.inc()) == 3
        assert Count.counter == 3

    def test_next(self):
        ts, buf = next(self.reader)
        assert ts == 0
        assert buf == self.pkts[0][1]


def _pack_snoop_record(orig_len, incl_len, cum_drops, ts_sec, data):
    import struct
    pad_len = (4 - incl_len) & 3
    rec_len = PktHdr.__hdr_len__ + incl_len + pad_len
    return (
        struct.pack('>6I', orig_len, incl_len, rec_len,
                    cum_drops, ts_sec, 0)
        + data + b'\x00' * pad_len
    )


def _build_snoop(records):
    from .compat import BytesIO
    blob = bytes(FileHdr())
    for orig_len, incl_len, cum_drops, ts_sec, data in records:
        blob += _pack_snoop_record(
            orig_len, incl_len, cum_drops, ts_sec, data)
    return BytesIO(blob)


class TestSnoopRecordAndAudit(object):
    def test_record_keeps_all_lengths_and_cum_drops(self):
        data = b'\x01' * 40
        reader = Reader(_build_snoop([(80, 40, 2, 1000, data)]))
        record = next(reader.iter_records())

        assert record.orig_len == 80
        assert record.incl_len == 40
        assert record.rec_len == PktHdr.__hdr_len__ + 40
        assert record.cum_drops == 2
        assert record.ts == 1000
        assert record.data == data
        assert record.preview_range == (0, PREVIEW_OCTETS)
        assert record.preview_len == PREVIEW_OCTETS
        assert record.unsaved_len == 40
        assert record.stored_hidden_len == 8
        assert record.is_capture_truncated
        assert record.is_preview_clipped

    def test_tuple_api_still_returns_stored_bytes_only(self):
        reader = Reader(_build_snoop([(80, 40, 0, 1, b'\x02' * 40)]))
        ts, buf = next(reader)
        assert ts == 1
        assert len(buf) == 40

    def test_full_frame_inside_preview(self):
        reader = Reader(_build_snoop([(20, 20, 0, 1, b'\x03' * 20)]))
        rows = list(iter_audit(reader))
        frame = next(row for row in rows if isinstance(row, FrameAudit))
        assert frame.status == FRAME_FULL
        assert frame.unsaved_len == 0
        assert frame.stored_hidden_len == 0
        assert (frame.preview_start, frame.preview_end) == (0, 20)

    def test_preview_clip_keeps_every_byte_on_disk(self):
        # incl_len == orig_len: nothing was lost at capture time, the preview
        # window alone hides the trailing 28 octets.
        reader = Reader(_build_snoop([(60, 60, 0, 1, b'\x04' * 60)]))
        frame = next(row for row in iter_audit(reader)
                     if isinstance(row, FrameAudit))
        assert frame.status == FRAME_PREVIEW_CLIPPED
        assert frame.unsaved_len == 0
        assert frame.stored_hidden_len == 28
        assert (frame.preview_start, frame.preview_end) == (0, PREVIEW_OCTETS)

        record = next(Reader(_build_snoop([(60, 60, 0, 1, b'\x04' * 60)]))
                      .iter_records())
        # the hidden tail is still present in the stored data
        assert len(record.data) == 60
        assert record.data[PREVIEW_OCTETS:] == b'\x04' * 28

    def test_capture_truncation_bytes_are_not_on_disk(self):
        # incl_len < orig_len: 40 wire octets were never stored and must not
        # be reconstructed from the preview or anywhere else.
        reader = Reader(_build_snoop([(80, 40, 0, 1, b'\x05' * 40)]))
        frame = next(row for row in iter_audit(reader)
                     if isinstance(row, FrameAudit))
        assert frame.status == FRAME_CAPTURE_TRUNCATED
        assert frame.unsaved_len == 40
        record = next(Reader(_build_snoop([(80, 40, 0, 1, b'\x05' * 40)]))
                      .iter_records())
        assert len(record.data) == 40

    def test_cum_drops_classify_only_the_interval(self):
        reader = Reader(_build_snoop([
            (20, 20, 0, 1, b'\x06' * 20),
            (20, 20, 3, 2, b'\x07' * 20),
        ]))
        intervals = [row for row in iter_audit(reader)
                     if isinstance(row, IntervalAudit)]
        positions = [iv.position for iv in intervals]
        assert positions == ['before-first', 'between', 'after-last']
        before, between, after = intervals
        assert before.status == INTERVAL_UNOBSERVED and before.drop_delta == 0
        assert between.status == INTERVAL_CAPTURE_DROPS
        assert between.drop_delta == 3
        assert after.status == INTERVAL_UNOBSERVED and after.drop_delta == 0

    def test_silent_time_gap_is_unobserved_not_empty(self):
        # cum_drops stays 0 across a time gap: no evidence either way.
        reader = Reader(_build_snoop([
            (20, 20, 0, 1, b'\x08' * 20),
            (20, 20, 0, 9, b'\x09' * 20),
        ]))
        between = next(row for row in iter_audit(reader)
                       if isinstance(row, IntervalAudit)
                       and row.position == 'between')
        assert between.status == INTERVAL_UNOBSERVED
        assert between.drop_delta == 0

    def test_rows_alternate_and_preserve_record_position(self):
        reader = Reader(_build_snoop([
            (20, 20, 0, 1, b'\x0a' * 20),
            (20, 20, 1, 2, b'\x0b' * 20),
        ]))
        rows = list(iter_audit(reader))
        kinds = [type(row).__name__ for row in rows]
        assert kinds == [
            'IntervalAudit', 'FrameAudit',
            'IntervalAudit', 'FrameAudit', 'IntervalAudit',
        ]
        frames = [row for row in rows if isinstance(row, FrameAudit)]
        assert [frame.index for frame in frames] == [0, 1]


def _fixture_path(name):
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, os.pardir, 'examples', 'data', name)


class TestSnoopFixtureRegression(object):
    """Regression over the two committed local snoop captures.

    These binary files are the evidence the investigator re-opens; assertions
    pin down one explicit preview clip, one capture-time loss and the
    unobserved spans, and confirm no bytes are invented for missing frames.
    """

    def test_preview_clip_fixture_hides_bytes_that_remain_on_disk(self):
        import os
        from .compat import BytesIO as _BytesIO
        path = _fixture_path('snoop_preview_clip.snoop')
        if not os.path.exists(path):
            import pytest
            pytest.skip('snoop fixture not shipped in this install')

        with open(path, 'rb') as fh:
            reader = Reader(_BytesIO(fh.read()))

        frames = [row for row in iter_audit(reader)
                  if isinstance(row, FrameAudit)]
        assert [frame.status for frame in frames] == [
            FRAME_FULL, FRAME_PREVIEW_CLIPPED, FRAME_FULL]

        clipped = frames[1]
        assert clipped.orig_len == clipped.incl_len == 60
        assert (clipped.preview_start, clipped.preview_end) == (
            0, PREVIEW_OCTETS)
        assert clipped.stored_hidden_len == 28
        assert clipped.unsaved_len == 0

        record = next(r for r in Reader(
            open(path, 'rb')).iter_records() if r.index == 1)
        assert len(record.data) == 60
        assert record.data[PREVIEW_OCTETS:] == b'\xa1' * 28

    def test_capture_gap_fixture_locates_truncation_drops_and_gaps(self):
        import os
        from .compat import BytesIO as _BytesIO
        path = _fixture_path('snoop_capture_gap.snoop')
        if not os.path.exists(path):
            import pytest
            pytest.skip('snoop fixture not shipped in this install')

        with open(path, 'rb') as fh:
            rows = list(iter_audit(Reader(_BytesIO(fh.read()))))

        frames = [row for row in rows if isinstance(row, FrameAudit)]
        intervals = [row for row in rows if isinstance(row, IntervalAudit)]

        assert [frame.status for frame in frames] == [
            FRAME_FULL,
            FRAME_CAPTURE_TRUNCATED,
            FRAME_FULL,
            FRAME_PREVIEW_CLIPPED,
        ]

        truncated = frames[1]
        assert truncated.orig_len == 80 and truncated.incl_len == 40
        assert truncated.unsaved_len == 40
        assert truncated.stored_hidden_len == 8
        # the 40 missing wire octets are genuinely absent from storage
        with open(path, 'rb') as fh:
            stored = next(r for r in Reader(fh).iter_records()
                          if r.index == 1)
        assert len(stored.data) == 40

        drop_span = next(iv for iv in intervals
                         if iv.status == INTERVAL_CAPTURE_DROPS)
        assert drop_span.drop_delta == 3
        # cumulative drops describe an interval, never produce a frame row
        assert len(frames) == 4

        unobserved = [iv for iv in intervals
                      if iv.status == INTERVAL_UNOBSERVED]
        assert [iv.position for iv in unobserved] == [
            'before-first', 'between', 'between', 'after-last']

    def test_empty_file_yields_no_audit_rows(self):
        from .compat import BytesIO as _BytesIO
        reader = Reader(_BytesIO(bytes(FileHdr())))
        assert list(iter_audit(reader)) == []
