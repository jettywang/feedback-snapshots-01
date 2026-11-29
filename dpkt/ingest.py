# -*- coding: utf-8 -*-
"""Offline capture ingestion with source-reconciled deduplication.

Archiving jobs can import the same capture twice, and ordinary traffic can be
recorded byte-for-byte on two different interfaces.  A hash of the packet
bytes alone cannot tell these cases apart.  This module therefore keeps, for
every captured record, the *provenance* needed to reconcile where the bytes
came from:

* a capture-file identity (a content hash, stable across re-imports), and
* the record position inside that file (record ordinal and byte offset),
* plus the observing interface and traffic direction when the format records
  them.

Two sightings are treated as the same observation only when they share the
same capture identity *and* record position.  Identical bytes seen on two
different interfaces stay independent, while re-reading the same archive is
recognised as a duplicate.

Archives written before provenance was captured (classic libpcap, or bare
records fed in directly) do not carry interface, direction or source
coordinates; those identities are reported explicitly instead of being
guessed.
"""
from __future__ import absolute_import
from __future__ import print_function

import hashlib
from struct import unpack as struct_unpack

from . import pcap
from . import pcapng
from .compat import BytesIO

# Sentinels for provenance that an archive cannot provide.  Using explicit,
# namespaced strings (rather than ``None``) keeps the gap visible in reports
# and avoids silently colliding with a real interface id / index of zero.
IDENTITY_UNKNOWN = 'unknown'
INTERFACE_UNKNOWN = 'unknown-interface'
DIRECTION_UNKNOWN = 'unknown-direction'
SOURCE_UNKNOWN = 'unknown-source'
POSITION_UNKNOWN = 'unknown-position'

# pcapng Enhanced Packet Block flags option (code 2); the low two bits give
# the direction.  See https://pcapng.github.io/pcapng/#epb_flags.
_PCAPNG_OPT_EPB_FLAGS = 2
_PCAPNG_FLAG_INBOUND = 0b01
_PCAPNG_FLAG_OUTBOUND = 0b10

DIRECTION_INBOUND = 'inbound'
DIRECTION_OUTBOUND = 'outbound'


class CaptureSource(object):
    """Identity of a capture file being ingested.

    The identity is the SHA-256 of the file contents, so re-importing an
    unchanged archive yields the same :attr:`source_id` even when the file is
    copied to a new path or given a different name.
    """

    def __init__(self, source_id, name=None, file_format=None):
        self.source_id = source_id
        self.name = name if name is not None else SOURCE_UNKNOWN
        self.file_format = file_format if file_format is not None else IDENTITY_UNKNOWN

    @classmethod
    def from_bytes(cls, data, name=None):
        source_id = hashlib.sha256(data).hexdigest()
        file_format = detect_format(data)
        return cls(source_id, name=name, file_format=file_format)

    def __repr__(self):
        return 'CaptureSource(source_id=%r, name=%r, file_format=%r)' % (
            self.source_id, self.name, self.file_format)

    def __eq__(self, other):
        return isinstance(other, CaptureSource) and other.source_id == self.source_id

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(self.source_id)


def detect_format(data):
    """Return ``'pcapng'`` or ``'pcap'`` for a capture blob, else ``None``."""
    if len(data) >= 8:
        # pcapng files always open with a Section Header Block whose block
        # type reads as 0x0A0D0D0A in either byte order
        if struct_unpack('<I', data[:4])[0] == pcapng.PCAPNG_BT_SHB or \
                struct_unpack('>I', data[:4])[0] == pcapng.PCAPNG_BT_SHB:
            return 'pcapng'
    if len(data) >= 4:
        # interpret the leading magic in both byte orders so endianness of
        # the source file does not affect detection
        magic_le = struct_unpack('<I', data[:4])[0]
        magic_be = struct_unpack('>I', data[:4])[0]
        if magic_le in pcap.MAGIC_TO_PKT_HDR or magic_be in pcap.MAGIC_TO_PKT_HDR:
            return 'pcap'
    return None


class Observation(object):
    """A single sighting of some packet bytes with its provenance.

    Attributes:
        content: the raw captured packet bytes.
        source: :class:`CaptureSource` the record was read from.
        record_index: zero-based ordinal of the record within the capture,
            or :data:`POSITION_UNKNOWN` for bare/legacy records.
        offset: byte offset of the record's packet header/block within the
            capture, or :data:`POSITION_UNKNOWN` for bare/legacy records.
        interface: observing interface identifier, or
            :data:`INTERFACE_UNKNOWN`.
        direction: :data:`DIRECTION_INBOUND`, :data:`DIRECTION_OUTBOUND` or
            :data:`DIRECTION_UNKNOWN`.
        undetermined: tuple of provenance fields the archive could not supply.
    """

    def __init__(self, content, source, record_index=POSITION_UNKNOWN,
                 offset=POSITION_UNKNOWN, interface=INTERFACE_UNKNOWN,
                 direction=DIRECTION_UNKNOWN, undetermined=None):
        self.content = content
        self.source = source
        self.record_index = record_index
        self.offset = offset
        self.interface = interface
        self.direction = direction
        self.undetermined = tuple(undetermined) if undetermined else ()

    @property
    def has_position(self):
        """True when the record position inside the capture is known."""
        return (self.record_index != POSITION_UNKNOWN and
                self.offset != POSITION_UNKNOWN)

    @property
    def coordinate(self):
        """The (source identity, record position) coordinate, or ``None``.

        ``None`` means the observation cannot be reconciled against a
        specific capture location (legacy/bare input) and therefore can only
        be grouped by content, never de-duplicated by position.
        """
        if not self.has_position or self.source.source_id == SOURCE_UNKNOWN:
            return None
        return (self.source.source_id, self.record_index, self.offset)

    @property
    def descriptor(self):
        """Stable human-readable identity label used in undetermined reports."""
        return '%s#record=%s@offset=%s' % (
            self.source.source_id, self.record_index, self.offset)

    def __repr__(self):
        return ('Observation(%d bytes, source=%r, record=%r, offset=%r, '
                'interface=%r, direction=%r)') % (
            len(self.content), self.source.source_id, self.record_index,
            self.offset, self.interface, self.direction)


def _undetermined_for(interface, direction, has_position):
    missing = []
    if interface == INTERFACE_UNKNOWN:
        missing.append('interface')
    if direction == DIRECTION_UNKNOWN:
        missing.append('direction')
    if not has_position:
        missing.append('source_position')
    return tuple(missing)


def iter_pcap_observations(data, source):
    """Yield :class:`Observation` objects from classic libpcap bytes.

    Classic pcap stores neither an interface id nor a direction, so every
    observation reports those identities as undetermined.  Record position
    (ordinal and byte offset) is reconstructed while scanning.
    """
    little = struct_unpack('<I', data[:4])[0] in (
        pcap.PMUDPCT_MAGIC, pcap.PMUDPCT_MAGIC_NANO, pcap.PACPDOM_MAGIC)
    file_hdr_cls = pcap.LEFileHdr if little else pcap.FileHdr
    file_hdr = file_hdr_cls(data[:pcap.FileHdr.__hdr_len__])
    pkt_hdr_cls = pcap.MAGIC_TO_PKT_HDR[file_hdr.magic]
    hdr_len = pkt_hdr_cls.__hdr_len__

    offset = pcap.FileHdr.__hdr_len__
    record_index = 0
    total = len(data)
    while offset + hdr_len <= total:
        hdr = pkt_hdr_cls(data[offset:offset + hdr_len])
        caplen = hdr.caplen
        pkt_start = offset + hdr_len
        content = data[pkt_start:pkt_start + caplen]
        undetermined = _undetermined_for(INTERFACE_UNKNOWN,
                                         DIRECTION_UNKNOWN, True)
        yield Observation(
            content, source, record_index=record_index, offset=offset,
            interface=INTERFACE_UNKNOWN, direction=DIRECTION_UNKNOWN,
            undetermined=undetermined)
        record_index += 1
        offset = pkt_start + caplen


def _pcapng_direction(epb):
    for opt in epb.opts:
        if opt.code == _PCAPNG_OPT_EPB_FLAGS:
            flags = struct_unpack(epb.__hdr_fmt__[0] + 'I', opt.data[:4])[0]
            if flags & 0b11 == _PCAPNG_FLAG_INBOUND:
                return DIRECTION_INBOUND
            if flags & 0b11 == _PCAPNG_FLAG_OUTBOUND:
                return DIRECTION_OUTBOUND
    return DIRECTION_UNKNOWN


def iter_pcapng_observations(data, source):
    """Yield :class:`Observation` objects from pcapng bytes.

    Interface ids come from each packet block; interface names, when present,
    are resolved from the Interface Description Blocks.  Direction is read
    from the EPB flags option when recorded, otherwise reported unknown.
    """
    # The Section Header Block opens with an 8-byte block header (type +
    # length); the Byte-Order Magic therefore sits at offset 8.  Read it with
    # fixed big-endian unpacking: a little-endian section stores the bytes
    # 4d 3c 2b 1a, which decode to BYTE_ORDER_MAGIC_LE (mirrors the test used
    # by pcapng.Reader).
    bom = struct_unpack('>I', data[8:12])[0]
    little = bom == pcapng.BYTE_ORDER_MAGIC_LE
    endian = '<' if little else '>'
    idb_cls = pcapng.InterfaceDescriptionBlockLE if little \
        else pcapng.InterfaceDescriptionBlock
    epb_cls = pcapng.EnhancedPacketBlockLE if little \
        else pcapng.EnhancedPacketBlock
    pb_cls = pcapng.PacketBlockLE if little else pcapng.PacketBlock

    interface_names = {}
    iface_counter = 0
    record_index = 0
    offset = 0
    total = len(data)

    while offset + 8 <= total:
        blk_type, blk_len = struct_unpack(endian + 'II', data[offset:offset + 8])
        block = data[offset:offset + blk_len]
        if len(block) < blk_len:
            break

        if blk_type == pcapng.PCAPNG_BT_IDB:
            idb = idb_cls(block)
            name = idb_counter_name(iface_counter)
            for opt in idb.opts:
                if opt.code == pcapng.PCAPNG_OPT_IF_NAME:
                    name = opt.data.decode('utf-8', 'replace')
                    break
            interface_names[iface_counter] = name
            iface_counter += 1

        elif blk_type in (pcapng.PCAPNG_BT_EPB, pcapng.PCAPNG_BT_PB):
            pkt_block = epb_cls(block) if blk_type == pcapng.PCAPNG_BT_EPB \
                else pb_cls(block)
            iface_id = pkt_block.iface_id
            # fall back to an explicit unknown when no IDB described the id
            interface = interface_names.get(iface_id, INTERFACE_UNKNOWN)
            direction = _pcapng_direction(pkt_block)
            undetermined = _undetermined_for(interface, direction, True)
            yield Observation(
                pkt_block.pkt_data, source, record_index=record_index,
                offset=offset, interface=interface, direction=direction,
                undetermined=undetermined)
            record_index += 1

        offset += blk_len


def idb_counter_name(iface_counter):
    return 'interface-%d' % iface_counter


def iter_observations(data, source=None, name=None):
    """Scan capture bytes and yield provenance-aware observations.

    The capture format (libpcap vs pcapng) is detected from the magic bytes.
    A :class:`CaptureSource` is derived from the content hash unless one is
    supplied.
    """
    if source is None:
        source = CaptureSource.from_bytes(data, name=name)
    file_format = detect_format(data)
    if file_format == 'pcapng':
        for obs in iter_pcapng_observations(data, source):
            yield obs
    elif file_format == 'pcap':
        for obs in iter_pcap_observations(data, source):
            yield obs
    else:
        raise ValueError('unknown capture format: expected libpcap or pcapng')


class IngestionLedger(object):
    """Reconciles observations by capture source and record position.

    Holds the de-duplicated observations plus the statistics needed to audit
    the result: total sightings ingested, how many were dropped as exact
    re-imports, how many distinct byte payloads exist, and how many distinct
    source coordinates own them.
    """

    def __init__(self):
        self.observations = []
        self._coordinates = set()
        self._content_groups = {}
        self._coordinates_by_content = {}
        self.duplicates = []
        self.undetermined_identities = {}

    @property
    def total_observations(self):
        """Sightings kept after de-duplication."""
        return len(self.observations)

    @property
    def total_sightings(self):
        """Every record ingested, including dropped duplicates."""
        return self.total_observations + len(self.duplicates)

    @property
    def duplicate_count(self):
        return len(self.duplicates)

    @property
    def distinct_contents(self):
        """Number of distinct packet byte payloads."""
        return len(self._content_groups)

    @property
    def distinct_coordinates(self):
        """Number of distinct (source, record position) coordinates owned."""
        return len(self._coordinates)

    def content_count(self, content):
        """How many independent source coordinates carry identical content."""
        return len(self._coordinates_by_content.get(content, ()))

    def content_occurrences(self, content):
        """All occurrences (observations) carrying identical content."""
        return list(self._content_groups.get(content, ()))

    def add(self, observation):
        """Add one observation, dropping exact (source, position) duplicates."""
        coordinate = observation.coordinate
        if coordinate is not None:
            if coordinate in self._coordinates:
                self.duplicates.append(observation)
                return self
            self._coordinates.add(coordinate)
            self._coordinates_by_content.setdefault(
                observation.content, set()).add(coordinate)
        else:
            # Legacy/bare records have no position to reconcile; they can be
            # grouped by content but must never be silently dropped.
            self._coordinates_by_content.setdefault(observation.content, set())

        self.observations.append(observation)
        self._content_groups.setdefault(observation.content, []).append(observation)
        if observation.undetermined:
            self.undetermined_identities[observation.descriptor] = \
                list(observation.undetermined)
        return self

    def reconcile(self, observations):
        """Add an iterable of observations and return the ledger."""
        for observation in observations:
            self.add(observation)
        return self

    def undetermined_report(self):
        """Return ``{descriptor: [missing fields]}`` for legacy identities."""
        return dict(self.undetermined_identities)


def ingest_bytes(data, name=None, ledger=None):
    """Ingest capture bytes into a ledger, de-duplicating by source position."""
    if ledger is None:
        ledger = IngestionLedger()
    source = CaptureSource.from_bytes(data, name=name)
    return ledger.reconcile(iter_observations(data, source=source))


def ingest_file(fileobj, ledger=None):
    """Ingest an open capture file object (libpcap or pcapng)."""
    data = fileobj.read()
    name = getattr(fileobj, 'name', None)
    return ingest_bytes(data, name=name, ledger=ledger)


def ingest_path(path, ledger=None):
    """Ingest a capture file from a filesystem path."""
    with open(path, 'rb') as fileobj:
        return ingest_file(fileobj, ledger=ledger)


def legacy_observation(content, source=None):
    """Build an observation whose provenance cannot be determined.

    Models old archives / bare records that were saved without interface,
    direction or source coordinates.  Every one of those identities is flagged
    as undetermined so the gap is reported rather than guessed.
    """
    if source is None:
        source = CaptureSource(SOURCE_UNKNOWN)
    undetermined = _undetermined_for(INTERFACE_UNKNOWN,
                                     DIRECTION_UNKNOWN, False)
    return Observation(
        content, source, record_index=POSITION_UNKNOWN,
        offset=POSITION_UNKNOWN, interface=INTERFACE_UNKNOWN,
        direction=DIRECTION_UNKNOWN, undetermined=undetermined)


################################################################################
#                                    TESTS                                     #
################################################################################

def _two_interface_pcapng():
    """Build a pcapng with two interfaces and overlapping/unique payloads."""
    idb0 = pcapng.InterfaceDescriptionBlockLE(
        linktype=pcapng.DLT_EN10MB, snaplen=0x40000, opts=[
            pcapng.PcapngOptionLE(code=pcapng.PCAPNG_OPT_IF_NAME, data=b'eth0'),
            pcapng.PcapngOptionLE()])
    idb1 = pcapng.InterfaceDescriptionBlockLE(
        linktype=pcapng.DLT_EN10MB, opts=[
            pcapng.PcapngOptionLE(code=pcapng.PCAPNG_OPT_IF_NAME, data=b'eth1'),
            pcapng.PcapngOptionLE()])
    shb = pcapng.SectionHeaderBlockLE(opts=[pcapng.PcapngOptionLE()])

    fobj = BytesIO()
    writer = pcapng.Writer(fobj, shb=shb, idb=[idb0, idb1])
    shared = b'\x08\x00\x27\x96shared-identical-bytes'
    only_eth1 = b'only-seen-on-eth1'
    # interface 0 sees the shared payload (default iface_id 0)
    writer.writepkt(shared, ts=1.0)
    # interface 1 observes the very same bytes
    writer.writepkt(pcapng.EnhancedPacketBlockLE(iface_id=1, pkt_data=shared), ts=2.0)
    # interface 1 also has a unique record
    writer.writepkt(pcapng.EnhancedPacketBlockLE(iface_id=1, pkt_data=only_eth1), ts=3.0)
    return fobj.getvalue(), shared, only_eth1


def _single_pcap(payload):
    """Build a classic libpcap blob carrying one record."""
    fobj = BytesIO()
    writer = pcap.Writer(fobj, linktype=pcap.DLT_EN10MB)
    writer.writepkt(payload, ts=1.0)
    return fobj.getvalue()


def test_capture_source_stable_across_reread():
    data, _, _ = _two_interface_pcapng()
    first = CaptureSource.from_bytes(data, name='copy-a.pcapng')
    second = CaptureSource.from_bytes(data, name='renamed-copy.pcapng')
    # identity is content based; the path/name must not influence it
    assert first.source_id == second.source_id
    assert first.file_format == 'pcapng'
    assert first.name == 'copy-a.pcapng'
    assert second.name == 'renamed-copy.pcapng'
    assert first == second and hash(first) == hash(second)


def test_two_interfaces_keep_independent_observations():
    data, shared, only_eth1 = _two_interface_pcapng()
    ledger = ingest_bytes(data, name='tap.pcapng')

    # three records ingested, none dropped: distinct interfaces stay separate
    assert ledger.total_sightings == 3
    assert ledger.total_observations == 3
    assert ledger.duplicate_count == 0
    assert ledger.distinct_contents == 2

    # the identical bytes are owned by two independent source coordinates
    assert ledger.content_count(shared) == 2
    shared_obs = ledger.content_occurrences(shared)
    interfaces = sorted(obs.interface for obs in shared_obs)
    assert interfaces == ['eth0', 'eth1']
    coordinates = {obs.coordinate for obs in shared_obs}
    assert len(coordinates) == 2
    # output bytes round-trip exactly
    assert b''.join(obs.content for obs in shared_obs) == shared + shared
    assert ledger.content_count(only_eth1) == 1


def test_rereading_same_archive_is_deduplicated():
    data, shared, only_eth1 = _two_interface_pcapng()
    ledger = IngestionLedger()
    ingest_bytes(data, name='tap.pcapng', ledger=ledger)
    # an archiving job imports the identical capture a second time
    ingest_bytes(data, name='tap.pcapng', ledger=ledger)

    # six sightings offered, but only the three original coordinates kept
    assert ledger.total_sightings == 6
    assert ledger.total_observations == 3
    assert ledger.duplicate_count == 3
    assert ledger.distinct_coordinates == 3
    # independent ownership of the shared bytes is preserved
    assert ledger.content_count(shared) == 2
    assert ledger.content_count(only_eth1) == 1
    # every emitted payload still round-trips to the exact input bytes
    kept = b''.join(obs.content for obs in ledger.observations)
    assert kept == shared + shared + only_eth1


def test_reconcilable_observations_are_reproducible():
    data, _, _ = _two_interface_pcapng()
    first = ingest_bytes(data)
    second = ingest_bytes(data)
    # identical inputs produce identical, independently-checkable coordinates
    assert [o.coordinate for o in first.observations] == \
        [o.coordinate for o in second.observations]
    assert first.distinct_coordinates == second.distinct_coordinates == 3


def test_classic_pcap_flags_undetermined_identity():
    payload = b'legacy-capture-bytes'
    data = _single_pcap(payload)
    ledger = ingest_bytes(data, name='old.pcap')

    assert ledger.total_observations == 1
    obs = ledger.observations[0]
    assert obs.content == payload
    # position is reconstructed and therefore still reconcilable ...
    assert obs.has_position and obs.record_index == 0
    # ... but interface and direction were never recorded by classic pcap
    assert obs.interface == INTERFACE_UNKNOWN
    assert obs.direction == DIRECTION_UNKNOWN
    report = ledger.undetermined_report()
    missing = report[obs.descriptor]
    assert 'interface' in missing and 'direction' in missing
    assert 'source_position' not in missing


def test_bare_legacy_records_have_no_reconcilable_identity():
    payload = b'pre-provenance-record'
    obs = legacy_observation(payload)
    ledger = IngestionLedger().add(obs)

    assert obs.coordinate is None
    assert obs.has_position is False
    report = ledger.undetermined_report()
    missing = report[obs.descriptor]
    # interface, direction and source position are all unknowable
    assert set(missing) == {'interface', 'direction', 'source_position'}
    # bare records are grouped by content but never dropped as duplicates
    ledger.add(legacy_observation(payload))
    assert ledger.total_observations == 2
    assert ledger.duplicate_count == 0
    assert ledger.content_count(payload) == 0


def test_unknown_format_raises():
    import pytest
    with pytest.raises(ValueError):
        ingest_bytes(b'not a capture' * 4)


def test_pcapng_direction_flags_and_big_endian():
    from struct import pack as struct_pack
    # big-endian section: one IDB with a name, one inbound EPB, one outbound
    idb = pcapng.InterfaceDescriptionBlock(opts=[
        pcapng.PcapngOption(code=pcapng.PCAPNG_OPT_IF_NAME, data=b'wan0'),
        pcapng.PcapngOption()])
    shb = pcapng.SectionHeaderBlock(opts=[pcapng.PcapngOption()])
    inbound = pcapng.EnhancedPacketBlock(iface_id=0, pkt_data=b'ping', opts=[
        pcapng.PcapngOption(code=_PCAPNG_OPT_EPB_FLAGS,
                            data=struct_pack('>I', _PCAPNG_FLAG_INBOUND)),
        pcapng.PcapngOption()])
    outbound = pcapng.EnhancedPacketBlock(iface_id=0, pkt_data=b'pong', opts=[
        pcapng.PcapngOption(code=_PCAPNG_OPT_EPB_FLAGS,
                            data=struct_pack('>I', _PCAPNG_FLAG_OUTBOUND)),
        pcapng.PcapngOption()])
    blob = bytes(shb) + bytes(idb) + bytes(inbound) + bytes(outbound)

    assert detect_format(blob) == 'pcapng'
    ledger = ingest_bytes(blob)
    directions = [obs.direction for obs in ledger.observations]
    assert directions == [DIRECTION_INBOUND, DIRECTION_OUTBOUND]
    # interface name resolved, so only nothing is undetermined here
    assert all(not obs.undetermined for obs in ledger.observations)
    assert all(obs.interface == 'wan0' for obs in ledger.observations)


def test_pcap_offsets_match_reference_reader():
    fobj = BytesIO()
    writer = pcap.Writer(fobj, linktype=pcap.DLT_EN10MB)
    for payload in (b'aaaa', b'bbbbbbbb', b'cc'):
        writer.writepkt(payload, ts=1.0)
    blob = fobj.getvalue()

    reference = [pkt for _, pkt in pcap.Reader(BytesIO(blob))]
    observations = list(iter_observations(blob))
    assert [obs.content for obs in observations] == reference
    # positions are monotonic, zero-based and reconcilable
    assert [obs.record_index for obs in observations] == [0, 1, 2]
    assert observations[0].offset == pcap.FileHdr.__hdr_len__
    assert all(obs.coordinate is not None for obs in observations)


def test_ingest_file_and_path_roundtrip(tmp_path):
    data, shared, _ = _two_interface_pcapng()
    path = tmp_path / 'capture.pcapng'
    path.write_bytes(data)

    from_file = ingest_file(open(str(path), 'rb'))
    from_path = ingest_path(str(path))
    assert from_file.distinct_coordinates == from_path.distinct_coordinates == 3
    assert from_file.content_count(shared) == 2
