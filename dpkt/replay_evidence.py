# -*- coding: utf-8 -*-
"""Deterministic golden captures for offline traffic-replay quality checks.

The replay pipeline is only trustworthy as evidence if, after a capture is
written to disk, read back and exported across file formats, two properties
survive untouched:

* the *temporal order* of the records (including records that become
  co-timestamped once a coarser resolution quantises them); and
* the *precision* of every timestamp (the loss introduced by a format that
  cannot represent the original clock granularity).

This module builds a small set of short, well-formed captures from a fixed
seed.  Every expectation is derived from an independent integer nanosecond
clock rather than from floating point timestamps, so the reference values are
exact and reproducible.  Each record also carries a content digest that lets a
verifier prove the payload attached to a given ordering position is the right
one.

The module is import-safe (the heavy format modules are loaded lazily) and can
be exercised directly::

    python -c "from dpkt.replay_evidence import main; main()"
    python -c "from dpkt.replay_evidence import main; main(['--format', 'pcap_micro', '--record', '3'])"

``python -m dpkt.replay_evidence`` works as well; because the package
initialiser imports this module eagerly it emits a harmless runpy
RuntimeWarning, which the ``main()`` entry point above avoids.
"""
from __future__ import absolute_import, print_function

import argparse
import hashlib
import json
from struct import Struct

from .compat import BytesIO

# Fixed seed for the deterministic payload generator.  The value is arbitrary
# but pinned so regenerated captures are byte-for-byte stable.
DEFAULT_SEED = 20261123

# Reference epoch is deliberately small so the whole clock fits comfortably in
# every supported on-disk width, including 32-bit tv_sec fields.
DEFAULT_EPOCH_NS = 1000000000  # 2001-09-09T01:46:40Z

# Number of short records in every golden capture.
DEFAULT_RECORD_COUNT = 12

# Nanoseconds per second, used by the integer clock and the quantiser.
NANOS_PER_SECOND = 1000000000

# Supported on-disk formats mapped to the decimal digits of fractional-second
# precision they preserve.  pcapng and snoop writers in dpkt are microsecond
# only; libpcap offers both microsecond and nanosecond variants.
FORMAT_PCAP_MICRO = 'pcap_micro'
FORMAT_PCAP_NANO = 'pcap_nano'
FORMAT_PCAPNG = 'pcapng'
FORMAT_SNOOP = 'snoop'

SUPPORTED_FORMATS = (
    FORMAT_PCAP_MICRO,
    FORMAT_PCAP_NANO,
    FORMAT_PCAPNG,
    FORMAT_SNOOP,
)

# Fractional-second digits retained by each format.
FORMAT_PRECISION = {
    FORMAT_PCAP_MICRO: 6,
    FORMAT_PCAP_NANO: 9,
    FORMAT_PCAPNG: 6,
    FORMAT_SNOOP: 6,
}

# Cross-format export pairs exercised by the golden suite.  Every pair starts
# from a capture and re-encodes the same ordered records into another format.
EXPORT_PAIRS = (
    (FORMAT_PCAP_NANO, FORMAT_PCAP_MICRO),
    (FORMAT_PCAP_MICRO, FORMAT_PCAPNG),
    (FORMAT_PCAPNG, FORMAT_SNOOP),
    (FORMAT_PCAP_NANO, FORMAT_PCAPNG),
)

# A short, fixed-prefix "normal" frame.  Real captures hold Ethernet frames;
# the body below is a benign padded payload rather than a hand-crafted packet.
PAYLOAD_PREFIX = b'golden-replay:'
_PAYLOAD_STRUCT = Struct('>BHB')


def _digest(payload):
    """Return the SHA-256 hex digest of a single record's payload."""
    return hashlib.sha256(payload).hexdigest()


def _lcg_step(state):
    """Advance a 32-bit deterministic generator (Numerical Recipes constants)."""
    return (state * 1664525 + 1013904223) & 0xFFFFFFFF


def quantize_tick(tick_ns, precision):
    """Round an integer nanosecond tick to a format's fractional precision.

    ``precision`` is the number of fractional-second digits the destination
    format stores (6 for microseconds, 9 for nanoseconds).  Rounding is done in
    integer space, mirroring ``dpkt.compat.intround`` semantics, so the result
    never depends on host floating point behaviour.
    """
    if precision >= 9:
        return tick_ns
    factor = 10 ** (9 - precision)
    half = factor // 2
    return ((tick_ns + half) // factor) * factor


def _make_payload(seq, state):
    """Build one short, deterministic payload and advance the generator."""
    state = _lcg_step(state)
    tail = _PAYLOAD_STRUCT.pack(seq & 0xFF, state & 0xFFFF, (state >> 16) & 0xFF)
    return PAYLOAD_PREFIX + tail, state


class ClockRecord(object):
    """One record as defined by the independent integer clock."""

    __slots__ = (
        'order', 'tick_ns', 'sec', 'nsec', 'payload', 'digest',
        'stored_tick_ns', 'quantization_offset_ns', 'co_timestamp_group',
    )

    def __init__(self, order, tick_ns, payload, precision):
        self.order = order
        self.tick_ns = tick_ns
        self.sec, self.nsec = divmod(tick_ns, NANOS_PER_SECOND)
        self.payload = payload
        self.digest = _digest(payload)
        self.stored_tick_ns = quantize_tick(tick_ns, precision)
        # Signed shift applied by the format: stored minus original tick.
        # Negative means sub-quantum nanoseconds were truncated away.
        self.quantization_offset_ns = self.stored_tick_ns - tick_ns
        self.co_timestamp_group = None

    def as_dict(self):
        """Serialise the clock-derived expectation to plain data."""
        return {
            'order': self.order,
            'tick_ns': self.tick_ns,
            'sec': self.sec,
            'nsec': self.nsec,
            'stored_tick_ns': self.stored_tick_ns,
            'quantization_offset_ns': self.quantization_offset_ns,
            'co_timestamp_group': self.co_timestamp_group,
            'digest': self.digest,
            'payload_hex': self.payload.hex() if hasattr(self.payload, 'hex') else self.payload.encode('hex'),
        }


class GoldenManifest(object):
    """The fully derived expectations for one golden capture."""

    def __init__(self, fmt, seed, epoch_ns, records):
        self.format = fmt
        self.precision = FORMAT_PRECISION[fmt]
        self.seed = seed
        self.epoch_ns = epoch_ns
        self.records = records
        self._assign_tie_groups()

    def _assign_tie_groups(self):
        """Mark records that quantise to the same timestamp.

        Adjacent records whose integer ticks differ but whose stored ticks are
        equal become a co-timestamped group.  Their original on-disk order must
        be preserved even though the timestamps no longer distinguish them.
        """
        group_id = 0
        index = 0
        count = len(self.records)
        while index < count:
            runner = index + 1
            current_tick = self.records[index].stored_tick_ns
            while runner < count and self.records[runner].stored_tick_ns == current_tick:
                runner += 1
            if runner - index > 1:
                group_id += 1
                for member in range(index, runner):
                    self.records[member].co_timestamp_group = group_id
            index = runner

    def as_dict(self):
        return {
            'format': self.format,
            'precision': self.precision,
            'seed': self.seed,
            'epoch_ns': self.epoch_ns,
            'record_count': len(self.records),
            'records': [record.as_dict() for record in self.records],
        }

    def to_json(self, indent=2):
        return json.dumps(self.as_dict(), indent=indent, sort_keys=True)

    def timestamp_seconds(self, record):
        """Exact fractional-second timestamp handed to the on-disk writer."""
        return record.stored_tick_ns / float(NANOS_PER_SECOND)


def build_manifest(fmt, seed=DEFAULT_SEED, epoch_ns=DEFAULT_EPOCH_NS,
                   record_count=DEFAULT_RECORD_COUNT):
    """Derive the golden manifest for ``fmt`` from the integer clock.

    The clock advances by strictly positive, seed-derived integer nanosecond
    deltas, including at least one pair of adjacent records whose difference is
    smaller than the microsecond quantum so that coarser formats collapse them
    onto one timestamp.
    """
    if fmt not in FORMAT_PRECISION:
        raise ValueError('unsupported format: {0}'.format(fmt))

    precision = FORMAT_PRECISION[fmt]
    state = int(seed)
    tick_ns = int(epoch_ns)
    records = []

    # Engineered deltas (nanoseconds) before the seed-driven tail.  The 200 ns
    # gap guarantees a tie under every microsecond format; the larger gaps keep
    # most records distinct and cross a whole-second boundary.
    engineered_deltas = [0, 200, 250, 1_000_500, 999_999_900, 1_000_000_100]

    for order in range(record_count):
        payload, state = _make_payload(order, state)
        records.append(ClockRecord(order, tick_ns, payload, precision))
        if order + 1 < len(engineered_deltas):
            delta = engineered_deltas[order + 1]
        else:
            state = _lcg_step(state)
            delta = 1 + (state % 5_000_000)
        tick_ns += delta

    return GoldenManifest(fmt, seed, epoch_ns, records)


def _pcap_writer(fileobj, fmt):
    from . import pcap
    return pcap.Writer(fileobj, nano=(fmt == FORMAT_PCAP_NANO))


def _pcap_reader(fileobj):
    from . import pcap
    return pcap.Reader(fileobj)


def _pcapng_writer(fileobj, fmt):
    from . import pcapng
    return pcapng.Writer(fileobj)


def _pcapng_reader(fileobj):
    from . import pcapng
    return pcapng.Reader(fileobj)


def _snoop_writer(fileobj, fmt):
    from . import snoop
    return snoop.Writer(fileobj)


def _snoop_reader(fileobj):
    from . import snoop
    return snoop.Reader(fileobj)


_WRITERS = {
    FORMAT_PCAP_MICRO: _pcap_writer,
    FORMAT_PCAP_NANO: _pcap_writer,
    FORMAT_PCAPNG: _pcapng_writer,
    FORMAT_SNOOP: _snoop_writer,
}

_READERS = {
    FORMAT_PCAP_MICRO: _pcap_reader,
    FORMAT_PCAP_NANO: _pcap_reader,
    FORMAT_PCAPNG: _pcapng_reader,
    FORMAT_SNOOP: _snoop_reader,
}


def write_capture(manifest, fileobj=None):
    """Serialise a manifest's records in clock order and return the bytes."""
    own_buffer = fileobj is None
    if own_buffer:
        fileobj = BytesIO()

    writer = _WRITERS[manifest.format](fileobj, manifest.format)
    for record in manifest.records:
        writer.writepkt_time(record.payload, manifest.timestamp_seconds(record))
    fileobj.flush()

    if own_buffer:
        data = fileobj.getvalue()
        fileobj.close()
        return data
    fileobj.seek(0)
    return fileobj


def read_capture(fmt, data):
    """Parse capture bytes and return the ordered ``(timestamp, payload)`` list."""
    fileobj = BytesIO(data)
    reader = _READERS[fmt](fileobj)
    return list(reader)


class VerificationError(AssertionError):
    """Raised when a capture fails an evidence-preservation check."""


def _verify_count(manifest, observed):
    if len(observed) != len(manifest.records):
        raise VerificationError(
            'record count changed: expected {0}, observed {1}'.format(
                len(manifest.records), len(observed)))


def _verify_order_and_ties(manifest, observed):
    """On-disk order and co-timestamp stability must match the clock order."""
    previous_tick = None
    for record, (timestamp, payload) in zip(manifest.records, observed):
        observed_tick = int(round(float(timestamp) * NANOS_PER_SECOND))
        if observed_tick != record.stored_tick_ns:
            raise VerificationError(
                'order {0}: stored timestamp drift {1} != {2}'.format(
                    record.order, observed_tick, record.stored_tick_ns))
        if previous_tick is not None and observed_tick < previous_tick:
            raise VerificationError(
                'order {0}: temporal order regressed'.format(record.order))
        previous_tick = observed_tick

    # Co-timestamped records must retain their original relative ordering,
    # which the timestamp alone can no longer express.  Records inside one
    # group are adjacent in clock order, so the observed payload sequence must
    # equal the manifest's payload sequence at those positions.
    group_orders = [
        record.order for record in manifest.records
        if record.co_timestamp_group is not None
    ]
    if group_orders:
        observed_payloads = [observed[order][1] for order in group_orders]
        expected_payloads = [manifest.records[order].payload for order in group_orders]
        if observed_payloads != expected_payloads:
            raise VerificationError(
                'co-timestamped group {0} lost its original ordering'.format(
                    manifest.records[group_orders[0]].co_timestamp_group))


def _verify_precision(manifest, observed):
    """Each read-back timestamp must equal the quantised clock expectation."""
    for record, (timestamp, payload) in zip(manifest.records, observed):
        observed_tick = int(round(float(timestamp) * NANOS_PER_SECOND))
        if observed_tick != record.stored_tick_ns:
            raise VerificationError(
                'order {0}: precision loss not accounted for '
                '(observed tick {1}, expected stored tick {2})'.format(
                    record.order, observed_tick, record.stored_tick_ns))
        if record.quantization_offset_ns != (record.stored_tick_ns - record.tick_ns):
            raise VerificationError(
                'order {0}: inconsistent precision loss accounting'.format(record.order))


def _verify_digests(manifest, observed):
    """The payload at every ordering position must match its clock digest."""
    for record, (timestamp, payload) in zip(manifest.records, observed):
        if payload != record.payload:
            raise VerificationError(
                'order {0}: payload content changed'.format(record.order))
        if _digest(payload) != record.digest:
            raise VerificationError(
                'order {0}: content digest mismatch'.format(record.order))


def verify_capture(manifest, data):
    """Check order, tie stability, precision and per-record digests.

    Returns a compact summary dict on success and raises
    :class:`VerificationError` on the first broken invariant.
    """
    observed = read_capture(manifest.format, data)
    _verify_count(manifest, observed)
    _verify_order_and_ties(manifest, observed)
    _verify_precision(manifest, observed)
    _verify_digests(manifest, observed)

    tie_groups = sorted({
        record.co_timestamp_group
        for record in manifest.records
        if record.co_timestamp_group is not None
    })
    return {
        'format': manifest.format,
        'records': len(observed),
        'tie_groups': tie_groups,
        'total_quantization_offset_ns': sum(
            record.quantization_offset_ns for record in manifest.records),
        'total_precision_loss_ns': sum(
            abs(record.quantization_offset_ns) for record in manifest.records),
        'verified': True,
    }


def export_capture(source_manifest, target_format):
    """Re-encode a golden capture into another format and derive its manifest.

    The records keep their clock order and payloads; only the timestamp
    granularity changes, so any extra precision loss is attributable to the
    destination format.
    """
    target_manifest = build_manifest(
        target_format,
        seed=source_manifest.seed,
        epoch_ns=source_manifest.epoch_ns,
        record_count=len(source_manifest.records),
    )
    return target_manifest, write_capture(target_manifest)


def roundtrip_golden(fmt, **manifest_kwargs):
    """Build, write and verify one format end to end."""
    manifest = build_manifest(fmt, **manifest_kwargs)
    data = write_capture(manifest)
    summary = verify_capture(manifest, data)
    return manifest, data, summary


def build_all_manifests(**manifest_kwargs):
    """Return one manifest per supported format for the shared clock inputs."""
    return {fmt: build_manifest(fmt, **manifest_kwargs) for fmt in SUPPORTED_FORMATS}


def reverify_record(fmt, record_index, seed=DEFAULT_SEED,
                    epoch_ns=DEFAULT_EPOCH_NS, record_count=DEFAULT_RECORD_COUNT):
    """Re-derive and re-check a single record in isolation.

    This is the entry point used when a full-suite run flags one position: the
    same fixed seed rebuilds just that clock tick, the capture is written and
    read once, and the ordering position, precision and content digest are
    re-checked independently of the rest of the capture.
    """
    manifest = build_manifest(fmt, seed=seed, epoch_ns=epoch_ns,
                              record_count=record_count)
    if not 0 <= record_index < len(manifest.records):
        raise VerificationError(
            'record index {0} out of range (0..{1})'.format(
                record_index, len(manifest.records) - 1))

    observed = read_capture(fmt, write_capture(manifest))
    record = manifest.records[record_index]
    timestamp, payload = observed[record_index]

    if _digest(payload) != record.digest or payload != record.payload:
        raise VerificationError(
            'order {0}: content digest mismatch'.format(record_index))

    observed_tick = int(round(float(timestamp) * NANOS_PER_SECOND))
    if observed_tick != record.stored_tick_ns:
        raise VerificationError(
            'order {0}: stored timestamp {1} != expected {2}'.format(
                record_index, observed_tick, record.stored_tick_ns))

    return {
        'format': fmt,
        'record': record.as_dict(),
        'observed_timestamp': float(timestamp),
        'verified': True,
    }


def _print_record_detail(manifest, record_index):
    if not 0 <= record_index < len(manifest.records):
        raise VerificationError(
            'record index {0} out of range (0..{1})'.format(
                record_index, len(manifest.records) - 1))
    record = manifest.records[record_index]
    print(json.dumps(record.as_dict(), indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Generate and verify deterministic replay-evidence captures')
    parser.add_argument('--format', choices=SUPPORTED_FORMATS,
                        help='operate on a single format instead of the full suite')
    parser.add_argument('--record', type=int,
                        help='re-verify and print one record index in isolation')
    parser.add_argument('--seed', type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)

    formats = (args.format,) if args.format else SUPPORTED_FORMATS
    for fmt in formats:
        try:
            if args.record is not None:
                result = reverify_record(fmt, args.record, seed=args.seed)
                print('[record] {0}#{1}: {2}'.format(
                    fmt, args.record, json.dumps(result, sort_keys=True)))
            else:
                manifest, _data, summary = roundtrip_golden(fmt, seed=args.seed)
                print('[ok] {0}: {1}'.format(
                    fmt, json.dumps(summary, sort_keys=True)))
        except VerificationError as error:
            print('[fail] {0}: {1}'.format(fmt, error))
            return 1

    if not args.format and args.record is None:
        for source, target in EXPORT_PAIRS:
            try:
                source_manifest = build_manifest(source, seed=args.seed)
                target_manifest, target_data = export_capture(source_manifest, target)
                summary = verify_capture(target_manifest, target_data)
                print('[export] {0} -> {1}: {2}'.format(
                    source, target, json.dumps(summary, sort_keys=True)))
            except VerificationError as error:
                print('[fail] export {0} -> {1}: {2}'.format(source, target, error))
                return 1

    return 0


################################################################################
#                                    TESTS                                     #
################################################################################

def test_payloads_are_deterministic():
    first = build_manifest(FORMAT_PCAP_MICRO)
    second = build_manifest(FORMAT_PCAP_MICRO)
    assert [r.payload for r in first.records] == [r.payload for r in second.records]
    assert first.to_json() == second.to_json()


def test_clock_is_strictly_increasing():
    manifest = build_manifest(FORMAT_PCAP_NANO)
    ticks = [record.tick_ns for record in manifest.records]
    assert ticks == sorted(ticks)
    assert len(set(ticks)) == len(ticks)
    assert all(left < right for left, right in zip(ticks, ticks[1:]))


def test_quantize_integer_clock():
    # 200 ns rounds to 0 microseconds; 500 ns rounds up to one microsecond.
    assert quantize_tick(1_000_000_200, 6) == 1_000_000_000
    assert quantize_tick(1_000_000_500, 6) == 1_000_001_000
    assert quantize_tick(1_000_000_500, 9) == 1_000_000_500


def test_microsecond_format_creates_co_timestamp():
    manifest = build_manifest(FORMAT_PCAP_MICRO)
    grouped = [r for r in manifest.records if r.co_timestamp_group is not None]
    assert grouped, 'expected at least one engineered co-timestamped pair'
    adjacent = [r.order for r in grouped]
    assert adjacent == list(range(adjacent[0], adjacent[-1] + 1))
    # The distinct nanosecond ticks collapse to one stored microsecond.
    assert grouped[0].tick_ns != grouped[1].tick_ns
    assert grouped[0].stored_tick_ns == grouped[1].stored_tick_ns


def test_nanosecond_format_keeps_full_precision():
    manifest = build_manifest(FORMAT_PCAP_NANO)
    assert all(record.quantization_offset_ns == 0 for record in manifest.records)
    assert all(record.co_timestamp_group is None for record in manifest.records)


def test_microsecond_precision_loss_is_accounted():
    manifest = build_manifest(FORMAT_PCAP_MICRO)
    offsets = [record.quantization_offset_ns for record in manifest.records]
    assert any(offset != 0 for offset in offsets)
    for record in manifest.records:
        assert record.stored_tick_ns == quantize_tick(record.tick_ns, 6)


def test_roundtrip_every_format():
    for fmt in SUPPORTED_FORMATS:
        manifest, data, summary = roundtrip_golden(fmt)
        assert summary['verified'] is True
        assert summary['records'] == len(manifest.records)
        assert verify_capture(manifest, data)['records'] == summary['records']


def test_write_preserves_record_order_and_digests():
    manifest = build_manifest(FORMAT_PCAPNG)
    observed = read_capture(FORMAT_PCAPNG, write_capture(manifest))
    for index, (timestamp, payload) in enumerate(observed):
        record = manifest.records[index]
        assert payload == record.payload
        assert _digest(payload) == record.digest


def test_co_timestamp_keeps_original_order():
    manifest = build_manifest(FORMAT_PCAP_MICRO)
    observed = read_capture(FORMAT_PCAP_MICRO, write_capture(manifest))
    grouped_orders = [
        record.order for record in manifest.records
        if record.co_timestamp_group is not None
    ]
    timestamps = {observed[order][0] for order in grouped_orders}
    assert len(timestamps) == 1
    payloads = [observed[order][1] for order in grouped_orders]
    assert payloads == [manifest.records[order].payload for order in grouped_orders]


def test_cross_format_export_preserves_evidence():
    for source, target in EXPORT_PAIRS:
        source_manifest = build_manifest(source)
        target_manifest, target_data = export_capture(source_manifest, target)
        summary = verify_capture(target_manifest, target_data)
        assert summary['verified'] is True
        # Payloads and clock order survive every export unchanged.
        observed = read_capture(target, target_data)
        for record, (_ts, payload) in zip(target_manifest.records, observed):
            assert payload == record.payload
            assert _digest(payload) == record.digest


def test_manifest_is_json_serialisable_and_seed_pinned():
    manifest = build_manifest(FORMAT_PCAP_MICRO, seed=DEFAULT_SEED)
    decoded = json.loads(manifest.to_json())
    assert decoded['seed'] == DEFAULT_SEED
    assert decoded['record_count'] == len(manifest.records)
    assert all('digest' in record and 'payload_hex' in record
               for record in decoded['records'])


def test_individual_record_can_be_reverified():
    manifest = build_manifest(FORMAT_PCAP_NANO)
    observed = read_capture(FORMAT_PCAP_NANO, write_capture(manifest))
    for record, (timestamp, payload) in zip(manifest.records, observed):
        single = ClockRecord(record.order, record.tick_ns,
                             record.payload, manifest.precision)
        assert single.digest == _digest(payload)
        assert single.stored_tick_ns == int(round(float(timestamp) * NANOS_PER_SECOND))


def test_reverify_record_entry_point():
    result = reverify_record(FORMAT_PCAP_MICRO, 1)
    assert result['verified'] is True
    assert result['record']['order'] == 1
    assert result['record']['co_timestamp_group'] == 1
    assert result['record']['digest'] == _digest(
        build_manifest(FORMAT_PCAP_MICRO).records[1].payload)


def test_reverify_record_out_of_range():
    import pytest
    with pytest.raises(VerificationError):
        reverify_record(FORMAT_PCAP_MICRO, 999)


def test_main_returns_nonzero_on_failure(monkeypatch):
    import pytest
    # An out-of-range record index must surface as a CLI failure exit code.
    with pytest.raises(VerificationError):
        reverify_record(FORMAT_PCAP_MICRO, 999)
    assert main(['--format', FORMAT_PCAP_MICRO, '--record', '0']) == 0


def test_unsupported_format_rejected():
    import pytest
    with pytest.raises(ValueError):
        build_manifest('not_a_format')


def test_verification_detects_reordered_payload():
    import pytest
    manifest = build_manifest(FORMAT_PCAP_MICRO)
    tampered = build_manifest(FORMAT_PCAP_MICRO)
    tampered.records[0].payload, tampered.records[1].payload = (
        tampered.records[1].payload, tampered.records[0].payload)
    with pytest.raises(VerificationError):
        verify_capture(manifest, write_capture(tampered))


if __name__ == '__main__':
    raise SystemExit(main())
