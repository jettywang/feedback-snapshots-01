#
# This file is part of pyasn1 software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: https://pyasn1.readthedocs.io/en/latest/license.html
#
"""BER-compatible / DER-strict entry boundary and classification tests.

The archive has a permissive BER intake and a strict DER verification
entry. The same small corpus must yield three independently stable
conclusions:

* a complete document carrying a BER-legal but DER-non-minimal length
  form is accepted by BER and rejected by DER as a canonical-form
  violation (and no formal object is produced);
* a document whose body is genuinely short is reported as truncation
  (``SubstrateUnderrunError`` / ``EndOfStreamError``), never as a clean
  read;
* healthy documents and multi-document concatenations are accepted with
  exact per-document boundaries.

Every verdict and every reported position must stay identical when the
64 small records are re-segmented with different chunk sizes.
"""

import io
import random
import sys
import time
import unittest

from tests.base import BaseTestCase

from pyasn1 import error
from pyasn1.codec.ber import decoder as ber_decoder
from pyasn1.codec.cer import decoder as cer_decoder
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import SubstrateUnderrunError
from pyasn1.type import univ


# Complete SEQUENCE { INTEGER 1 } with the outer length in the 4-octet long
# form with leading zero octets (``84 00 00 00 03``). BER accepts this
# non-minimal length; DER (X.690 10.1) rejects it.
NON_MINIMAL_LENGTH_DOC = bytes.fromhex('308400000003020101')

# The same opening length form, but the declared three content octets are
# not all present: only ``02 01`` of the outer content is there.
TRUNCATED_NON_MINIMAL_DOC = bytes.fromhex('3084000000030201')

# Canonical-header twin of the truncated document: short-form length claims
# three content bytes while only ``02 01`` is available.
TRUNCATED_CANONICAL_DOC = bytes.fromhex('30030201')

# Non-minimal one-octet long form (``81 03``) where the short form ``03``
# would already encode the length.
NON_MINIMAL_ONE_OCTET_LENGTH_DOC = bytes.fromhex('308103020101')


class ChunkedRawSource(io.RawIOBase):
    """Non-seekable byte source returning at most ``chunk_size`` per read.

    Driving ``StreamingDecoder`` with this source exercises the resumable
    ``CachingStreamWrapper`` path and arbitrary arrival segmentation.
    """

    def __init__(self, data, chunk_size):
        self._buffer = io.BytesIO(data)
        self._chunk_size = chunk_size

    def readable(self):
        return True

    def seekable(self):
        return False

    def readinto(self, target):
        chunk = self._buffer.read(min(len(target), self._chunk_size))
        count = len(chunk)
        target[:count] = chunk
        return count

    def read(self, size=-1):
        if size is None or size < 0:
            size = 1 << 30
        return self._buffer.read(min(size, self._chunk_size))


class ScanResult(object):
    def __init__(self, objects, positions, exc, error_position, end_position):
        self.objects = objects
        self.positions = positions
        self.error = exc
        self.error_position = error_position
        self.end_position = end_position

    def signature(self):
        return (
            type(self.error).__name__ if self.error is not None else 'accepted',
            tuple(_fingerprint(obj) for obj in self.objects),
            tuple(self.positions),
            self.error_position,
        )


def _fingerprint(obj):
    # prettyPrint is deterministic for a decoded value and avoids iterating
    # a schema-less bare Sequence prototype (whose iteration yields the
    # prototype's field names rather than decoded components).
    try:
        return (obj.__class__.__name__, obj.prettyPrint())
    except Exception:
        return (obj.__class__.__name__, repr(obj))


def scan_stream(codec_module, data, chunk_size=None):
    """Drive a StreamingDecoder with the resumable skip-underrun idiom.

    Yielded ``SubstrateUnderrunError`` objects are transient partial-read
    signals for a source that still holds all bytes (chunk caps); the
    iterator is resumed until an object, a terminal error or exhaustion.
    """
    substrate = (io.BytesIO(data) if chunk_size is None
                 else ChunkedRawSource(data, chunk_size))
    streaming_decoder = codec_module.StreamingDecoder(substrate)
    iterator = iter(streaming_decoder)
    objects = []
    positions = []
    exc = None
    error_position = None

    while True:
        try:
            item = next(iterator)
        except StopIteration:
            break
        except error.PyAsn1Error as caught:
            exc = caught
            error_position = streaming_decoder._substrate.tell()
            break

        if isinstance(item, SubstrateUnderrunError):
            continue

        objects.append(item)
        positions.append(streaming_decoder._substrate.tell())

    return ScanResult(objects, positions, exc, error_position,
                      streaming_decoder._substrate.tell())


def encode_length(length):
    if length < 128:
        return bytes((length,))
    octets = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes((0x80 | len(octets),)) + octets


def tlv(tag, content):
    return bytes((tag,)) + encode_length(len(content)) + content


def encode_integer(value):
    if value == 0:
        payload = b'\x00'
    else:
        payload = value.to_bytes((value.bit_length() + 7) // 8, 'big')
        if payload[0] & 0x80:
            payload = b'\x00' + payload
    return tlv(0x02, payload)


def make_record(index):
    body = (encode_integer(index)
            + tlv(0x04, ('record-%02d-payload' % index).encode('ascii')))
    if index % 8 == 0:
        # 130 payload octets force a minimal one-octet long length (81 82).
        body += tlv(0x04, bytes((65 + index % 26,)) * 130)
    return tlv(0x30, body)


CORPUS_RECORDS = [make_record(index) for index in range(64)]
CORPUS = b''.join(CORPUS_RECORDS)

CORPUS_END_POSITIONS = []
_corpus_offset = 0
for _record in CORPUS_RECORDS:
    _corpus_offset += len(_record)
    CORPUS_END_POSITIONS.append(_corpus_offset)

CHUNK_SIZES = (1, 2, 3, 4, 5, 7, 8, 13, 16, 31, 64, 128, 256)
RANDOM_PLAN_COUNT = 64
RANDOM_PLAN_SEED = 20261211
RANDOM_CHUNK_PLANS = [
    random.Random(RANDOM_PLAN_SEED).randint(1, 96)
    for _ in range(RANDOM_PLAN_COUNT)
]
ALL_CHUNK_PLANS = list(CHUNK_SIZES) + RANDOM_CHUNK_PLANS


class DERCanonicalLengthTestCase(BaseTestCase):
    def test_ber_entry_accepts_complete_non_minimal_length(self):
        value, tail = ber_decoder.decode(NON_MINIMAL_LENGTH_DOC)
        assert tail == b''
        assert int(value[0]) == 1

        value, tail = ber_decoder.decode(NON_MINIMAL_ONE_OCTET_LENGTH_DOC)
        assert tail == b''
        assert int(value[0]) == 1

    def test_cer_entry_keeps_ber_length_tolerance(self):
        value, tail = cer_decoder.decode(NON_MINIMAL_LENGTH_DOC)
        assert tail == b''
        assert int(value[0]) == 1

    def test_der_rejects_leading_zero_long_form(self):
        try:
            der_decoder.decode(NON_MINIMAL_LENGTH_DOC)
        except error.NonCanonicalEncodingError as exc:
            assert isinstance(exc, error.PyAsn1Error)
            # A complete-but-illegal expression is a legality failure, not
            # a short-substrate/truncation signal.
            assert not isinstance(exc, SubstrateUnderrunError)
            assert 'non-minimal' in str(exc).lower()
        else:
            assert 0, 'DER tolerated a non-minimal length encoding'

    def test_der_rejects_one_octet_long_form_short_form_covers(self):
        try:
            der_decoder.decode(NON_MINIMAL_ONE_OCTET_LENGTH_DOC)
        except error.NonCanonicalEncodingError:
            pass
        else:
            assert 0, 'DER tolerated the non-minimal 81 03 length form'

    def test_der_canonical_check_fires_on_schema_driven_path(self):
        try:
            der_decoder.decode(NON_MINIMAL_LENGTH_DOC,
                               asn1Spec=univ.Sequence())
        except error.NonCanonicalEncodingError:
            pass
        else:
            assert 0, 'schema-driven DER decode tolerated non-minimal length'

    def test_ber_schema_path_still_accepts_non_minimal_length(self):
        value, _ = ber_decoder.decode(NON_MINIMAL_LENGTH_DOC,
                                      asn1Spec=univ.Sequence())
        assert int(value[0]) == 1

    def test_der_accepts_canonical_length_forms(self):
        # Short form at the 127-octet boundary.
        outer_content = tlv(0x04, b'a' * 125)  # 2 header + 125 = 127
        value, tail = der_decoder.decode(b'\x30\x7f' + outer_content)
        assert tail == b''
        assert bytes(value[0]) == b'a' * 125

        # Minimal one-octet long form for length 128 (81 80).
        outer_content = tlv(0x04, b'b' * 126)   # 2 header + 126 = 128
        assert len(outer_content) == 128
        value, tail = der_decoder.decode(b'\x30\x81\x80' + outer_content)
        assert tail == b''
        assert bytes(value[0]) == b'b' * 126

        # Minimal two-octet long form for length 256 (82 01 00).
        outer_content = b'\x04\x81\xfd' + b'c' * 253  # 3 header + 253 = 256
        assert len(outer_content) == 256
        value, tail = der_decoder.decode(b'\x30\x82\x01\x00' + outer_content)
        assert tail == b''
        assert bytes(value[0]) == b'c' * 253

        # Zero-length primitive in short form.
        value, tail = der_decoder.decode(b'\x04\x00')
        assert tail == b''
        assert bytes(value) == b''

        # An empty SEQUENCE needs a schema for the schemaless heuristic to
        # settle its container type; DER still accepts the canonical form.
        value, tail = der_decoder.decode(b'\x30\x00',
                                         asn1Spec=univ.Sequence())
        assert tail == b''
        assert len(value) == 0

    def test_der_encoder_output_round_trips(self):
        sequence = univ.SequenceOf(componentType=univ.OctetString())
        sequence.setComponentByPosition(0, univ.OctetString(b'd' * 200))
        wire = der_encoder.encode(sequence)
        value, tail = der_decoder.decode(wire)
        assert tail == b''
        assert bytes(value[0]) == b'd' * 200


class StrictEntryChunkStabilityTestCase(BaseTestCase):
    def test_der_illegal_expression_has_no_object_and_stable_offset(self):
        for document, expected_offset in (
                (NON_MINIMAL_LENGTH_DOC, 6),
                (NON_MINIMAL_ONE_OCTET_LENGTH_DOC, 3)):
            reference = scan_stream(der_decoder, document)
            assert type(reference.error) is error.NonCanonicalEncodingError
            assert reference.objects == []
            assert reference.error_position == expected_offset

            plans = ALL_CHUNK_PLANS
            for chunk_size in plans:
                result = scan_stream(der_decoder, document, chunk_size)
                assert type(result.error) is error.NonCanonicalEncodingError
                assert result.objects == []
                assert result.error_position == expected_offset, (
                    document.hex(), chunk_size, result.error_position)


class TruncationClassificationTestCase(BaseTestCase):
    def test_canonical_header_truncation_is_terminal_underrun(self):
        for codec_module in (ber_decoder, der_decoder):
            try:
                codec_module.decode(TRUNCATED_CANONICAL_DOC)
            except error.EndOfStreamError as exc:
                assert isinstance(exc, SubstrateUnderrunError)
                assert 'end of substrate' in str(exc).lower()
            else:
                assert 0, 'truncated document tolerated by %s' % codec_module

    def test_ber_reports_real_truncation_of_shared_prefix_document(self):
        reference = scan_stream(ber_decoder, TRUNCATED_NON_MINIMAL_DOC)
        assert type(reference.error) is error.EndOfStreamError
        assert reference.error_position == len(TRUNCATED_NON_MINIMAL_DOC) == 8
        assert reference.objects == []

        for chunk_size in ALL_CHUNK_PLANS:
            result = scan_stream(ber_decoder, TRUNCATED_NON_MINIMAL_DOC,
                                 chunk_size)
            assert type(result.error) is error.EndOfStreamError
            assert result.error_position == reference.error_position, (
                chunk_size, result.error_position)

    def test_der_classifies_shared_prefix_twin_as_canonical_violation_first(self):
        # The truncated twin shares the non-minimal opening. The strict
        # entry's stable first conclusion is the form violation at the
        # length-field end; the compatible BER entry carries the real
        # truncation signal (covered above).
        result = scan_stream(der_decoder, TRUNCATED_NON_MINIMAL_DOC)
        assert type(result.error) is error.NonCanonicalEncodingError
        assert result.error_position == 6
        assert result.objects == []

    def test_incomplete_length_field_is_an_underrun_not_a_read_success(self):
        for document in (b'\x30\x84\x00\x00', b'\x30\x84\x00\x00\x00',
                          b'\x30\x81'):
            try:
                ber_decoder.decode(document)
            except SubstrateUnderrunError:
                pass
            else:
                assert 0, 'incomplete length field tolerated: %s' % document.hex()


class ConcatenatedDocumentsBoundaryTestCase(BaseTestCase):
    def test_ber_stream_keeps_each_document_boundary(self):
        first = bytes.fromhex('020101')
        third = bytes.fromhex('020102')
        blob = first + NON_MINIMAL_LENGTH_DOC + third

        result = scan_stream(ber_decoder, blob)
        assert result.error is None
        assert len(result.objects) == 3
        assert result.positions == [3, 3 + len(NON_MINIMAL_LENGTH_DOC),
                                    len(blob)]
        assert int(result.objects[0]) == 1
        assert int(result.objects[1][0]) == 1
        assert int(result.objects[2]) == 2

        # The one-shot entry hands back the exact unprocessed tail.
        value, tail = ber_decoder.decode(first + NON_MINIMAL_LENGTH_DOC)
        assert int(value) == 1
        assert tail == NON_MINIMAL_LENGTH_DOC

    def test_ber_concatenation_boundaries_are_chunk_invariant(self):
        blob = bytes.fromhex('020101') + NON_MINIMAL_LENGTH_DOC + bytes.fromhex('020102')
        reference = scan_stream(ber_decoder, blob)
        for chunk_size in ALL_CHUNK_PLANS:
            result = scan_stream(ber_decoder, blob, chunk_size)
            assert result.signature() == reference.signature(), chunk_size

    def test_der_scan_stops_at_illegal_document_without_formal_details(self):
        first = bytes.fromhex('020101')
        third = bytes.fromhex('020102')
        blob = first + NON_MINIMAL_LENGTH_DOC + third

        reference = scan_stream(der_decoder, blob)
        assert type(reference.error) is error.NonCanonicalEncodingError
        # The illegal document starts at offset 3; its header ends at 3 + 6.
        assert reference.error_position == 9
        assert len(reference.objects) == 1
        assert int(reference.objects[0]) == 1
        assert reference.positions == [3]

        for chunk_size in ALL_CHUNK_PLANS:
            result = scan_stream(der_decoder, blob, chunk_size)
            assert type(result.error) is error.NonCanonicalEncodingError
            assert result.error_position == 9
            assert [int(obj) for obj in result.objects] == [1]
            assert result.positions == [3]


class SixtyFourRecordChunkConsistencyTestCase(BaseTestCase):
    def test_corpus_shape(self):
        assert len(CORPUS_RECORDS) == 64
        assert len(CORPUS) > 1024
        reference = scan_stream(ber_decoder, CORPUS)
        assert reference.error is None
        assert len(reference.objects) == 64
        assert reference.positions == CORPUS_END_POSITIONS
        assert reference.positions[-1] == len(CORPUS)

    def test_verdicts_and_positions_invariant_across_chunking(self):
        ber_reference = scan_stream(ber_decoder, CORPUS)
        der_reference = scan_stream(der_decoder, CORPUS)
        assert ber_reference.signature() == scan_stream(
            ber_decoder, CORPUS, chunk_size=100000).signature()
        assert der_reference.signature() == scan_stream(
            der_decoder, CORPUS, chunk_size=100000).signature()

        for chunk_size in CHUNK_SIZES:
            assert scan_stream(ber_decoder, CORPUS,
                               chunk_size).signature() == ber_reference.signature(), chunk_size
            assert scan_stream(der_decoder, CORPUS,
                               chunk_size).signature() == der_reference.signature(), chunk_size

        for chunk_size in RANDOM_CHUNK_PLANS:
            assert scan_stream(ber_decoder, CORPUS,
                               chunk_size).signature() == ber_reference.signature(), chunk_size
            assert scan_stream(der_decoder, CORPUS,
                               chunk_size).signature() == der_reference.signature(), chunk_size

    def test_64_random_segmentations_finish_within_three_seconds(self):
        started = time.perf_counter()
        for chunk_size in RANDOM_CHUNK_PLANS:
            ber_result = scan_stream(ber_decoder, CORPUS, chunk_size)
            der_result = scan_stream(der_decoder, CORPUS, chunk_size)
            assert ber_result.error is None and len(ber_result.objects) == 64
            assert der_result.error is None and len(der_result.objects) == 64
        elapsed = time.perf_counter() - started
        assert elapsed < 3.0, '64 segmentation plans took %.3fs' % elapsed


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])


if __name__ == '__main__':
    unittest.TextTestRunner(verbosity=2).run(suite)
