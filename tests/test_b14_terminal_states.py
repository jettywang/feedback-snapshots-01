"""
Regression coverage for feedback FB-20261209-SS-B14.

The acceptance contract is that the Huffman terminal states are stable and
mutually distinguishable:

* truncated bit streams and framing truncation raise ``HPACKDecodingError``;
* legal one-bit padding to an octet boundary is accepted and reproduces the
  exact field bytes;
* complete (including multi-byte UTF-8) fields round-trip exactly;
* malformed fields never appear in a successful decode result and do not
  pollute the decoder table;
* bulk ``bytes`` and segmented ``bytearray`` / ``memoryview`` presentations
  converge on the same result;
* adversarial blocks fail quickly and stay within a small memory budget,
  while fields close to the common length limits remain complete and fast.
"""

from __future__ import annotations

import contextlib
import time
import tracemalloc

import pytest

from hpack import Decoder, Encoder, HPACKDecodingError, OversizedHeaderListError
from hpack.huffman import HuffmanEncoder
from hpack.huffman_constants import REQUEST_CODES, REQUEST_CODES_LENGTH
from hpack.huffman_table import decode_huffman

HUFFMAN_ENCODER = HuffmanEncoder(REQUEST_CODES, REQUEST_CODES_LENGTH)

MULTIBYTE_PAYLOADS = [
    "日志字段值看起来可读-末尾你好".encode(),
    "你好，世界！😀🚀".encode(),
    bytes(range(0x80, 0x100)),
]

# Known invalid Huffman strings that exercise the FAIL and incomplete
# terminal paths of the compiled state machine.
INVALID_HUFFMAN_STRINGS = [
    b"\xff",
    b"\x00",
    b"\x5f\xff\xff\xff\xff",
    b"\x00\x3f\xff\xff\xff",
    b"\xff\xff\xff\xff\xff",
]


def _pad_length(plaintext: bytes) -> int:
    code_bits = sum(REQUEST_CODES_LENGTH[byte] for byte in plaintext)
    return (-code_bits) % 8


class TestHuffmanTerminalStates:
    def test_legal_padding_covers_every_padding_length(self) -> None:
        # Find a plaintext for each possible padding length 0..7 by combining
        # symbols whose Huffman code lengths sum to the required residue.
        by_padding: dict[int, bytes] = {}
        for target in range(8):
            for first in range(256):
                single = bytes([first])
                if _pad_length(single) == target:
                    by_padding[target] = single
                    break
            if target in by_padding:
                continue
            for first in range(256):
                for second in range(256):
                    pair = bytes([first, second])
                    if _pad_length(pair) == target:
                        by_padding[target] = pair
                        break
                if target in by_padding:
                    break

        assert set(by_padding) == {0, 1, 2, 3, 4, 5, 6, 7}
        for padding, plaintext in sorted(by_padding.items()):
            wire = HUFFMAN_ENCODER.encode(plaintext)
            assert _pad_length(plaintext) == padding
            assert decode_huffman(wire) == plaintext
            # A canonical encoding must decode back to the exact wire bytes.
            assert HUFFMAN_ENCODER.encode(decode_huffman(wire)) == wire

    @pytest.mark.parametrize("payload", MULTIBYTE_PAYLOADS)
    def test_complete_multibyte_fields_round_trip_raw(self, payload: bytes) -> None:
        wire = HUFFMAN_ENCODER.encode(payload)
        assert decode_huffman(wire) == payload

        block = Encoder().encode([("x-multibyte-field", payload)])
        decoder = Decoder(max_header_list_size=1 << 24)
        raw_headers = list(decoder.decode(block, raw=True))
        assert raw_headers == [(b"x-multibyte-field", payload)]

    @pytest.mark.parametrize("payload", MULTIBYTE_PAYLOADS[:2])
    def test_complete_utf8_multibyte_fields_decode_as_text(self, payload: bytes) -> None:
        block = Encoder().encode([("x-multibyte-field", payload.decode("utf-8"))])
        text_headers = list(Decoder(max_header_list_size=1 << 24).decode(block))
        assert text_headers == [("x-multibyte-field", payload.decode("utf-8"))]

    def test_truncated_utf8_multibyte_sequence_is_failure_terminal(self) -> None:
        # The first two bytes of the three-byte UTF-8 sequence for 你 are a
        # complete Huffman field but an incomplete multibyte character: the
        # raw path preserves the bytes, the text path must report failure.
        partial = "你".encode()[:2]
        assert partial == b"\xe4\xbd"
        wire = HUFFMAN_ENCODER.encode(partial)
        assert decode_huffman(wire) == partial
        block = Encoder().encode([("x-partial-utf8", partial)])
        assert list(Decoder().decode(block, raw=True)) == [(b"x-partial-utf8", partial)]
        with pytest.raises(HPACKDecodingError, match="Unable to decode headers as UTF-8"):
            Decoder().decode(block)

    @pytest.mark.parametrize("invalid", INVALID_HUFFMAN_STRINGS)
    def test_invalid_and_truncated_huffman_raise(self, invalid: bytes) -> None:
        with pytest.raises(HPACKDecodingError):
            decode_huffman(invalid)

    def test_byte_prefixes_are_either_canonical_or_rejected(self) -> None:
        """
        A byte prefix of a canonical wire is only a success when it is itself
        a complete canonical Huffman string; every other cut has a stable
        failure terminal instead of a silently partial value.
        """
        for payload in MULTIBYTE_PAYLOADS[:2]:
            wire = HUFFMAN_ENCODER.encode(payload)
            rejected = 0
            for cut in range(1, len(wire) + 1):
                prefix = wire[:cut]
                try:
                    decoded = decode_huffman(prefix)
                except HPACKDecodingError:
                    rejected += 1
                    continue
                assert HUFFMAN_ENCODER.encode(decoded) == prefix
            assert rejected > 0

    def test_block_level_truncation_is_rejected(self) -> None:
        # Literal header with a Huffman value whose declared length is 8 but
        # only 3 value bytes are present.
        block = b"\x00\x04name\x88abc"
        with pytest.raises(HPACKDecodingError, match="Truncated header block"):
            Decoder().decode(block)

    def test_abnormal_field_never_reaches_success_or_table(self) -> None:
        # Indexed literal name ("name" is a literal 4-byte name), then a
        # one-byte Huffman value 0xff which has no legal terminal state.
        block = b"\x40\x04name\x81\xff"
        decoder = Decoder()
        with pytest.raises(HPACKDecodingError):
            decoder.decode(block)

        # The failed incremental literal must not have been added to the
        # dynamic table, so no half-applied state survives the bad field.
        assert list(decoder.header_table.dynamic_entries) == []

        # An independent healthy block still decodes on a fresh decoder.
        healthy = Encoder().encode([(":status", "200"), ("x-ok", "fine")])
        assert Decoder().decode(healthy) == [(":status", "200"), ("x-ok", "fine")]


class TestBulkAndSegmentedConvergence:
    def test_buffer_presentations_converge(self) -> None:
        headers = [
            (":status", "200"),
            ("x-fixed-head", "ok"),
            ("x-multibyte", "日志字段-你好世界😀"),
            ("x-long-4k", "z" * 4096),
        ]
        block = Encoder().encode(headers)
        expected = headers

        assert Decoder().decode(block) == expected
        assert Decoder().decode(bytearray(block)) == expected
        assert Decoder().decode(memoryview(block)) == expected

        # A segment of a larger backing buffer (a slice of an archived
        # export) must decode exactly like the bulk bytes.
        backing = b"ARCHIVE-SEGMENT-PADDING" + block
        segment = memoryview(backing)[len(b"ARCHIVE-SEGMENT-PADDING"):]
        assert Decoder().decode(segment) == expected

        raw_expected = [(name.encode(), value.encode()) for name, value in headers]
        assert list(Decoder().decode(block, raw=True)) == raw_expected
        assert list(Decoder().decode(memoryview(block), raw=True)) == raw_expected

    def test_huffman_buffer_presentations_converge(self) -> None:
        payload = "分段导出-多字节字段".encode("utf-8") * 8
        wire = HUFFMAN_ENCODER.encode(payload)
        assert decode_huffman(wire) == payload
        assert decode_huffman(bytearray(wire)) == payload
        assert decode_huffman(memoryview(wire)) == payload
        backing = b"\x00" * 16 + wire
        assert decode_huffman(memoryview(backing)[16:]) == payload


class TestResourceBoundsAndLongFields:
    @pytest.mark.parametrize(
        "bad_block",
        [
            b"\xff" * 256,
            b"\x00" * 4096,
            bytes((index * 37) & 0xFF for index in range(8192)),
            b"\x40\x04name\x81\xff" + b"\xff" * 4096,
            b"\x00\x04name\x88abc" + b"\x00" * 4096,
        ],
    )
    def test_bad_blocks_return_within_100ms(self, bad_block: bytes) -> None:
        decoder = Decoder()
        started = time.perf_counter()
        with contextlib.suppress(HPACKDecodingError):
            decoder.decode(bad_block)
        elapsed_ms = (time.perf_counter() - started) * 1000
        assert elapsed_ms < 100, f"bad block took {elapsed_ms:.1f} ms"

    def test_healthy_corpus_extra_memory_under_4_mib(self) -> None:
        headers = [
            (":status", "200"),
            ("x-fixed-head", "ok"),
            ("x-multibyte", "日志字段-你好世界"),
            ("x-long-4k", "z" * 4096),
            ("x-long-16k", "q" * 16384),
        ]
        block = Encoder().encode(headers)

        tracemalloc.start()
        try:
            for _ in range(20):
                result = list(Decoder(max_header_list_size=1 << 24).decode(block))
            assert len(result) == len(headers)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 4 * 1024 * 1024, f"peak traced memory {peak} bytes"

    @pytest.mark.parametrize("length", [127, 128, 16383, 16384, 65535])
    def test_near_limit_legal_fields_complete_and_fast(self, length: int) -> None:
        value = b"a" * length
        wire = Encoder().encode([("x-near-limit", value)])

        decoder = Decoder(max_header_list_size=1 << 24)
        started = time.perf_counter()
        headers = list(decoder.decode(wire, raw=True))
        elapsed_ms = (time.perf_counter() - started) * 1000

        assert headers == [(b"x-near-limit", value)]
        assert elapsed_ms < 500, f"{length}-byte field took {elapsed_ms:.1f} ms"

    def test_default_list_limit_still_protects_oversized_field(self) -> None:
        # The default 64 KiB header-list budget includes the 32-byte per
        # entry allowance from RFC 7541 section 4.1, so a single ~64 KiB
        # value is intentionally rejected unless the caller raises the limit.
        wire = Encoder().encode([("x", "a" * 65535)])
        with pytest.raises(OversizedHeaderListError):
            Decoder().decode(wire)
