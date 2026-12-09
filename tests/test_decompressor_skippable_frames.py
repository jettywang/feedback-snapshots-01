"""Behavior for zstd streams containing skippable (metadata) frames.

Skippable frames produce no decompressed output but must not be confused with
the end of a stream: content frames that follow them still have to be
delivered. A skippable frame cut off mid-header or mid-payload has to surface
as an error rather than a clean, empty read.

The same frame sequence must yield identical bodies and end signals whether it
is consumed through ``read_to_iter`` or ``stream_reader``. These tests run
under every configured backend (C and CFFI in this environment).
"""

import io
import unittest

import zstandard as zstd

from .common import (
    TrackingReader,
    make_skippable_frame,
)


FRAME_ONE = b"HELLO" * 100
FRAME_TWO = b"WORLD" * 100
EXPECTED = FRAME_ONE + FRAME_TWO


def build_stream(metadata_size=1000):
    cctx = zstd.ZstdCompressor()
    frames = [
        cctx.compress(FRAME_ONE),
        make_skippable_frame(b"m" * metadata_size),
        cctx.compress(FRAME_TWO),
    ]
    return b"".join(frames)


def truncate_after_header(stream, payload_bytes):
    """Keep a skippable frame's header plus only ``payload_bytes`` payload."""
    # The skippable frame is the middle element; locate it via its magic.
    magic = make_skippable_frame(b"")[:4]
    index = stream.index(magic)
    return stream[: index + 8 + payload_bytes]


class SkippableFrameMixin(object):
    """Shared assertions exercised against both consumption APIs."""

    def assert_full_roundtrip(self, source, read_size=None):
        raise NotImplementedError

    def assert_truncation_raises(self, source, read_size=None):
        raise NotImplementedError

    def test_skippable_between_content_frames(self):
        stream = build_stream()
        # Default (full) reads and a range of short reads that force the
        # metadata to straddle many underlying read() calls.
        for read_size in (None, 1, 3, 7, 64, 4096):
            self.assert_full_roundtrip(io.BytesIO(stream), read_size)
            # And via the buffer protocol, which has no read() method.
            self.assert_full_roundtrip(stream, read_size)

    def test_zero_output_segment_does_not_end_stream(self):
        # A naive consumer that stops on the first empty output must still end
        # up with every content frame.
        stream = build_stream()
        self.assert_full_roundtrip(io.BytesIO(stream), 1)

    def test_truncated_skippable_payload_raises(self):
        stream = build_stream()
        for payload_bytes in (0, 1, 5, 500):
            truncated = truncate_after_header(stream, payload_bytes)
            self.assert_truncation_raises(io.BytesIO(truncated), None)
            self.assert_truncation_raises(io.BytesIO(truncated), 1)
            self.assert_truncation_raises(truncated, None)

    def test_truncated_skippable_header_raises(self):
        stream = build_stream()
        magic = make_skippable_frame(b"")[:4]
        index = stream.index(magic)
        # Once the 4 byte skippable magic is present, an incomplete 8 byte
        # header must be reported rather than treated as a clean end-of-stream.
        # (Fewer than 4 trailing bytes cannot be distinguished from any other
        # truncated frame header, even by zstd itself.)
        for keep in (4, 5, 6, 7):
            truncated = stream[: index + keep]
            self.assert_truncation_raises(io.BytesIO(truncated), None)
            self.assert_truncation_raises(io.BytesIO(truncated), 1)

    def test_multiple_skippable_frames(self):
        cctx = zstd.ZstdCompressor()
        stream = b"".join(
            [
                cctx.compress(FRAME_ONE),
                make_skippable_frame(b"a" * 10, variant=0),
                make_skippable_frame(b"b" * 10, variant=15),
                cctx.compress(FRAME_TWO),
            ]
        )
        self.assert_full_roundtrip(io.BytesIO(stream), 1)

    def test_regular_multiframe_still_works(self):
        cctx = zstd.ZstdCompressor()
        stream = cctx.compress(FRAME_ONE) + cctx.compress(FRAME_TWO)
        self.assert_full_roundtrip(io.BytesIO(stream), None)


class TestReadToIter(unittest.TestCase, SkippableFrameMixin):
    def _consume(self, source, read_size):
        dctx = zstd.ZstdDecompressor()
        kwargs = {}
        if read_size is not None:
            kwargs["read_size"] = read_size
        return b"".join(dctx.read_to_iter(source, **kwargs))

    def assert_full_roundtrip(self, source, read_size):
        self.assertEqual(self._consume(source, read_size), EXPECTED)

    def assert_truncation_raises(self, source, read_size):
        with self.assertRaisesRegex(zstd.ZstdError, "skippable frame"):
            self._consume(source, read_size)

    def test_tracks_underlying_read_ranges_and_output(self):
        stream = build_stream(metadata_size=4096)
        tracking = TrackingReader(stream)
        dctx = zstd.ZstdDecompressor()

        output = 0
        for chunk in dctx.read_to_iter(tracking, read_size=64):
            output += len(chunk)

        # Every compressed byte was inspected exactly once; ranges are
        # contiguous and never overshoot the stream.
        self.assertEqual(tracking.bytes_read, len(stream))
        self.assertEqual(tracking.ranges[0][0], 0)
        self.assertEqual(tracking.ranges[-1][1], len(stream))
        for (_, end), (next_start, _) in zip(
            tracking.ranges, tracking.ranges[1:]
        ):
            self.assertEqual(end, next_start)
        # Cumulative output equals the decompressed body, metadata excluded.
        self.assertEqual(output, len(EXPECTED))


class TestStreamReader(unittest.TestCase, SkippableFrameMixin):
    def _reader(self, source, read_size):
        dctx = zstd.ZstdDecompressor()
        kwargs = {}
        if read_size is not None:
            kwargs["read_size"] = read_size
        return dctx.stream_reader(source, **kwargs)

    def assert_full_roundtrip(self, source, read_size):
        reader = self._reader(source, read_size)
        self.assertEqual(reader.read(), EXPECTED)

        # A second full read after a clean EOF keeps returning empty rather
        # than raising.
        self.assertEqual(reader.read(), b"")

    def assert_truncation_raises(self, source, read_size):
        reader = self._reader(source, read_size)
        with self.assertRaisesRegex(zstd.ZstdError, "skippable frame"):
            reader.read()

    def test_partial_reads_match_iterator_body(self):
        stream = build_stream()
        # Same frame sequence, byte-for-byte identical body through read().
        reader = self._reader(io.BytesIO(stream), 7)
        pieces = []
        while True:
            piece = reader.read(37)
            if not piece:
                break
            pieces.append(piece)
        self.assertEqual(b"".join(pieces), EXPECTED)

    def test_read1_and_readinto1_roundtrip(self):
        stream = build_stream(metadata_size=2048)

        reader = self._reader(io.BytesIO(stream), 5)
        pieces = []
        while True:
            piece = reader.read1(128)
            if not piece:
                break
            pieces.append(piece)
        self.assertEqual(b"".join(pieces), EXPECTED)

        reader = self._reader(io.BytesIO(stream), 5)
        pieces = []
        buffer = bytearray(128)
        while True:
            count = reader.readinto1(buffer)
            if not count:
                break
            pieces.append(bytes(buffer[:count]))
        self.assertEqual(b"".join(pieces), EXPECTED)

    def test_tracks_underlying_read_ranges_and_output(self):
        stream = build_stream(metadata_size=4096)
        tracking = TrackingReader(stream)
        reader = self._reader(tracking, 64)

        output = 0
        while True:
            piece = reader.read(128)
            if not piece:
                break
            output += len(piece)

        self.assertEqual(tracking.bytes_read, len(stream))
        self.assertEqual(tracking.ranges[0][0], 0)
        self.assertEqual(tracking.ranges[-1][1], len(stream))
        for (_, end), (next_start, _) in zip(
            tracking.ranges, tracking.ranges[1:]
        ):
            self.assertEqual(end, next_start)
        self.assertEqual(output, len(EXPECTED))


class TestSkippableMemoryBounded(unittest.TestCase):
    """A large metadata frame must not be buffered into memory wholesale.

    The acceptance bound is deliberately generous (8 MiB of extra Python
    allocation) relative to the 32 MiB metadata frame being skipped: the
    implementation streams the payload instead of accumulating it.
    """

    METADATA_SIZE = 32 * 1024 * 1024
    EXTRA_MEMORY_LIMIT = 8 * 1024 * 1024
    READ_SIZE = 64 * 1024

    def _stream(self):
        cctx = zstd.ZstdCompressor()
        metadata = b"m" * self.METADATA_SIZE
        stream = (
            cctx.compress(b"a")
            + make_skippable_frame(metadata)
            + cctx.compress(b"b")
        )
        return stream

    def test_stream_reader_memory_bounded(self):
        import tracemalloc

        stream = self._stream()
        tracemalloc.start()
        try:
            baseline = tracemalloc.get_traced_memory()[0]
            reader = zstd.ZstdDecompressor().stream_reader(
                io.BytesIO(stream), read_size=self.READ_SIZE
            )
            self.assertEqual(reader.read(), b"ab")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertLess(peak - baseline, self.EXTRA_MEMORY_LIMIT)

    def test_read_to_iter_memory_bounded(self):
        import tracemalloc

        stream = self._stream()
        tracemalloc.start()
        try:
            baseline = tracemalloc.get_traced_memory()[0]
            output = 0
            for chunk in zstd.ZstdDecompressor().read_to_iter(
                io.BytesIO(stream), read_size=self.READ_SIZE
            ):
                output += len(chunk)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(output, 2)
        self.assertLess(peak - baseline, self.EXTRA_MEMORY_LIMIT)


if __name__ == "__main__":
    unittest.main()
