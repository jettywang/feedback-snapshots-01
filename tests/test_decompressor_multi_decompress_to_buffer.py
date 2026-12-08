import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

import zstandard as zstd

from .common import (
    generate_samples,
    get_optimal_dict_size_heuristically,
)


@unittest.skipUnless(
    "multi_decompress_to_buffer" in zstd.backend_features,
    "multi_decompress_to_buffer feature not available",
)
class TestDecompressor_multi_decompress_to_buffer(unittest.TestCase):
    def test_invalid_inputs(self):
        dctx = zstd.ZstdDecompressor()

        with self.assertRaises(TypeError):
            dctx.multi_decompress_to_buffer(True)

        with self.assertRaises(TypeError):
            dctx.multi_decompress_to_buffer((1, 2))

        with self.assertRaisesRegex(
            TypeError, "item 0 not a bytes like object"
        ):
            dctx.multi_decompress_to_buffer(["foo"])

        with self.assertRaisesRegex(
            ValueError, "could not determine decompressed size of item 0"
        ):
            dctx.multi_decompress_to_buffer([b"foobarbaz"])

    def test_empty_input(self):
        dctx = zstd.ZstdDecompressor()
        frames = [[], zstd.BufferWithSegments(b"", b"")]

        for frame in frames:
            for threads in (0, 2, -1):
                for kwargs in ({}, {"decompressed_sizes": b""}):
                    with self.assertRaises(ValueError):
                        dctx.multi_decompress_to_buffer(
                            frame, threads=threads, **kwargs
                        )

    def test_list_input(self):
        cctx = zstd.ZstdCompressor()

        original = [b"foo" * 4, b"bar" * 6]
        frames = [cctx.compress(d) for d in original]

        dctx = zstd.ZstdDecompressor()

        result = dctx.multi_decompress_to_buffer(frames)

        self.assertEqual(len(result), len(frames))
        self.assertEqual(result.size(), sum(map(len, original)))

        for i, data in enumerate(original):
            self.assertEqual(result[i].tobytes(), data)

        self.assertEqual(result[0].offset, 0)
        self.assertEqual(len(result[0]), 12)
        self.assertEqual(len(result[1]), 18)

    def test_list_input_frame_sizes(self):
        cctx = zstd.ZstdCompressor()

        original = [b"foo" * 4, b"bar" * 6, b"baz" * 8]
        frames = [cctx.compress(d) for d in original]
        sizes = struct.pack("=" + "Q" * len(original), *map(len, original))

        dctx = zstd.ZstdDecompressor()

        result = dctx.multi_decompress_to_buffer(
            frames, decompressed_sizes=sizes
        )

        self.assertEqual(len(result), len(frames))
        self.assertEqual(result.size(), sum(map(len, original)))

        for i, data in enumerate(original):
            self.assertEqual(result[i].tobytes(), data)

    def test_buffer_with_segments_input(self):
        cctx = zstd.ZstdCompressor()

        original = [b"foo" * 4, b"bar" * 6]
        frames = [cctx.compress(d) for d in original]

        dctx = zstd.ZstdDecompressor()

        segments = struct.pack(
            "=QQQQ", 0, len(frames[0]), len(frames[0]), len(frames[1])
        )
        b = zstd.BufferWithSegments(b"".join(frames), segments)

        result = dctx.multi_decompress_to_buffer(b)

        self.assertEqual(len(result), len(frames))
        self.assertEqual(result[0].offset, 0)
        self.assertEqual(len(result[0]), 12)
        self.assertEqual(len(result[1]), 18)

    def test_buffer_with_segments_sizes(self):
        cctx = zstd.ZstdCompressor(write_content_size=False)
        original = [b"foo" * 4, b"bar" * 6, b"baz" * 8]
        frames = [cctx.compress(d) for d in original]
        sizes = struct.pack("=" + "Q" * len(original), *map(len, original))

        dctx = zstd.ZstdDecompressor()

        segments = struct.pack(
            "=QQQQQQ",
            0,
            len(frames[0]),
            len(frames[0]),
            len(frames[1]),
            len(frames[0]) + len(frames[1]),
            len(frames[2]),
        )
        b = zstd.BufferWithSegments(b"".join(frames), segments)

        result = dctx.multi_decompress_to_buffer(b, decompressed_sizes=sizes)

        self.assertEqual(len(result), len(frames))
        self.assertEqual(result.size(), sum(map(len, original)))

        for i, data in enumerate(original):
            self.assertEqual(result[i].tobytes(), data)

    def test_buffer_with_segments_collection_input(self):
        cctx = zstd.ZstdCompressor()

        original = [
            b"foo0" * 2,
            b"foo1" * 3,
            b"foo2" * 4,
            b"foo3" * 5,
            b"foo4" * 6,
        ]

        frames = cctx.multi_compress_to_buffer(original)

        # Check round trip.
        dctx = zstd.ZstdDecompressor()

        decompressed = dctx.multi_decompress_to_buffer(frames, threads=3)

        self.assertEqual(len(decompressed), len(original))

        for i, data in enumerate(original):
            self.assertEqual(data, decompressed[i].tobytes())

        # And a manual mode.
        b = b"".join([frames[0].tobytes(), frames[1].tobytes()])
        b1 = zstd.BufferWithSegments(
            b,
            struct.pack(
                "=QQQQ", 0, len(frames[0]), len(frames[0]), len(frames[1])
            ),
        )

        b = b"".join(
            [frames[2].tobytes(), frames[3].tobytes(), frames[4].tobytes()]
        )
        b2 = zstd.BufferWithSegments(
            b,
            struct.pack(
                "=QQQQQQ",
                0,
                len(frames[2]),
                len(frames[2]),
                len(frames[3]),
                len(frames[2]) + len(frames[3]),
                len(frames[4]),
            ),
        )

        c = zstd.BufferWithSegmentsCollection(b1, b2)

        dctx = zstd.ZstdDecompressor()
        decompressed = dctx.multi_decompress_to_buffer(c)

        self.assertEqual(len(decompressed), 5)
        for i in range(5):
            self.assertEqual(decompressed[i].tobytes(), original[i])

    def test_dict(self):
        samples = generate_samples()
        optSize = get_optimal_dict_size_heuristically(samples)
        d = zstd.train_dictionary(optSize, samples, k=64, d=8)

        cctx = zstd.ZstdCompressor(dict_data=d, level=1)
        frames = [cctx.compress(s) for s in generate_samples()]

        dctx = zstd.ZstdDecompressor(dict_data=d)

        result = dctx.multi_decompress_to_buffer(frames)

        self.assertEqual([o.tobytes() for o in result], samples)

    def test_multiple_threads(self):
        cctx = zstd.ZstdCompressor()

        frames = []
        frames.extend(cctx.compress(b"x" * 64) for i in range(256))
        frames.extend(cctx.compress(b"y" * 64) for i in range(256))

        dctx = zstd.ZstdDecompressor()

        result = dctx.multi_decompress_to_buffer(frames, threads=-1)

        self.assertEqual(len(result), len(frames))
        self.assertEqual(result.size(), 2 * 64 * 256)
        self.assertEqual(result[0].tobytes(), b"x" * 64)
        self.assertEqual(result[256].tobytes(), b"y" * 64)

    def test_item_failure(self):
        cctx = zstd.ZstdCompressor()
        frames = [cctx.compress(b"x" * 128), cctx.compress(b"y" * 128)]

        frames[1] = frames[1][0:15] + b"extra" + frames[1][15:]

        dctx = zstd.ZstdDecompressor()

        with self.assertRaisesRegex(
            zstd.ZstdError,
            "error decompressing item 1: (Data corruption detected|Destination buffer is too small)",
        ):
            dctx.multi_decompress_to_buffer(frames)

        with self.assertRaisesRegex(
            zstd.ZstdError,
            "error decompressing item 1: (Data corruption detected|Destination buffer is too small)",
        ):
            dctx.multi_decompress_to_buffer(frames, threads=2)


@unittest.skipUnless(
    "multi_decompress_to_buffer" in zstd.backend_features,
    "multi_decompress_to_buffer feature not available",
)
class TestDecompressor_multi_decompress_segment_results(unittest.TestCase):
    """Per-segment correctness, error attribution and memory safety.

    These cases pin down the contract that each input frame produces an
    explicit result in order and that a single bad segment is reported by its
    own index while no success buffer mixing verified and unverified data is
    ever returned.
    """

    def _sizes(self, values):
        return struct.pack("=" + "Q" * len(values), *values)

    def test_corrupt_index_reported_between_healthy_frames(self):
        # Equal-sized frames with a corrupt one in the middle. The reported
        # index must be the corrupt frame, never a healthy neighbour.
        cctx = zstd.ZstdCompressor()
        payload = b"abcdefgh" * 32
        good = cctx.compress(payload)
        count = 7

        dctx = zstd.ZstdDecompressor()

        for bad_index in range(1, count - 1):
            for threads in (1, 4):
                frames = [good] * count
                frames[bad_index] = (
                    good[:15] + b"extra-bytes" + good[15:]
                )

                with self.assertRaisesRegex(
                    zstd.ZstdError,
                    f"error decompressing item {bad_index}:",
                ):
                    dctx.multi_decompress_to_buffer(
                        frames, threads=threads
                    )

    def test_truncated_frame_index_reported(self):
        cctx = zstd.ZstdCompressor()
        payload = b"abcdefgh" * 32
        good = cctx.compress(payload)
        count = 6

        dctx = zstd.ZstdDecompressor()

        for bad_index in range(count):
            for threads in (1, 2, 4):
                frames = [good] * count
                frames[bad_index] = good[:-4]

                with self.assertRaisesRegex(
                    zstd.ZstdError,
                    f"error decompressing item {bad_index}:",
                ):
                    dctx.multi_decompress_to_buffer(
                        frames, threads=threads
                    )

    def test_declared_size_mismatch_index_reported(self):
        # Frames without an embedded content length, sizes supplied explicitly.
        # A wrong declaration for one frame must name that frame and must not
        # allocate the (potentially huge) claimed amount.
        cctx = zstd.ZstdCompressor(write_content_size=False)
        originals = [bytes([65 + i]) * 128 for i in range(6)]
        frames = [cctx.compress(data) for data in originals]

        dctx = zstd.ZstdDecompressor()

        for bad_index in range(len(frames)):
            sizes = list(map(len, originals))
            sizes[bad_index] += 4096
            size_arg = self._sizes(sizes)

            for threads in (1, 4):
                with self.assertRaisesRegex(
                    zstd.ZstdError,
                    f"error decompressing item {bad_index}:",
                ):
                    dctx.multi_decompress_to_buffer(
                        frames,
                        decompressed_sizes=size_arg,
                        threads=threads,
                    )

    def test_healthy_neighbours_survive_adjacent_failure(self):
        # The frames before and after the bad one are independently valid; the
        # call must fail (never hand back a partial/verified-mixed buffer), and
        # a retry without the bad frame round-trips every remaining segment.
        cctx = zstd.ZstdCompressor()
        originals = [b"zero" * 16, b"one-" * 16, b"two-" * 16, b"thre" * 16]
        frames = [cctx.compress(data) for data in originals]
        frames[2] = frames[2][:12] + b"ZZZZ" + frames[2][12:]

        dctx = zstd.ZstdDecompressor()

        for threads in (1, 2, 4):
            with self.assertRaisesRegex(
                zstd.ZstdError, "error decompressing item 2:"
            ):
                dctx.multi_decompress_to_buffer(
                    frames, threads=threads
                )

        healthy = [frames[0], frames[1], frames[3]]
        result = dctx.multi_decompress_to_buffer(healthy, threads=4)
        self.assertEqual(len(result), 3)
        self.assertEqual(
            [result[i].tobytes() for i in range(3)],
            [originals[0], originals[1], originals[3]],
        )

    def test_missing_content_length_requires_size(self):
        # Without embedded sizes and without explicit sizes, the unsizeable
        # segment is reported by its own index.
        cctx = zstd.ZstdCompressor(write_content_size=False)
        frames = [cctx.compress(b"a" * 64), cctx.compress(b"b" * 64)]

        dctx = zstd.ZstdDecompressor()

        for threads in (1, 2):
            with self.assertRaisesRegex(
                ValueError,
                "could not determine decompressed size of item 0",
            ):
                dctx.multi_decompress_to_buffer(
                    frames, threads=threads
                )

    def test_missing_content_length_with_explicit_sizes(self):
        cctx = zstd.ZstdCompressor(write_content_size=False)
        originals = [b"a" * 64, b"b" * 96, b"c" * 32]
        frames = [cctx.compress(data) for data in originals]
        size_arg = self._sizes(list(map(len, originals)))

        dctx = zstd.ZstdDecompressor()

        for threads in (1, 2, 4):
            result = dctx.multi_decompress_to_buffer(
                frames, decompressed_sizes=size_arg, threads=threads
            )
            self.assertEqual(len(result), 3)
            self.assertEqual(
                [result[i].tobytes() for i in range(3)], originals
            )

    def test_empty_frames_among_healthy(self):
        cctx = zstd.ZstdCompressor()
        empty = cctx.compress(b"")
        healthy = cctx.compress(b"payload" * 8)

        dctx = zstd.ZstdDecompressor()

        batches = [
            [empty],
            [empty, healthy],
            [healthy, empty],
            [healthy, empty, healthy],
            [empty, empty, healthy, empty],
        ]

        for batch in batches:
            for threads in (1, 2, 3, 4):
                result = dctx.multi_decompress_to_buffer(
                    batch, threads=threads
                )
                self.assertEqual(len(result), len(batch))
                for i, frame in enumerate(batch):
                    expected = b"" if frame is empty else b"payload" * 8
                    self.assertEqual(result[i].tobytes(), expected)

    def test_all_inputs_verified_before_result(self):
        # A late corrupt frame must invalidate the whole call even though
        # earlier frames decompressed cleanly: no result object is returned.
        cctx = zstd.ZstdCompressor()
        count = 8
        frames = [cctx.compress(b"z" * 64) for _ in range(count)]
        frames[-1] = frames[-1][:10] + b"!!" + frames[-1][10:]

        dctx = zstd.ZstdDecompressor()

        for threads in (1, 4):
            with self.assertRaises(zstd.ZstdError):
                dctx.multi_decompress_to_buffer(
                    frames, threads=threads
                )


@unittest.skipUnless(
    "multi_decompress_to_buffer" in zstd.backend_features,
    "multi_decompress_to_buffer feature not available",
)
class TestDecompressor_multi_decompress_resources(unittest.TestCase):
    """RSS and scaling measured in a real subprocess.

    A 48 MiB (total decompressed size) healthy batch must not add more than
    60 MiB of resident memory, and four worker threads must not regress below
    the single-thread throughput.
    """

    PROBE = Path(__file__).with_name("multi_decompress_memory_probe.py")
    MAX_EXTRA_RSS_MIB = 60

    def _run_probe(self, threads):
        proc = subprocess.run(
            [sys.executable, str(self.PROBE), str(threads)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"probe failed: {proc.stderr}",
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_memory_and_scaling(self):
        single = self._run_probe(1)
        multi = self._run_probe(4)

        self.assertTrue(single["ok"])
        self.assertTrue(multi["ok"])

        self.assertLessEqual(
            single["extra_rss_mib"], self.MAX_EXTRA_RSS_MIB
        )
        self.assertLessEqual(
            multi["extra_rss_mib"], self.MAX_EXTRA_RSS_MIB
        )

        # Parallel workers must keep up with the single-thread result.
        self.assertGreaterEqual(
            multi["throughput_mib_s"], single["throughput_mib_s"]
        )
