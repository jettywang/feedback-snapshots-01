# -*- coding: utf-8 -*-
"""
Regression coverage for feedback FB-20261209-SS-B32
("confirm that a failed compressed subsegment does not consume the outer
package's next unit").

The fixture is the archive reader from the report: an outer binary package is
a sequence of explicitly length-bounded units, and each unit carries a
Compressed (zlib/gzip/bzip2/lzma) inner segment built with Construct.

Acceptance exercised here:

* healthy compressed subsegments and the outer package round-trip correctly
  at several call granularities (whole Struct, per-frame bytes, shared
  stream);
* a tail-truncated or illegal compressed payload makes ONLY that subsegment
  fail, with a ConstructError (CompressionError), within 200 ms;
* after the failure the outer stream cursor sits at the unit's explicit
  boundary and the following independently bounded units parse to the exact
  content;
* Pointer-based random access restores the outer position even when the
  pointed compressed segment fails;
* reading a healthy ~32 MiB archive adds less than 12 MiB of resident memory
  (measured in a clean subprocess via tracemalloc and, on macOS, RSS delta).
"""

import io
import json
import os
import subprocess
import sys
import time

import pytest

from construct import (
    Bytes,
    Compressed,
    CompressionError,
    ConstructError,
    Const,
    GreedyBytes,
    GreedyRange,
    Int32ub,
    Int8ub,
    Pointer,
    Prefixed,
    Struct,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD_SEGMENT_LIMIT_SECONDS = 0.2
MEMORY_LIMIT_KIB = 12 * 1024


def _inner_archive():
    inner = Struct("seq" / Int32ub, "tag" / Int8ub, "payload" / GreedyBytes)
    segment = Compressed(inner, "zlib")
    frame = Prefixed(Int32ub, segment)
    archive = Struct("magic" / Const(b"ARC1"), "units" / GreedyRange(frame))
    return inner, segment, frame, archive


def _sample_units():
    return [
        dict(seq=0, tag=1, payload=b""),
        dict(seq=1, tag=2, payload=b"hello-segment" * 20),
        dict(seq=2, tag=3, payload=bytes(range(256)) * 8),
        dict(seq=3, tag=4, payload=os.urandom(4096)),
    ]


def test_healthy_archive_roundtrips_at_every_call_granularity():
    _, _, frame, archive = _inner_archive()
    units = _sample_units()
    frames = [frame.build(unit) for unit in units]
    body = b"".join(frames)
    blob = archive.build(dict(units=units))
    assert blob == b"ARC1" + body

    whole = archive.parse(blob)
    assert [u.payload for u in whole.units] == [u["payload"] for u in units]

    per_bytes = [frame.parse(item) for item in frames]
    assert [u.payload for u in per_bytes] == [u["payload"] for u in units]

    stream = io.BytesIO(body)
    via_stream = []
    while stream.tell() < len(body):
        via_stream.append(frame.parse_stream(stream))
    assert [u.payload for u in via_stream] == [u["payload"] for u in units]
    assert stream.tell() == len(body)


@pytest.mark.parametrize("encoding", ["zlib", "gzip", "bzip2", "lzma"])
def test_every_codec_roundtrips_and_rejects_truncated_tail(encoding):
    construct = Compressed(GreedyBytes, encoding)
    payload = bytes(range(256)) * 100
    assert construct.parse(construct.build(payload)) == payload

    compressed = construct.build(payload)
    with pytest.raises(ConstructError):
        construct.parse(compressed[:-6])
    with pytest.raises(CompressionError):
        construct.parse(compressed[:-6])


def test_truncated_inner_segment_fails_only_its_unit_and_keeps_boundary():
    _, _, frame, _ = _inner_archive()
    units = _sample_units()
    frames = [frame.build(unit) for unit in units]

    good_middle = frames[1]
    compressed = good_middle[4:]  # Int32ub length prefix is four bytes
    damaged = compressed[:-7]    # inner compressed tail missing
    bad_frame = Int32ub.build(len(damaged)) + damaged  # outer frame stays self-consistent

    archive_bytes = frames[0] + bad_frame + frames[2] + frames[3]

    # The bad unit alone must fail with the library's ConstructError type.
    with pytest.raises(CompressionError):
        frame.parse(bad_frame)

    # Tolerant outer walk: each explicit boundary is consumed up front.
    stream = io.BytesIO(archive_bytes)
    expected_ends = []
    cursor = 0
    for item in (frames[0], bad_frame, frames[2], frames[3]):
        cursor += len(item)
        expected_ends.append(cursor)

    outcomes = []
    positions = []
    index = 0
    while stream.tell() < len(archive_bytes):
        start = stream.tell()
        try:
            parsed = frame.parse_stream(stream)
            outcomes.append(("ok", parsed.seq))
        except CompressionError:
            outcomes.append(("bad", None))
        positions.append((start, stream.tell(), expected_ends[index]))
        index += 1

    assert outcomes == [("ok", 0), ("bad", None), ("ok", 2), ("ok", 3)]
    # After every attempt the outer cursor is exactly the unit boundary.
    assert all(after == expected for _, after, expected in positions)
    # The following independent units keep their exact content.
    later = frame.parse_stream(io.BytesIO(frames[2]))
    assert later.seq == 2 and later.payload == units[2]["payload"]
    last = frame.parse_stream(io.BytesIO(frames[3]))
    assert last.seq == 3 and last.payload == units[3]["payload"]


def test_stale_length_damage_still_leaves_later_units_readable_by_their_boundaries():
    # Reproduces the report's exact surgery: a complete frame loses its tail
    # but its length prefix is left unchanged, so a naive sequential cursor
    # drifts into the next frame. The later units still have intact, explicit
    # boundaries of their own and must remain readable from those offsets.
    _, _, frame, _ = _inner_archive()
    units = _sample_units()
    bad_complete = frame.build(units[1])
    stale_bad = bad_complete[:-3]
    later_frames = [frame.build(units[i]) for i in (2, 3)]

    archive_bytes = stale_bad + b"".join(later_frames)

    # Standalone, the stale outer length itself is already unsatisfiable
    # (StreamError); inside the concatenated archive the over-read reaches
    # the next frame and the codec then reports CompressionError. Either way
    # the bad unit fails with a ConstructError rather than a raw codec error.
    with pytest.raises(ConstructError):
        frame.parse(stale_bad)

    offset = len(stale_bad)
    for unit, raw in zip((units[2], units[3]), later_frames):
        assert archive_bytes[offset:offset + len(raw)] == raw
        parsed = frame.parse(raw)
        assert parsed.seq == unit["seq"] and parsed.payload == unit["payload"]
        offset += len(raw)
    assert offset == len(archive_bytes)


@pytest.mark.parametrize("sample_name,sample,encoding", [
    ("truncated-zlib", None, "zlib"),
    ("zlib-magic-garbage", b"\x78\x9c" + b"\xff" * 1_000_000, "zlib"),
    ("random-bytes", os.urandom(65536), "zlib"),
    ("bad-zlib-header", b"XXXX" + b"\x00" * 100, "zlib"),
    ("truncated-gzip", None, "gzip"),
    ("gzip-magic-garbage", b"\x1f\x8b\x08\x00" + b"\xff" * 100_000, "gzip"),
    ("random-bytes-gzip", os.urandom(65536), "gzip"),
    ("empty-zlib", b"", "zlib"),
    ("empty-gzip", b"", "gzip"),
])
def test_illegal_compressed_segments_fail_fast(sample_name, sample, encoding):
    if sample is None:
        good = Compressed(GreedyBytes, encoding).build(b"fuzz-tail" * 200)
        sample = good[: len(good) // 2]
    construct = Compressed(GreedyBytes, encoding)
    started = time.perf_counter()
    with pytest.raises(ConstructError):
        construct.parse(sample)
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert elapsed_ms < BAD_SEGMENT_LIMIT_SECONDS * 1000, (sample_name, elapsed_ms)


@pytest.mark.parametrize("encoding", ["zlib", "gzip", "bzip2", "lzma"])
def test_empty_inner_payload_still_has_a_complete_frame(encoding):
    construct = Compressed(GreedyBytes, encoding)
    frame = construct.build(b"")
    assert len(frame) > 0  # a valid compressor emits a real (non-empty) frame
    assert construct.parse(frame) == b""


def test_chunked_decoder_survives_tiny_chunk_boundaries(monkeypatch):
    import construct.core as core

    monkeypatch.setattr(core, "COMPRESSED_CHUNK_SIZE", 7)
    inner, segment, frame, _ = _inner_archive()
    unit = dict(seq=7, tag=9, payload=b"chunk-boundary" * 100)
    blob = segment.build(unit)
    parsed = segment.parse(blob)
    assert parsed.seq == 7 and parsed.tag == 9 and parsed.payload == unit["payload"]

    with pytest.raises(CompressionError):
        segment.parse(blob[:-5])


def test_pointer_restores_outer_position_when_compressed_segment_fails():
    bad_zlib = __import__("zlib").compress(b"pointer-segment" * 10)[:-4]
    reader = Struct(
        "hdr" / Bytes(7),
        "seg" / Pointer(7, Compressed(GreedyBytes, "zlib")),
    )
    stream = io.BytesIO(b"PREFIX!" + bad_zlib)
    with pytest.raises(CompressionError):
        reader.parse_stream(stream)
    # Pointer's documented seek-back contract holds on the failure path.
    assert stream.tell() == 7

    good_zlib = __import__("zlib").compress(b"pointer-ok")
    parsed = reader.parse(io.BytesIO(b"PREFIX!" + good_zlib).getvalue())
    assert parsed.hdr == b"PREFIX!"
    assert parsed.seg == b"pointer-ok"


CHILD_MEMORY_PROBE = r'''
import ctypes
import gc
import io
import json
import os
import sys
import tracemalloc

repo_root = sys.argv[1]
sys.path.insert(0, repo_root)
from construct import Compressed, GreedyBytes, Int32ub, Prefixed

N_UNITS = 2048
BLOCK = 16384  # 2048 * 16 KiB == 32 MiB of inner payload

def rss_kib():
    try:
        libc = ctypes.CDLL(None)
        mach_task_self = libc.mach_task_self
        mach_task_self.restype = ctypes.c_uint32
        task_info = libc.task_info
        task_info.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_void_p,
                              ctypes.POINTER(ctypes.c_uint32)]
        buf = (ctypes.c_uint64 * 16)()
        count = ctypes.c_uint32(16)
        if task_info(mach_task_self(), 4, buf, ctypes.byref(count)) != 0:
            return None
        return int(buf[1] // 1024)
    except Exception:
        return None

frame = Prefixed(Int32ub, Compressed(GreedyBytes, "zlib"))
blocks = [os.urandom(BLOCK) for _ in range(N_UNITS)]
frames = [frame.build(block) for block in blocks]
archive = b"".join(frames)
assert sum(map(len, blocks)) == 32 * 1024 * 1024
del frames, blocks
gc.collect()

rss_before = rss_kib()
tracemalloc.start(16)
stream = io.BytesIO(archive)
total = len(archive)
count = 0
checksum = 0
while stream.tell() < total:
    payload = frame.parse_stream(stream)
    checksum += len(payload)
    count += 1
    del payload
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
gc.collect()
rss_after = rss_kib()

print("B32_MEM " + json.dumps({
    "archive_mib": round(len(archive) / 1048576, 2),
    "units": count,
    "checksum": checksum,
    "tracemalloc_peak_mib": round(peak / 1048576, 3),
    "rss_before_kib": rss_before,
    "rss_after_kib": rss_after,
    "rss_delta_kib": (rss_after - rss_before
                      if rss_before is not None and rss_after is not None else None),
    "platform": sys.platform,
}))
'''


def test_32mib_archive_extra_memory_below_12mib(tmp_path):
    child = tmp_path / "b32_memory_probe.py"
    child.write_text(CHILD_MEMORY_PROBE)
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, str(child), REPO_ROOT],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stderr
    marker = [line for line in result.stdout.splitlines() if line.startswith("B32_MEM ")]
    assert marker, result.stdout + result.stderr
    report = json.loads(marker[0][len("B32_MEM "):])
    assert report["units"] == 2048
    assert report["checksum"] == 32 * 1024 * 1024
    assert report["tracemalloc_peak_mib"] < 12, report
    if report["platform"] == "darwin" and report["rss_delta_kib"] is not None:
        assert report["rss_delta_kib"] < MEMORY_LIMIT_KIB, report
