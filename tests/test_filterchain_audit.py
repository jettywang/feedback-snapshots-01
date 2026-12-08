"""Audit evidence for the BCJ + LZMA2 filter chain restore path.

Archive services keep legitimate executable samples that are filtered with
a BCJ (branch/call/jump) converter before compression.  Restoring such a
member must produce byte-identical output no matter how the packed input
is chopped into reads, and damaged input must surface as an error that
names the stage where it actually happened instead of a generic "invalid
header".

The criteria pinned here are:

* original content hash -- healthy output matches the SHA-256 of the
  stored sample for every read boundary;
* output stop position -- a truncated inner stream stops the output at a
  deterministic position, and the bytes emitted up to that point are a
  correct prefix of the original;
* understandable error types -- truncation, tail damage and header damage
  each raise the error of the stage they belong to.

The corpus is small and fixed, every case finishes in seconds, and
repeated restores must not grow memory linearly with retries.
"""

import gc
import hashlib
import io
import lzma
import os
import pathlib
import random
import struct
import time
import tracemalloc
import zlib
from typing import NamedTuple

import pytest

import py7zr
from py7zr.compressor import SevenZipDecompressor
from py7zr.exceptions import Bad7zFile, CrcError

testdata_path = pathlib.Path(os.path.dirname(__file__)).joinpath("data")

SIGNATURE_HEADER_SIZE = 32
MEMBER_NAME = "sample.bin"
# x86 BCJ followed by LZMA2: the chain used for executable samples.
CHAIN_FILTERS = [{"id": py7zr.FILTER_X86}, {"id": py7zr.FILTER_LZMA2, "preset": 6}]
# Generous budget for the "finishes in seconds" requirement; the actual
# runtime of every case is far below this.
CASE_TIME_BUDGET = 30.0

# Read boundaries for the packed stream and output request sizes used to
# re-run the same member.  Includes 1-byte reads, odd sizes and sizes
# straddling common buffer boundaries.
READ_BLOCKSIZES = [1, 2, 3, 5, 7, 8, 16, 64, 100, 1000, 4095, 4096, 4097, 8192, 1 << 20]
OUT_CHUNKS = [1, 7, 100, 8192]


def _executable_like_payload() -> bytes:
    """Deterministic synthetic executable body with x86 branch opcodes.

    The 0xE8/0xE9 call/jump patterns give the BCJ filter real work to do,
    so the audit exercises the filter instead of a pass-through.
    """
    rng = random.Random(20261208)
    buf = bytearray()
    for i in range(200):
        buf += b"\x55\x8b\xec"  # push ebp; mov ebp, esp
        buf += bytes([rng.randrange(256) for _ in range(5)])
        buf += b"\xe8" + (i * 16).to_bytes(4, "little")  # call rel32
        buf += bytes([rng.randrange(256) for _ in range(7)])
        buf += b"\xe9" + (i * 8).to_bytes(4, "little")  # jmp rel32
    return bytes(buf) * 8


def _real_executable_payload() -> bytes:
    """A legitimate i386 COFF object kept as fixed test data."""
    return testdata_path.joinpath("bcj.bin").read_bytes()


CORPUS = {
    "synthetic-x86": _executable_like_payload,
    "coff-object": _real_executable_payload,
}


class Layout(NamedTuple):
    coders: list
    unpacksizes: list
    packsize: int

    @property
    def total_size(self) -> int:
        return self.unpacksizes[-1]


def _build_archive(payload: bytes) -> bytes:
    """Build an in-memory archive with a plain (uncompressed) header.

    A plain header keeps the packed data stream contiguous right after the
    signature header so that test fixtures can damage the inner stream
    precisely without touching the header.
    """
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", filters=CHAIN_FILTERS) as arc:
        arc.set_encoded_header_mode(False)
        arc.writestr(payload, MEMBER_NAME)
    return buf.getvalue()


def _inspect(archive: bytes) -> Layout:
    with py7zr.SevenZipFile(io.BytesIO(archive), "r") as arc:
        folder = arc.header.main_streams.unpackinfo.folders[0]
        packsize = arc.header.main_streams.packinfo.packsizes[0]
        return Layout(folder.coders, list(folder.unpacksizes), packsize)


def _packed_stream(archive: bytes, layout: Layout) -> bytes:
    start = SIGNATURE_HEADER_SIZE
    return archive[start : start + layout.packsize]


def _truncate_packed_stream(archive: bytes, layout: Layout, cut: int) -> bytes:
    """Remove ``cut`` bytes from the tail of the packed stream.

    The signature header offsets and CRC are fixed up so the archive
    header stays valid and the damage is confined to the inner stream.
    """
    next_header_offset, next_header_size = struct.unpack_from("<QQ", archive, 12)
    assert next_header_offset == layout.packsize  # plain header with packpos == 0
    data_end = SIGNATURE_HEADER_SIZE + layout.packsize
    out = bytearray()
    out += archive[:12]
    out += struct.pack("<Q", next_header_offset - cut)
    out += struct.pack("<Q", next_header_size)
    out += archive[28 : data_end - cut]
    out += archive[data_end:]
    struct.pack_into("<I", out, 8, zlib.crc32(bytes(out[12:32])))
    return bytes(out)


def _patch_stored_crc(archive: bytes, layout: Layout, payload: bytes) -> bytes:
    """Flip one byte of the CRC32 recorded in the header for the member.

    The header's own CRC is fixed up, so the archive parses cleanly and
    the mismatch can only be caught by the content verification stage.
    """
    data_end = SIGNATURE_HEADER_SIZE + layout.packsize
    needle = struct.pack("<I", zlib.crc32(payload))
    hits = []
    pos = data_end
    while True:
        idx = archive.find(needle, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 1
    assert len(hits) == 1, "expected exactly one stored CRC occurrence in the header"
    out = bytearray(archive)
    out[hits[0]] ^= 0xFF
    next_header_offset, next_header_size = struct.unpack_from("<QQ", out, 12)
    header_start = SIGNATURE_HEADER_SIZE + next_header_offset
    struct.pack_into("<I", out, 28, zlib.crc32(bytes(out[header_start : header_start + next_header_size])))
    struct.pack_into("<I", out, 8, zlib.crc32(bytes(out[12:32])))
    return bytes(out)


def _run_chain(layout: Layout, packed: bytes, blocksize: int, out_chunk: int) -> tuple[bytes, Exception | None]:
    """Drive the decompressor chain over ``packed`` with the given read boundary.

    Mirrors the consumer loop of the archive worker: keep pulling while
    either output or input is still making progress.  Returns the decoded
    bytes and the exception raised by the chain, if any.
    """
    dec = SevenZipDecompressor(layout.coders, len(packed), list(layout.unpacksizes), None, blocksize=blocksize)
    fp = io.BytesIO(packed)
    out = bytearray()
    err = None
    iterations = 0
    try:
        while len(out) < layout.total_size:
            iterations += 1
            assert iterations < 10_000_000, "chain failed to make progress"
            pos = fp.tell()
            chunk = dec.decompress(fp, min(out_chunk, layout.total_size - len(out)))
            if not chunk and fp.tell() == pos and dec.consumed >= len(packed):
                break  # input exhausted and decoder produced nothing more
            out += chunk
    except Exception as exc:
        err = exc
    return bytes(out), err


def _extract_member(archive: bytes, path: pathlib.Path) -> bytes:
    with py7zr.SevenZipFile(io.BytesIO(archive), "r") as arc:
        arc.extractall(path=path)
    return path.joinpath(MEMBER_NAME).read_bytes()


@pytest.mark.unit
@pytest.mark.parametrize("sample", sorted(CORPUS))
def test_healthy_output_hash_consistent_across_read_boundaries(sample):
    """Healthy sample: identical content hash for every read boundary."""
    started = time.monotonic()
    payload = CORPUS[sample]()
    expected_hash = hashlib.sha256(payload).hexdigest()
    archive = _build_archive(payload)
    layout = _inspect(archive)
    packed = _packed_stream(archive, layout)
    seen = set()
    for blocksize in READ_BLOCKSIZES:
        for out_chunk in OUT_CHUNKS + [layout.total_size]:
            out, err = _run_chain(layout, packed, blocksize, out_chunk)
            assert err is None, f"blocksize={blocksize} out_chunk={out_chunk}: unexpected {err!r}"
            assert len(out) == layout.total_size, (
                f"blocksize={blocksize} out_chunk={out_chunk}: " f"output stopped at {len(out)} of {layout.total_size}"
            )
            seen.add(hashlib.sha256(out).hexdigest())
    assert seen == {expected_hash}, f"output hash diverged across read boundaries: {seen}"
    assert time.monotonic() - started < CASE_TIME_BUDGET


@pytest.mark.files
@pytest.mark.parametrize("sample", sorted(CORPUS))
def test_healthy_archive_extracts_original_hash(sample, tmp_path):
    """End to end: the extracted member matches the stored sample hash."""
    payload = CORPUS[sample]()
    archive = _build_archive(payload)
    out = _extract_member(archive, tmp_path)
    assert hashlib.sha256(out).hexdigest() == hashlib.sha256(payload).hexdigest()


@pytest.mark.unit
def test_truncated_inner_stream_stops_at_deterministic_position():
    """Truncated inner stream: output stops early, stays a correct prefix.

    At chain level a truncated stream does not raise; it simply stops
    producing output.  The stop position must not depend on the read
    boundary, and every emitted byte must match the original prefix.
    """
    payload = CORPUS["synthetic-x86"]()
    archive = _build_archive(payload)
    layout = _inspect(archive)
    packed = _packed_stream(archive, layout)
    for cut in (len(packed) // 2, 64, 2):
        truncated = packed[: len(packed) - cut]
        stops = set()
        for blocksize in (7, 64, 1000, 8192):
            out, err = _run_chain(layout, truncated, blocksize, 8192)
            assert err is None, f"cut={cut} blocksize={blocksize}: unexpected {err!r}"
            stops.add(len(out))
            assert out == payload[: len(out)], "partial output is not a prefix of the original"
        assert len(stops) == 1, f"cut={cut}: stop position depends on read boundary: {stops}"
        assert 0 < stops.pop() < layout.total_size


@pytest.mark.files
@pytest.mark.parametrize("cut", ["half", "tail"])
def test_truncated_inner_stream_error_names_the_data_stage(tmp_path, cut):
    """A truncated inner stream must not be reported as an invalid header.

    Which of the two data-stage errors surfaces depends on the worker's
    read-ahead chunk size (derived from available memory): a large chunk
    makes the LZMA decoder raise ``LZMAError`` on the damaged tail at
    once, while smaller chunks deliver partial output until the worker
    reports that decompression failed to make progress.  Both name the
    data stage; neither may collapse into a header error.
    """
    payload = CORPUS["synthetic-x86"]()
    archive = _build_archive(payload)
    layout = _inspect(archive)
    cut_bytes = layout.packsize // 2 if cut == "half" else 2
    damaged = _truncate_packed_stream(archive, layout, cut_bytes)
    with pytest.raises((Bad7zFile, lzma.LZMAError)) as excinfo:
        _extract_member(damaged, tmp_path)
    message = str(excinfo.value)
    assert any(m in message for m in ("decompression failed to make progress", "Corrupt input data"))
    assert "invalid header" not in message.lower()
    partial = tmp_path.joinpath(MEMBER_NAME)
    if partial.exists():
        # The header still declares the original packed size, so the
        # reader keeps decoding whatever bytes follow the truncated
        # stream; the debris content is therefore not a reliable prefix
        # (the chain-level stop position above is).  What must hold here
        # is that the failed extraction never leaves output that looks
        # complete.
        assert partial.stat().st_size < len(payload)


@pytest.mark.files
def test_tail_crc_anomaly_reaches_verification_stage(tmp_path):
    """A tampered tail reaches the CRC check, not the header parser.

    The recorded digest is damaged while the header stays structurally
    valid, so decoding runs to completion and the failure must surface as
    a CrcError carrying expected/actual values and the member name.
    """
    payload = CORPUS["synthetic-x86"]()
    archive = _build_archive(payload)
    layout = _inspect(archive)
    damaged = _patch_stored_crc(archive, layout, payload)
    with pytest.raises(CrcError) as excinfo:
        _extract_member(damaged, tmp_path)
    err = excinfo.value
    assert err.expected != err.actual
    assert err.filename == MEMBER_NAME


@pytest.mark.files
def test_header_damage_reports_header_stage(tmp_path):
    """Contrast case: header damage is reported as a header problem.

    This pins the distinction that makes the data-stage errors above
    meaningful -- not every bad sample collapses into "invalid header".
    """
    payload = CORPUS["synthetic-x86"]()
    archive = _build_archive(payload)
    with pytest.raises(Bad7zFile, match="not a 7z file"):
        _extract_member(b"\x00" * 64 + archive[64:], tmp_path)
    damaged = bytearray(archive)
    damaged[-1] ^= 0xFF  # last byte of the plain header
    with pytest.raises(Bad7zFile) as excinfo:
        _extract_member(bytes(damaged), tmp_path)
    assert "header" in str(excinfo.value).lower()


@pytest.mark.unit
def test_repeated_restore_memory_does_not_grow_with_retries():
    """Memory curve stays flat when the same member is restored repeatedly."""
    payload = CORPUS["synthetic-x86"]()
    archive = _build_archive(payload)
    layout = _inspect(archive)
    packed = _packed_stream(archive, layout)
    tracemalloc.start()
    try:
        for _ in range(3):  # warm up one-time allocations
            _run_chain(layout, packed, 8192, 8192)
        gc.collect()
        readings = []
        for _ in range(4):
            for _ in range(10):
                out, err = _run_chain(layout, packed, 8192, 8192)
                assert err is None and len(out) == layout.total_size
            gc.collect()
            readings.append(tracemalloc.get_traced_memory()[0])
    finally:
        tracemalloc.stop()
    growth = readings[-1] - readings[0]
    assert growth < 256 * 1024, f"memory grew by {growth} bytes over 40 retries: {readings}"
