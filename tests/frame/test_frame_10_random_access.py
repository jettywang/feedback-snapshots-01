"""Random-access / preview contract for :class:`lz4.frame.LZ4FrameFile`.

These tests cover the behaviour required for offline-archive preview
clients that jump to the end before returning to the beginning:

* repeated previews of the same legal interval return identical bytes and
  agree with sequential reads;
* ``seek``/``tell`` report the trustworthy absolute uncompressed position;
* a damaged block raises a clear :class:`lz4.frame.LZ4FrameError` while other
  complete ranges (including blocks after the damage for independent frames)
  stay readable;
* many jumps keep the extra resident memory below the budget.
"""

import io
import json
import random
import subprocess
import sys

import pytest

import lz4.frame as lz4frame

MIB = 1024 * 1024
BLOCK_BYTES = 64 * 1024


def make_payload(size, seed=20261209):
    return random.Random(seed).randbytes(size)


def write_archive(path, payload, linked=False, block_checksum=False,
                  content_checksum=False, block_size=lz4frame.BLOCKSIZE_MAX64KB):
    with lz4frame.open(
        path, "wb",
        block_size=block_size,
        block_linked=linked,
        block_checksum=block_checksum,
        content_checksum=content_checksum,
        compression_level=lz4frame.COMPRESSIONLEVEL_MIN,
    ) as fp:
        for start in range(0, len(payload), BLOCK_BYTES):
            fp.write(payload[start:start + BLOCK_BYTES])


def walk_blocks(blob):
    """Return ``(size_field_offset, data_offset, block_size)`` per block."""
    flg = blob[4]
    header_len = 7
    if flg & 0x04:  # content size
        header_len += 8
    if flg & 0x01:  # dictionary id
        header_len += 4
    pos = header_len
    blocks = []
    while True:
        size_field_offset = pos
        field = int.from_bytes(blob[pos:pos + 4], "little")
        block_size = field & 0x7FFFFFFF
        pos += 4
        if block_size == 0:  # end marker
            break
        data_offset = pos
        pos += block_size
        if flg & 0x10:  # block checksum
            pos += 4
        blocks.append((size_field_offset, data_offset, block_size))
    return blocks


@pytest.mark.parametrize("linked", [False, True])
def test_random_reads_match_sequential_and_repeats(tmp_path, linked):
    size = 4 * MIB + 12345
    payload = make_payload(size, seed=100 + int(linked))
    path = tmp_path / "sample.lz4"
    write_archive(path, payload, linked=linked)

    intervals = [
        (size - 200_000 + 17, 4096),   # near the end (tail-first client)
        (0, 8192),                      # very beginning
        (123_457, 5000),                # unaligned middle
        (BLOCK_BYTES * 7 + 333, 12_000),
        (size - 1, 1),                  # final byte
        (BLOCK_BYTES * 30, BLOCK_BYTES),  # full block
    ]
    # Tail first, then head, with repeated revisits - the preview jump order.
    order = [0, 4, 3, 1, 2, 5, 0, 1, 3, 2, 5]

    seen = {}
    with lz4frame.open(path, "rb") as fp:
        for round_index in range(2):
            for idx in order:
                offset, length = intervals[idx]
                assert fp.seek(offset, io.SEEK_SET) == offset
                data = fp.read(length)
                expected = payload[offset:offset + length]
                assert data == expected
                assert fp.tell() == offset + len(data)
                key = (offset, length)
                if key in seen:
                    assert data == seen[key]
                else:
                    seen[key] = data

        # A full sequential pass agrees with the random-access view.
        assert fp.seek(0, io.SEEK_SET) == 0
        assert fp.readall() == payload


def test_seek_whence_and_negative_offset(tmp_path):
    size = 2 * MIB
    payload = make_payload(size, seed=202)
    path = tmp_path / "whence.lz4"
    write_archive(path, payload)

    with lz4frame.open(path, "rb") as fp:
        assert fp.seek(0, io.SEEK_END) == size
        assert fp.tell() == size
        assert fp.seek(-BLOCK_BYTES, io.SEEK_END) == size - BLOCK_BYTES
        assert fp.read(BLOCK_BYTES) == payload[size - BLOCK_BYTES:]

        assert fp.seek(100, io.SEEK_SET) == 100
        assert fp.read(10) == payload[100:110]
        assert fp.tell() == 110
        assert fp.seek(5, io.SEEK_CUR) == 115
        assert fp.read(7) == payload[115:122]

        with pytest.raises(ValueError):
            fp.seek(-1, io.SEEK_SET)


def test_repeated_preview_same_interval_is_stable(tmp_path):
    size = 3 * MIB
    payload = make_payload(size, seed=303)
    path = tmp_path / "repeat.lz4"
    write_archive(path, payload, linked=False)
    offset = size - 70_000
    length = 16_384

    results = []
    with lz4frame.open(path, "rb") as fp:
        for _ in range(8):
            assert fp.seek(offset) == offset
            results.append(fp.read(length))
    assert all(data == payload[offset:offset + length] for data in results)
    assert all(data == results[0] for data in results)


def test_bytesio_file_object_random_access():
    size = 2 * MIB
    payload = make_payload(size, seed=404)
    buffer = io.BytesIO()
    with lz4frame.open(buffer, "wb") as fp:
        for start in range(0, size, BLOCK_BYTES):
            fp.write(payload[start:start + BLOCK_BYTES])
    blob = buffer.getvalue()

    with lz4frame.open(io.BytesIO(blob), "rb") as fp:
        for offset in (0, 100_000, size - 5_000, BLOCK_BYTES * 10 + 9):
            assert fp.seek(offset) == offset
            assert fp.read(4096) == payload[offset:offset + 4096]


def test_checksum_corrupt_block_is_isolated(tmp_path):
    size = 8 * MIB
    payload = make_payload(size, seed=505)
    path = tmp_path / "csum.lz4"
    write_archive(path, payload, linked=False, block_checksum=True)

    blob = path.read_bytes()
    blocks = walk_blocks(blob)
    damaged = len(blocks) // 2
    _header_off, data_off, _block_size = blocks[damaged]

    corrupted = bytearray(blob)
    corrupted[data_off + 8] ^= 0xFF
    bad_path = tmp_path / "csum-bad.lz4"
    bad_path.write_bytes(corrupted)

    with lz4frame.open(bad_path, "rb") as fp:
        # Complete range before the damaged block stays readable.
        offset = (damaged - 3) * BLOCK_BYTES + 17
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]

        # Complete range after the damaged independent block stays readable.
        offset = (damaged + 3) * BLOCK_BYTES + 29
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]

        # The damaged range fails with a explicit, located error.
        with pytest.raises(lz4frame.LZ4FrameError):
            fp.seek(damaged * BLOCK_BYTES)

        # Recovery: the head range and a later range are still contract-readable.
        assert fp.seek(0) == 0
        assert fp.read(4096) == payload[:4096]

        offset = (damaged + 5) * BLOCK_BYTES
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]

        # Repeating a healthy interval after the error is still deterministic.
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]


def test_truncated_frame_keeps_ranges_before_cut(tmp_path):
    size = 4 * MIB
    payload = make_payload(size, seed=606)
    path = tmp_path / "trunc.lz4"
    write_archive(path, payload, linked=False)

    blob = path.read_bytes()
    blocks = walk_blocks(blob)
    damaged = len(blocks) // 2
    _header_off, data_off, block_size = blocks[damaged]
    cut_path = tmp_path / "trunc-cut.lz4"
    cut_path.write_bytes(blob[:data_off + block_size // 4])

    with lz4frame.open(cut_path, "rb") as fp:
        offset = (damaged - 2) * BLOCK_BYTES + 100
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]

        with pytest.raises(lz4frame.LZ4FrameError):
            fp.seek(damaged * BLOCK_BYTES)

        offset = (damaged - 1) * BLOCK_BYTES
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]


def test_bad_magic_raises_clear_error(tmp_path):
    payload = make_payload(64 * 1024, seed=707)
    good = tmp_path / "good.lz4"
    write_archive(good, payload)
    bad = tmp_path / "bad-magic.lz4"
    bad.write_bytes(b"XXXX" + good.read_bytes()[4:])

    with lz4frame.open(bad, "rb") as fp:
        with pytest.raises((lz4frame.LZ4FrameError, RuntimeError)):
            fp.seek(0)
    assert fp.closed

    with lz4frame.open(bad, "rb") as fp:
        with pytest.raises((lz4frame.LZ4FrameError, RuntimeError)):
            fp.read(16)


RSS_WORKER = """
import json
import random
import resource
import sys

import lz4.frame as lz4frame

path, mode, size_text, jumps_text = sys.argv[1:5]
size = int(size_text)
jumps = int(jumps_text)

fp = lz4frame.open(path, "rb")
if mode == "control":
    fp.seek(size // 2)
    fp.read(4096)
else:
    rng = random.Random(99)
    offsets = [size - 200_000, 0, size - 65_536, 12_345]
    offsets.extend(rng.randrange(0, size - 8192) for _ in range(jumps))
    for index, offset in enumerate(offsets):
        fp.seek(offset)
        fp.read(4096)
        if index % 11 == 0:
            fp.seek(offset)
            fp.read(4096)
fp.close()

usage = resource.getrusage(resource.RUSAGE_SELF)
unit = 1 if sys.platform == "darwin" else 1024
print("RSS_RESULT " + json.dumps({"peak_rss_bytes": usage.ru_maxrss * unit}))
"""


def _run_rss_worker(worker_path, archive, mode, size, jumps):
    result = subprocess.run(
        [sys.executable, str(worker_path), str(archive), mode, str(size),
         str(jumps)],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stderr
    for line in result.stdout.splitlines():
        if line.startswith("RSS_RESULT "):
            return json.loads(line[len("RSS_RESULT "):])["peak_rss_bytes"]
    raise AssertionError("worker did not report RSS: " + result.stdout + result.stderr)


def test_many_jumps_extra_rss_under_10_mib(tmp_path):
    size = 32 * MIB
    payload = make_payload(size, seed=808)
    archive = tmp_path / "rss-sample.lz4"
    write_archive(archive, payload, linked=False)
    worker = tmp_path / "rss_worker.py"
    worker.write_text(RSS_WORKER)

    baseline_peak = _run_rss_worker(worker, archive, "control", size, 0)
    jump_peak = _run_rss_worker(worker, archive, "jumps", size, 200)
    extra = jump_peak - baseline_peak
    print(f"rss baseline_peak={baseline_peak} jump_peak={jump_peak} "
          f"extra_mib={extra / MIB:.3f} limit_mib=10")
    assert extra < 10 * MIB


def test_sequential_read_throughput_smoke(tmp_path):
    size = 8 * MIB
    payload = make_payload(size, seed=909)
    path = tmp_path / "throughput.lz4"
    write_archive(path, payload, linked=True)

    import time
    with lz4frame.open(path, "rb") as fp:
        start = time.perf_counter()
        total = 0
        while True:
            chunk = fp.read(1 * MIB)
            if not chunk:
                break
            total += len(chunk)
        elapsed = time.perf_counter() - start
    assert total == size
    throughput = total / elapsed / MIB
    print(f"sequential throughput={throughput:.1f} MiB/s")
    assert throughput > 50.0


def test_highly_compressible_blocks_random_access(tmp_path):
    # Repetitive payload produces small LZ4 blocks with a huge compression
    # ratio.  The logical block map must drain each block fully instead of
    # stopping at the first 2*input destination estimate.
    size = 8 * MIB
    unit = b"OFFLINE-ARCHIVE-PREVIEW-PATTERN-0123456789 "
    payload = (unit * ((size + len(unit) - 1) // len(unit)))[:size]
    assert len(payload) == size
    path = tmp_path / "pattern.lz4"
    write_archive(path, payload, linked=False)

    intervals = [
        (0, 4096),
        (63 * BLOCK_BYTES + 5, 4096),
        (64 * BLOCK_BYTES + 7, 8192),
        (size - 12_345, 5000),
        (127 * BLOCK_BYTES, BLOCK_BYTES),
    ]
    with lz4frame.open(path, "rb") as fp:
        for offset, length in intervals:
            assert fp.seek(offset) == offset
            assert fp.read(length) == payload[offset:offset + length]
        assert fp.seek(0) == 0
        assert fp.readall() == payload


def test_compressed_block_truncation_isolates_neighbors(tmp_path):
    size = 8 * MIB
    unit = b"LZ4-PREVIEW-INDEX-PATTERN-ABCDEFGH-0123456789 "
    payload = (unit * ((size + len(unit) - 1) // len(unit)))[:size]
    assert len(payload) == size
    path = tmp_path / "compressed.lz4"
    write_archive(path, payload, linked=False)

    blob = path.read_bytes()
    blocks = walk_blocks(blob)
    damaged = len(blocks) // 2
    _header_off, data_off, block_size = blocks[damaged]
    # Cut through the compressed payload of one block; its declared extent now
    # runs past EOF while every earlier physical block remains intact.
    cut = data_off + max(8, block_size // 2)
    bad_path = tmp_path / "compressed-trunc.lz4"
    bad_path.write_bytes(blob[:cut])

    with lz4frame.open(bad_path, "rb") as fp:
        offset = (damaged - 2) * BLOCK_BYTES + 11
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]

        with pytest.raises(lz4frame.LZ4FrameError):
            fp.seek(damaged * BLOCK_BYTES)

        offset = (damaged - 1) * BLOCK_BYTES
        assert fp.seek(offset) == offset
        assert fp.read(4096) == payload[offset:offset + 4096]
