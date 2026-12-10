import struct

import pytest

import lz4.frame

_MEM_INCREASE_LIMIT = 8 * 1024 * 1024


def _patch_content_size(frame, declared):
    """Rewrite the optional contentSize field of a frame header.

    The header checksum is recomputed with the bundled xxhash so the result is
    a structurally valid frame whose declared size disagrees with its content.
    """
    import ctypes
    import os

    lib = ctypes.CDLL(os.path.abspath(lz4.frame._frame.__file__))
    lib.XXH32.restype = ctypes.c_uint32
    lib.XXH32.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]

    assert frame[4] & 0x08, 'frame must carry a contentSize field'

    body = bytes([frame[4], frame[5]]) + struct.pack('<Q', declared)
    checksum = (lib.XXH32(body, len(body), 0) >> 8) & 0xFF
    return frame[:4] + body + bytes([checksum]) + frame[15:]


def test_unknown_size_frame_roundtrip():
    for payload in (b'', b'a', b'hello world' * 1000):
        compressed = lz4.frame.compress(payload, store_size=False)
        assert lz4.frame.get_frame_info(compressed)['content_size'] == 0
        assert lz4.frame.decompress(compressed) == payload


def test_unknown_size_frame_class_roundtrip():
    payload = b'abc' * 10000
    decompressor = lz4.frame.LZ4FrameDecompressor()
    assert decompressor.decompress(
        lz4.frame.compress(payload, store_size=False)
    ) == payload


def test_stored_size_frame_roundtrip():
    payload = b'abc' * 10000
    compressed = lz4.frame.compress(payload)
    assert lz4.frame.get_frame_info(compressed)['content_size'] == len(payload)
    assert lz4.frame.decompress(compressed) == payload


def test_high_ratio_unknown_size_frame_roundtrip():
    # The most compressible legal data is close to the 256:1 expansion bound;
    # it must still be decompressed in full.
    payload = b'\0' * (32 * 1024 * 1024)
    compressed = lz4.frame.compress(payload, store_size=False)
    assert lz4.frame.decompress(compressed) == payload


def test_high_ratio_stored_size_frame_roundtrip():
    payload = b'\0' * (32 * 1024 * 1024)
    compressed = lz4.frame.compress(payload)
    assert lz4.frame.decompress(compressed) == payload


def test_partial_chunk_unknown_size_frame():
    # Feeding a prefix of a larger frame in chunks must not be mistaken for
    # the whole stream when sizing buffers.
    payload = b'Z' * (4 * 1024 * 1024)
    compressed = lz4.frame.compress(payload, store_size=False)
    decompressor = lz4.frame.LZ4FrameDecompressor()
    out = b''
    for offset in range(0, len(compressed), 4):
        out += decompressor.decompress(compressed[offset:offset + 4])
        if decompressor.eof:
            break
    assert out == payload


def test_empty_frame_completes():
    compressed = lz4.frame.compress(b'')
    assert lz4.frame.decompress(compressed) == b''
    decompressor = lz4.frame.LZ4FrameDecompressor()
    assert decompressor.decompress(compressed) == b''
    assert decompressor.eof is True


@pytest.mark.thread_unsafe(
    reason="tracemalloc captures global snapshots"
)
@pytest.mark.parametrize('declared', [1 << 20, 1 << 40, (1 << 64) - 1])
def test_implausible_content_size_is_rejected_without_allocating(declared):
    tracemalloc = pytest.importorskip('tracemalloc')
    payload = b'A' * 500
    forged = _patch_content_size(lz4.frame.compress(payload), declared)

    # Warm the code path so one-time allocations are not attributed to us.
    try:
        lz4.frame.decompress(forged)
    except RuntimeError:
        pass

    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    else:
        # An earlier test may have left tracing on; exclude its history.
        tracemalloc.clear_traces()
    tracemalloc.reset_peak()
    try:
        with pytest.raises(RuntimeError):
            lz4.frame.decompress(forged)
    finally:
        peak = tracemalloc.get_traced_memory()[1]
        if not tracing:
            tracemalloc.stop()

    # Whether the library reports the mismatch or we cap the reservation, the
    # declared gigabyte-scale size must not be materialised.
    assert peak < _MEM_INCREASE_LIMIT, (
        'forged contentSize=%d allocated %.1f MiB' % (declared, peak / (1024 * 1024))
    )


def test_bad_frame_does_not_affect_next_frame():
    good = lz4.frame.compress(b'GOOD' * 100)
    # Corrupt magic, leaving a frame-shaped blob that cannot be parsed.
    bad = b'\xde\xad\xbe\xef' + b'\x00' * 8
    with pytest.raises(RuntimeError):
        lz4.frame.decompress(bad)
    assert lz4.frame.decompress(good) == b'GOOD' * 100


def test_bad_frame_does_not_affect_next_frame_class():
    good = lz4.frame.compress(b'GOOD' * 100)
    bad = b'\xde\xad\xbe\xef' + b'\x00' * 8
    decompressor = lz4.frame.LZ4FrameDecompressor()
    with pytest.raises(RuntimeError):
        decompressor.decompress(bad)
    decompressor.reset()
    assert decompressor.decompress(good) == b'GOOD' * 100
