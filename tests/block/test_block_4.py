import struct
import gc

import pytest

import lz4.block

# A declared output size is only believable if the payload could physically
# expand to it. LZ4 tops out around 256:1, so headers well beyond that are
# forged or corrupt and must be rejected before any buffer is allocated.
_MEM_INCREASE_LIMIT = 8 * 1024 * 1024

def test_decompress_stored_size_roundtrip():
    for size in (0, 1, 2, 64, 65536):
        payload = bytes([size % 251]) * size
        compressed = lz4.block.compress(payload)
        assert lz4.block.decompress(compressed) == payload


def test_decompress_high_ratio_stored_size_is_accepted():
    # Highly compressible data sits close to the 256:1 bound; a valid block
    # must not be mistaken for a forged one.
    payload = b'\0' * (16 * 1024 * 1024)
    compressed = lz4.block.compress(payload)
    assert lz4.block.decompress(compressed) == payload


def test_decompress_high_ratio_with_dictionary():
    payload = b'ABCD' * (4 * 1024 * 1024)
    dictionary = b'ABCD' * 16
    compressed = lz4.block.compress(payload, dict=dictionary)
    assert lz4.block.decompress(compressed, dict=dictionary) == payload


def test_decompress_unknown_size_with_explicit_size():
    payload = b'hello world' * 100
    compressed = lz4.block.compress(payload, store_size=False)
    assert lz4.block.decompress(compressed, uncompressed_size=len(payload)) == payload


def test_decompress_empty_block_completes():
    # A block that stores its size and carries an empty payload is legal and
    # has an unambiguous completion result.
    assert lz4.block.decompress(lz4.block.compress(b'')) == b''
    # The no-size encoding of an empty block only completes when the caller
    # supplies the size, because the payload has no room for a 4-byte header.
    assert lz4.block.decompress(
        lz4.block.compress(b'', store_size=False), uncompressed_size=0
    ) == b''


@pytest.mark.parametrize(
    'declared',
    [1 << 20, 1 << 24, 1 << 28, 0x7FFFFFFF],
)
def test_decompress_rejects_impossible_stored_size(declared):
    payload = lz4.block.compress(b'A' * 64, store_size=False)
    forged = struct.pack('<I', declared) + payload
    with pytest.raises(lz4.block.LZ4BlockError, match='maximum expansion'):
        lz4.block.decompress(forged)


@pytest.mark.thread_unsafe(
    reason="tracemalloc captures global snapshots"
)
@pytest.mark.parametrize(
    'declared',
    [1 << 24, 0x7FFFFFFF],
)
def test_decompress_impossible_size_does_not_reserve_memory(declared):
    tracemalloc = pytest.importorskip('tracemalloc')
    payload = lz4.block.compress(b'A' * 64, store_size=False)
    forged = struct.pack('<I', declared) + payload

    # Warm the code path so one-time allocations are not attributed to us.
    try:
        lz4.block.decompress(forged)
    except lz4.block.LZ4BlockError:
        pass

    gc.collect()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    else:
        # An earlier test may have left tracing on; exclude its history.
        tracemalloc.clear_traces()
    tracemalloc.reset_peak()
    try:
        lz4.block.decompress(forged)
    except lz4.block.LZ4BlockError:
        pass
    finally:
        peak = tracemalloc.get_traced_memory()[1]
        if not tracing:
            tracemalloc.stop()

    assert peak < _MEM_INCREASE_LIMIT, (
        'rejecting a forged size allocated %.1f MiB'
        % (peak / (1024 * 1024))
    )


def test_bad_block_does_not_affect_next_block():
    good = lz4.block.compress(b'GOOD' * 100)
    bad = struct.pack('<I', 1 << 28) + lz4.block.compress(
        b'A' * 64, store_size=False
    )
    with pytest.raises(lz4.block.LZ4BlockError):
        lz4.block.decompress(bad)
    assert lz4.block.decompress(good) == b'GOOD' * 100
