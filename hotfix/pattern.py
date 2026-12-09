"""Deterministic append-only content for the growing-file download exercise.

Every byte at offset ``o`` is a pure function of ``o``.  A client can therefore
verify a downloaded slice against ``expected_slice(start, length)`` without
reading the concurrently growing file.  Appends never alter existing bytes.
"""
BLOCK = 64 * 1024


def byte_at(offset):
    return (offset * 31 + (offset >> 5) + ((offset >> 11) & 0xFF) +
            ((offset * 7) & 0xF0)) & 0xFF


def block_bytes(seq):
    base = seq * BLOCK
    return bytes(byte_at(base + i) for i in range(BLOCK))


def expected_slice(start, length):
    return bytes(byte_at(start + i) for i in range(length))


def initial_file(path, blocks):
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        for seq in range(blocks):
            os.write(fd, block_bytes(seq))
    finally:
        os.close(fd)
    return blocks * BLOCK
