"""Bounded-memory content generators and chunk normalisation.

No helper here ever materialises a whole attachment: 16 MiB objects are
produced and consumed in fixed-size chunks so the extra RSS stays far below
the 8 MiB budget.
"""

from __future__ import annotations

import hashlib
import random
from typing import BinaryIO, Iterable, Iterator, Union

DEFAULT_CHUNK = 64 * 1024  # 64 KiB: small enough for the RSS budget, few round trips

ChunkSource = Union[bytes, bytearray, memoryview, BinaryIO, Iterable[bytes]]


def pattern_chunk(seed: int, index: int, size: int) -> bytes:
    """Return ``size`` deterministic bytes unique to ``(seed, index)``.

    Different seeds (different attachments / different cluster histories)
    produce disjoint content streams, so a same-number OID mis-binding is
    caught by the SHA-256 reconciliation instead of looking identical.
    """
    rng = random.Random((int(seed) & 0xFFFFFFFFFFFFFFFF) ^ (index * 0x9E3779B97F4A7C15))
    header = (
        b"LOCUT1"
        + (int(seed) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        + (index & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        + (size & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    )
    if size <= len(header):
        return header[:size].ljust(size, b"\0") if size > len(header) else header[:size]
    body = rng.randbytes(size - len(header))
    return header + body


def iter_pattern(seed: int, total_size: int, chunk_size: int = DEFAULT_CHUNK) -> Iterator[bytes]:
    """Yield a deterministic ``total_size``-byte stream in ``chunk_size`` pieces."""
    if total_size < 0:
        raise ValueError("total_size must be non-negative")
    remaining = total_size
    index = 0
    while remaining:
        size = min(chunk_size, remaining)
        yield pattern_chunk(seed, index, size)
        remaining -= size
        index += 1


def as_chunk_iter(source: ChunkSource, chunk_size: int = DEFAULT_CHUNK) -> Iterator[bytes]:
    """Normalise bytes / file-like / iterable inputs into a chunk iterator."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        view = memoryview(source)
        for offset in range(0, len(view), chunk_size):
            yield bytes(view[offset:offset + chunk_size])
        return
    if hasattr(source, "read"):
        read = source.read
        while True:
            chunk = read(chunk_size)
            if not chunk:
                break
            if isinstance(chunk, str):  # pragma: no cover - text files are not used
                chunk = chunk.encode("utf-8")
            yield bytes(chunk)
        return
    for chunk in source:
        if isinstance(chunk, memoryview):
            yield bytes(chunk)
        else:
            yield bytes(chunk)


def sha256_hex() -> "hashlib._Hash":
    return hashlib.sha256()
