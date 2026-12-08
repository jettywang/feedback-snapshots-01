"""Segmented byte sources that reproduce short-read arrival."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path


class CountingSegmentFile:
    """File-like object for ``msgpack.Unpacker(file_like=...)``.

    ``read(n)`` never returns more than ``chunk_size`` bytes even when the
    unpacker asks for a large block, so the unpacker exercises its short-read
    refill loop exactly like a socket/pipe delivering small segments.  All
    reads and bytes are counted for the comparison table.
    """

    def __init__(self, path: str | Path, chunk_size: int = 4096) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._file = open(path, "rb")
        self.chunk_size = chunk_size
        self.read_calls = 0
        self.bytes_read = 0
        self.eof = False

    def read(self, n: int = -1) -> bytes:
        want = self.chunk_size
        if isinstance(n, int) and n > 0:
            want = min(want, n)
        data = self._file.read(want)
        self.read_calls += 1
        self.bytes_read += len(data)
        if not data:
            self.eof = True
        return data

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "CountingSegmentFile":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def iter_chunk_batches(
    path: str | Path,
    chunk_size: int,
    batch_chunks: int | None = None,
) -> Iterator[tuple[int, list[bytes]]]:
    """Yield ``(batch_index, chunks)`` lazily from *path*.

    Each chunk is at most *chunk_size* bytes.  When *batch_chunks* is set the
    chunks are grouped into transport "batches" (several short records worth
    of segments arriving together); the file is streamed so the caller never
    holds the whole corpus.
    """
    batch: list[bytes] = []
    batch_index = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            batch.append(chunk)
            if batch_chunks and len(batch) >= batch_chunks:
                yield batch_index, batch
                batch_index += 1
                batch = []
    if batch:
        yield batch_index, batch
