"""Thin streaming wrapper over PostgreSQL large-object SQL functions.

All functions operate on a connection whose transaction owns the large-object
descriptor.  A descriptor opened with ``lo_open`` stays valid for the
transaction; callers wrap the whole read/write loop in
``with conn.transaction():`` so that a cancelled or failed upload rolls the
new large object (and its catalog rows) back atomically.
"""

from __future__ import annotations

import hashlib
from typing import Iterator

import psycopg

from .content import DEFAULT_CHUNK

INV_READ = 0x40000
INV_WRITE = 0x20000


def create_large_object(conn: psycopg.Connection) -> int:
    """Allocate a fresh, cluster-local OID (``lo_create(0)``)."""
    return int(conn.execute("SELECT lo_create(0)").fetchone()[0])


def open_large_object(conn: psycopg.Connection, oid: int, *, write: bool) -> int:
    mode = INV_WRITE if write else INV_READ
    return int(conn.execute("SELECT lo_open(%s, %s)", (oid, mode)).fetchone()[0])


def close_large_object(conn: psycopg.Connection, descriptor: int) -> None:
    conn.execute("SELECT lo_close(%s)", (descriptor,))


def read_chunk(conn: psycopg.Connection, descriptor: int, size: int) -> bytes:
    row = conn.execute("SELECT loread(%s, %s)", (descriptor, size)).fetchone()
    data = row[0] if row else b""
    return bytes(data or b"")


def write_chunk(conn: psycopg.Connection, descriptor: int, data: bytes) -> int:
    """Write one chunk, tolerating a healthy short write by looping."""
    view = memoryview(data)
    total = 0
    while view:
        written = int(
            conn.execute("SELECT lowrite(%s, %s)", (descriptor, bytes(view))).fetchone()[0]
        )
        if written <= 0:
            raise OSError(f"lowrite returned {written} for {len(view)} byte chunk")
        total += written
        view = view[written:]
    return total


def object_exists(conn: psycopg.Connection, oid: int) -> bool:
    row = conn.execute(
        "SELECT 1 FROM pg_largeobject_metadata WHERE oid = %s", (oid,)
    ).fetchone()
    return row is not None


def write_stream(
    conn: psycopg.Connection,
    chunks: Iterator[bytes],
    *,
    chunk_size: int = DEFAULT_CHUNK,
    oid: int | None = None,
) -> tuple[int, str, int]:
    """Create (or use ``oid``) and stream ``chunks`` into a new large object.

    Must be called inside a transaction.  Returns ``(oid, sha256_hex, length)``
    and never buffers more than one chunk.
    """
    large_oid = create_large_object(conn) if oid is None else oid
    descriptor = open_large_object(conn, large_oid, write=True)
    digest = hashlib.sha256()
    length = 0
    try:
        for chunk in chunks:
            if not chunk:
                continue
            write_chunk(conn, descriptor, chunk)
            digest.update(chunk)
            length += len(chunk)
    finally:
        close_large_object(conn, descriptor)
    return large_oid, digest.hexdigest(), length


def iter_object(
    conn: psycopg.Connection, oid: int, chunk_size: int = DEFAULT_CHUNK
) -> Iterator[bytes]:
    """Yield the bytes of an existing large object in bounded chunks.

    Must be consumed inside a read transaction.  The descriptor is closed when
    the generator is exhausted or closed early.
    """
    descriptor = open_large_object(conn, oid, write=False)
    try:
        while True:
            chunk = read_chunk(conn, descriptor, chunk_size)
            if not chunk:
                break
            yield chunk
    finally:
        close_large_object(conn, descriptor)


def digest_object(
    conn: psycopg.Connection, oid: int, chunk_size: int = DEFAULT_CHUNK
) -> tuple[str, int]:
    """Stream a whole large object and return ``(sha256_hex, length)``."""
    digest = hashlib.sha256()
    length = 0
    for chunk in iter_object(conn, oid, chunk_size):
        digest.update(chunk)
        length += len(chunk)
    return digest.hexdigest(), length
