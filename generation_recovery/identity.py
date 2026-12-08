"""Identity primitives for distinguishing database generations.

SQLite's on-disk WAL format does not record which main file a WAL belongs
to: both generations use the same path names (``app.db``, ``app.db-wal``,
``app.db-shm``), the same page size and the same page numbers.  This module
builds the independent evidence channels the recovery uses to tell
generations apart:

1. **Page size / header evidence** -- the SQLite main header (offset 16) and
   the WAL header (page size at offset 12, random salt at offsets 16/20).
2. **File object evidence** -- ``stat`` identity ``(st_dev, st_ino)`` for every
   sidecar, plus an audit of the regular-file fds currently open in the
   process so a long-lived reader's real handles can be matched to a
   generation.
3. **Logical value evidence** -- a deterministic SHA-256 digest over the
   ordered rows of the drill schema plus the ``meta`` table.
"""

from __future__ import annotations

import hashlib
import os
import stat as stat_module
import struct
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGIC_BIG_ENDIAN = {0x377F0682, 0x377F0683}
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24

#: Sidecar suffixes SQLite derives from the main database filename.
SIDECAR_SUFFIXES = ("", "-wal", "-shm", "-journal")


class IdentityError(RuntimeError):
    """Raised when a file does not contain the expected SQLite structures."""


def read_main_header(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Parse the 100-byte SQLite database header.

    Returns the fields the generation check relies on, notably ``page_size``
    (the value ``1`` in the header means 65536), the file change counter and
    the database size in pages.
    """
    path = Path(path)
    with path.open("rb") as handle:
        header = handle.read(100)
    if len(header) < 100 or header[:16] != SQLITE_MAGIC:
        raise IdentityError(f"{path} is not a SQLite database (bad magic)")
    page_size = struct.unpack(">H", header[16:18])[0]
    if page_size == 1:
        page_size = 65536
    return {
        "page_size": page_size,
        "write_version": header[18],
        "read_version": header[19],
        "reserved_bytes": header[20],
        "max_embedded_payload_fraction": header[21],
        "min_embedded_payload_fraction": header[22],
        "leaf_payload_fraction": header[23],
        "change_counter": struct.unpack(">I", header[24:28])[0],
        "db_pages": struct.unpack(">I", header[28:32])[0],
        "first_freelist_page": struct.unpack(">I", header[32:36])[0],
        "freelist_count": struct.unpack(">I", header[36:40])[0],
        "schema_cookie": struct.unpack(">I", header[40:44])[0],
        "schema_format": struct.unpack(">I", header[44:48])[0],
        "default_page_cache": struct.unpack(">I", header[48:52])[0],
        "largest_root_page": struct.unpack(">I", header[52:56])[0],
        "text_encoding": struct.unpack(">I", header[56:60])[0],
        "user_version": struct.unpack(">I", header[60:64])[0],
        "incremental_vacuum": struct.unpack(">I", header[64:68])[0],
        "version_valid_for": struct.unpack(">I", header[92:96])[0],
        "sqlite_version": struct.unpack(">I", header[96:100])[0],
    }


def read_wal_header(path: str | os.PathLike[str]) -> dict[str, Any] | None:
    """Parse a WAL header, or return ``None`` when the file is absent/empty.

    The two salt words are randomized whenever a WAL is (re)started and are
    the strongest on-disk token linking a WAL file to its own wal-index.
    """
    path = Path(path)
    if not path.exists():
        return None
    size = path.stat().st_size
    if size < WAL_HEADER_SIZE:
        return {"size": size, "frame_count": 0, "present": False}
    with path.open("rb") as handle:
        header = handle.read(WAL_HEADER_SIZE)
    magic, format_version, page_size, checkpoint_sequence, salt1, salt2 = struct.unpack(">IIIIII", header[:24])
    if magic not in WAL_MAGIC_BIG_ENDIAN:
        raise IdentityError(f"{path} has bad WAL magic {magic:#010x}")
    frame_size = WAL_FRAME_HEADER_SIZE + page_size
    frame_count = max(0, (size - WAL_HEADER_SIZE) // frame_size) if page_size else 0
    return {
        "present": True,
        "magic": f"{magic:#010x}",
        "format_version": format_version,
        "page_size": page_size,
        "checkpoint_sequence": checkpoint_sequence,
        "salt": [salt1, salt2],
        "size": size,
        "frame_count": frame_count,
    }


def file_identity(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return the real file object identity (device/inode/size) via ``fstat``."""
    path = Path(path)
    stat_result = path.stat()
    return {
        "path": str(path),
        "dev": stat_result.st_dev,
        "ino": stat_result.st_ino,
        "size": stat_result.st_size,
        "mode": stat_result.st_mode,
        "is_regular": stat_module.S_ISREG(stat_result.st_mode),
    }


def sha256_file(path: str | os.PathLike[str], buffer_size: int = 1 << 20) -> str:
    """SHA-256 of a whole file (32 MiB hashes in a few tens of milliseconds)."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(buffer_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def scan_process_regular_fds() -> dict[int, dict[str, int]]:
    """``fstat`` every file descriptor open in the current process.

    On macOS/Linux ``/dev/fd`` lists the process's own descriptors.  This is
    the "real handle" evidence: a long-lived reader keeps the old generation's
    main/WAL inodes open even after the directory entry at the shared path has
    been replaced.
    """
    result: dict[int, dict[str, int]] = {}
    try:
        entries = os.listdir("/dev/fd")
    except OSError:
        return result
    for entry in entries:
        try:
            fd = int(entry)
        except ValueError:
            continue
        try:
            stat_result = os.fstat(fd)
        except OSError:
            continue
        if stat_module.S_ISREG(stat_result.st_mode):
            result[fd] = {
                "dev": stat_result.st_dev,
                "ino": stat_result.st_ino,
                "size": stat_result.st_size,
            }
    return result


def index_files_by_identity(paths: Iterable[str | os.PathLike[str]]) -> dict[tuple[int, int], str]:
    """Map ``(dev, ino)`` -> path for every existing path."""
    index: dict[tuple[int, int], str] = {}
    for raw_path in paths:
        path = Path(raw_path)
        try:
            identity = file_identity(path)
        except OSError:
            continue
        index[(identity["dev"], identity["ino"])] = str(path)
    return index


def match_open_fds(
    fd_map: dict[int, dict[str, int]],
    identity_index: dict[tuple[int, int], str],
) -> list[dict[str, Any]]:
    """Match open fds against known generation files by real inode."""
    matches: list[dict[str, Any]] = []
    for fd, identity in sorted(fd_map.items()):
        key = (identity["dev"], identity["ino"])
        if key in identity_index:
            matches.append(
                {
                    "fd": fd,
                    "dev": identity["dev"],
                    "ino": identity["ino"],
                    "size": identity["size"],
                    "path": identity_index[key],
                }
            )
    return matches


def logical_digest(connection: Any) -> tuple[str, int]:
    """Digest the drill's logical dataset.

    The schema is ``kv(id INTEGER PRIMARY KEY, gen TEXT, data BLOB)`` plus a
    ``meta(k TEXT PRIMARY KEY, v TEXT)`` table.  Rows are ordered by primary
    key so the digest is stable across connections and processes.
    """
    digest = hashlib.sha256()
    row_count = 0
    for row_id, generation, payload in connection.execute("select id, gen, data from kv order by id"):
        digest.update(b"kv\x00")
        digest.update(struct.pack(">q", int(row_id)))
        digest.update(str(generation).encode("utf-8"))
        digest.update(b"\x00")
        digest.update(bytes(payload))
        row_count += 1
    for key, value in connection.execute("select k, v from meta order by k"):
        digest.update(b"meta\x00")
        digest.update(str(key).encode("utf-8"))
        digest.update(b"\x00")
        digest.update(str(value).encode("utf-8"))
    return digest.hexdigest(), row_count


def meta_value(connection: Any, key: str) -> str | None:
    row = connection.execute("select v from meta where k = ?", (key,)).fetchone()
    return None if row is None else row[0]


@dataclass
class GenerationManifest:
    """Persistent identity record for one database generation."""

    gid: str
    tag: str
    seed: int
    created_at_unix: float
    page_size: int
    row_count: int
    payload_size: int
    digest: str
    kv_rows: int
    main_header: dict[str, Any]
    wal_header: dict[str, Any] | None
    main_sha256: str
    wal_sha256: str | None
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    note: str = ""

    def to_json(self, indent: int = 2) -> str:
        return json_dumps(asdict(self), indent=indent)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GenerationManifest":
        return cls(**data)

    @property
    def wal_salt(self) -> list[int] | None:
        if not self.wal_header or not self.wal_header.get("present"):
            return None
        return self.wal_header.get("salt")

    @property
    def generation_dir(self) -> Path:
        return Path(self.files["main"]["path"]).parent if "main" in self.files else Path()


def json_dumps(value: Any, indent: int | None = None) -> str:
    """JSON helper that never fails on dataclasses/Path-ish values."""
    import json

    return json.dumps(value, indent=indent, ensure_ascii=False, sort_keys=False, default=str)


def now_unix() -> float:
    return time.time()
