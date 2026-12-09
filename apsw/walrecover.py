"""Recover committed data from SQLite Write Ahead Log (WAL) files.

A WAL file is identified on disk only by its path and size.  When SQLite
checkpoints and restarts the WAL it reuses the same ``-wal`` path, and the
freshly written WAL can be exactly the same size as the previous one.  A
maintenance process that keys its cache on path, size or modification time
can then mistake a new WAL for a segment it already processed, missing a
transaction that was durably committed in the meantime.

The WAL itself carries an authoritative identity that does not depend on any
filesystem metadata:

* The 32 byte WAL header contains two *salt* values.  They are changed every
  time SQLite restarts a WAL, so two generations sharing a path/size always
  have different salts.
* Every frame carries a checksum chained from the WAL header checksum.  A
  torn or partially written frame fails the checksum chain, which lets an
  incomplete transaction tail be detected and discarded.

This module parses WAL files using those on-disk facts rather than filesystem
attributes.  See :ref:`the SQLite WAL format <https://sqlite.org/wal.html>`
for the full specification.

The public surface is:

* :class:`WalHeader` / :class:`WalFrame` / :class:`WalIdentity` - parsed WAL
  structures.
* :func:`read_wal` - validate and parse a WAL, stopping at the first invalid
  frame so an incomplete tail is excluded.
* :class:`WalSnapshot` - the page image implied by the committed frames.
* :func:`recover` - produce a standalone database file containing every
  committed transaction and nothing from an incomplete tail.
* :class:`WalIdentityVFS` - a VFS that lets a long running maintenance process
  observe WAL generation changes even when path and size are unchanged.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import BinaryIO

import apsw

__all__ = (
    "WAL_MAGIC_BIG_ENDIAN",
    "WAL_MAGIC_LITTLE_ENDIAN",
    "WAL_HEADER_SIZE",
    "WAL_FRAME_HEADER_SIZE",
    "WalError",
    "WalIdentity",
    "WalHeader",
    "WalFrame",
    "WalSnapshot",
    "read_wal",
    "recover",
    "WalIdentityVFS",
)

WAL_MAGIC_BIG_ENDIAN = 0x377F0683
WAL_MAGIC_LITTLE_ENDIAN = 0x377F0682
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24

_MASK32 = 0xFFFFFFFF


class WalError(ValueError):
    """A WAL file is missing, truncated or otherwise invalid."""


@dataclass(frozen=True)
class WalIdentity:
    """The durable identity of a WAL generation.

    Two WAL files at the same path with the same size are different
    generations if and only if their salt pair differs.  The header checksum
    is included so a corrupted header cannot be confused for a valid,
    previously seen generation.
    """

    salt1: int
    salt2: int
    header_checksum1: int
    header_checksum2: int
    page_size: int

    def as_key(self) -> tuple[int, int, int, int, int]:
        """An opaque, hashable key suitable for caching decisions."""
        return (self.salt1, self.salt2, self.header_checksum1, self.header_checksum2, self.page_size)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"WalIdentity(salt=0x{self.salt1:08x}:0x{self.salt2:08x}, page_size={self.page_size})"


@dataclass(frozen=True)
class WalHeader:
    """The parsed 32 byte WAL header."""

    magic: int
    file_format: int
    page_size: int
    checkpoint_sequence: int
    salt1: int
    salt2: int
    checksum1: int
    checksum2: int

    @property
    def big_endian(self) -> bool:
        """Whether integer values (and therefore checksums) are big endian."""
        return self.magic == WAL_MAGIC_BIG_ENDIAN

    @property
    def identity(self) -> WalIdentity:
        return WalIdentity(
            self.salt1,
            self.salt2,
            self.checksum1,
            self.checksum2,
            self.page_size,
        )


@dataclass(frozen=True)
class WalFrame:
    """One validated WAL frame."""

    page_number: int
    """1 based database page number carried by this frame."""

    db_size_after_commit: int
    """Database size in pages if this frame commits a transaction, else 0."""

    salt1: int
    salt2: int
    checksum1: int
    checksum2: int
    page: bytes
    index: int
    """Zero based position of the frame within the WAL."""

    @property
    def is_commit(self) -> bool:
        return self.db_size_after_commit != 0


def _checksum(data: bytes, seed1: int, seed2: int, big_endian: bool) -> tuple[int, int]:
    prefix = ">" if big_endian else "<"
    count = len(data) // 8
    values = struct.unpack(prefix + ("I" * (2 * count)), data[: 8 * count])
    s1, s2 = seed1, seed2
    for i in range(0, len(values), 2):
        s1 = (s1 + values[i] + s2) & _MASK32
        s2 = (s2 + values[i + 1] + s1) & _MASK32
    return s1, s2


def _parse_header(buf: bytes) -> WalHeader:
    if len(buf) < WAL_HEADER_SIZE:
        raise WalError("WAL is shorter than the 32 byte header")
    magic, file_format, page_size, checkpoint, salt1, salt2, ck1, ck2 = struct.unpack(
        ">IIIIIIII", buf[:WAL_HEADER_SIZE]
    )
    if magic not in (WAL_MAGIC_BIG_ENDIAN, WAL_MAGIC_LITTLE_ENDIAN):
        raise WalError(f"Invalid WAL magic 0x{magic:08x}")
    if page_size == 1:
        page_size = 65536
    if page_size < 512 or page_size > 65536 or (page_size & (page_size - 1)) != 0:
        raise WalError(f"Invalid WAL page size {page_size}")
    header = WalHeader(magic, file_format, page_size, checkpoint, salt1, salt2, ck1, ck2)
    # The checksum byte order is selected by the magic number and applies to
    # both the header checksum (over the first 24 bytes) and every frame.
    want1, want2 = _checksum(buf[:24], 0, 0, header.big_endian)
    if (want1, want2) != (ck1, ck2):
        raise WalError("WAL header checksum does not match")
    return header


def read_wal(source: str | os.PathLike[str] | bytes | BinaryIO) -> "WalSnapshot":
    """Parse and validate a WAL file.

    :param source: A path to a ``-wal`` file, the raw WAL bytes, or an open
      binary file object.

    Frames are validated in order using the checksum chain seeded by the WAL
    header.  Parsing stops at the first frame whose checksum does not match,
    that is truncated, or whose salt no longer matches the header.  The
    returned :class:`WalSnapshot` therefore contains only the intact prefix;
    a partially written transaction at the tail is excluded.

    :raises WalError: if there is no valid WAL header.
    """
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as fh:
            data = fh.read()
    elif isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
    else:
        data = source.read()

    header = _parse_header(data)
    big_endian = header.big_endian
    frame_stride = WAL_FRAME_HEADER_SIZE + header.page_size

    frames: list[WalFrame] = []
    # The running checksum continues from the header checksum.
    running1, running2 = header.checksum1, header.checksum2
    offset = WAL_HEADER_SIZE
    index = 0
    while offset + frame_stride <= len(data):
        frame_buf = data[offset : offset + WAL_FRAME_HEADER_SIZE]
        page_number, db_size, fsalt1, fsalt2, fck1, fck2 = struct.unpack(">IIIIII", frame_buf)
        page = data[offset + WAL_FRAME_HEADER_SIZE : offset + frame_stride]

        # A recycled frame carrying an older salt marks the end of the valid
        # prefix for this generation.
        salt_ok = fsalt1 == header.salt1 and fsalt2 == header.salt2
        running1, running2 = _checksum(frame_buf[:8], running1, running2, big_endian)
        running1, running2 = _checksum(page, running1, running2, big_endian)
        checksum_ok = (running1, running2) == (fck1, fck2)

        if not salt_ok or not checksum_ok:
            break
        if page_number == 0:
            break

        frames.append(
            WalFrame(
                page_number,
                db_size,
                fsalt1,
                fsalt2,
                fck1,
                fck2,
                page,
                index,
            )
        )
        offset += frame_stride
        index += 1

    return WalSnapshot(header, frames, len(data), offset)


class WalSnapshot:
    """The committed contents represented by a parsed WAL."""

    def __init__(self, header: WalHeader, frames: list[WalFrame], file_size: int, valid_end: int):
        self.header = header
        self.frames = frames
        self.file_size = file_size
        """Total size of the WAL bytes that were parsed."""

        self.valid_end = valid_end
        """Byte offset immediately after the last fully valid frame.

        Bytes from here to :attr:`file_size` are an incomplete or foreign tail
        and must not be applied."""

    @property
    def identity(self) -> WalIdentity:
        return self.header.identity

    @property
    def has_incomplete_tail(self) -> bool:
        """True when the WAL contained bytes beyond the valid frame prefix."""
        return self.valid_end != self.file_size

    def committed_frames(self) -> list[WalFrame]:
        """Frames belonging to complete transactions only.

        Any frames after the final commit frame belong to a transaction that
        never finished and are excluded.
        """
        last_commit = -1
        for frame in self.frames:
            if frame.is_commit:
                last_commit = frame.index
        if last_commit < 0:
            return []
        return self.frames[: last_commit + 1]

    def committed_pages(self) -> dict[int, bytes]:
        """Mapping of page number to the latest page image from committed frames."""
        pages: dict[int, bytes] = {}
        for frame in self.committed_frames():
            pages[frame.page_number] = frame.page
        return pages

    def committed_db_size(self) -> int | None:
        """Database size in pages after the last committed transaction, if known."""
        for frame in reversed(self.frames):
            if frame.is_commit:
                return frame.db_size_after_commit
        return None

    def build_image(self, base_image: bytes | None = None) -> bytes:
        """Construct a database image from a base image plus committed pages.

        :param base_image: Optional on-disk database image to overlay the WAL
          pages onto.  When omitted, only pages present in the WAL are used,
          which is sufficient when the WAL contains a complete page set.
        """
        pages = self.committed_pages()
        if not pages:
            return base_image or b""
        page_size = self.header.page_size
        max_page = max(pages)
        declared = self.committed_db_size()
        if declared is not None and declared > 0:
            max_page = max(max_page, declared)

        if base_image:
            if len(base_image) % page_size != 0:
                raise WalError("Base database image is not a whole number of pages")
            base_pages = len(base_image) // page_size
            max_page = max(max_page, base_pages)
            image = bytearray(base_image)
            image.extend(b"\0" * (max_page * page_size - len(image)))
        else:
            image = bytearray(b"\0" * (max_page * page_size))

        for page_number, page in pages.items():
            start = (page_number - 1) * page_size
            image[start : start + page_size] = page
        return bytes(image)


def recover(
    database: str | os.PathLike[str],
    *,
    wal_path: str | os.PathLike[str] | None = None,
    output: str | os.PathLike[str] | None = None,
) -> "apsw.Connection":
    """Recover committed data from a database and its WAL.

    The database page on disk is overlaid with every committed frame from the
    WAL generation identified by the current header salt.  Frames from an
    incomplete transaction tail, or frames left over from an earlier recycled
    generation (different salt), are never applied.

    :param database: Path to the main database file.
    :param wal_path: Override the WAL location.  Defaults to
      ``database + "-wal"``.
    :param output: If given, the recovered image is written to this path and a
      connection opened on it.  Otherwise an in-memory connection holding the
      recovered image is returned.
    :returns: An open :class:`apsw.Connection` over the recovered database.
    """
    database = os.fspath(database)
    if wal_path is None:
        wal_path = database + "-wal"
    wal_path = os.fspath(wal_path)

    base_image = b""
    if os.path.exists(database):
        with open(database, "rb") as fh:
            base_image = fh.read()

    if not os.path.exists(wal_path):
        image = base_image
    else:
        snapshot = read_wal(wal_path)
        image = snapshot.build_image(base_image or None)

    if output is not None:
        output = os.fspath(output)
        with open(output, "wb") as fh:
            fh.write(image)
        return apsw.Connection(output)

    connection = apsw.Connection(":memory:")
    if image:
        # An in-memory connection has no VFS to back WAL mode.  A recovered
        # image is a single self-contained file, so reset the read/write
        # version bytes (offsets 18 and 19) from WAL (2) to rollback (1).
        if len(image) >= 20 and image[18] == 2 and image[19] == 2:
            image = image[:18] + b"\x01\x01" + image[20:]
        # The main schema must exist before deserialize can attach an image.
        connection.execute("create table if not exists _walrecover_bootstrap(x)")
        connection.deserialize("main", image)
    return connection


class WalIdentityVFS(apsw.VFS):
    """A VFS that records WAL generation identities for a maintenance process.

    Wrap the default VFS and instantiate it with the database paths you want
    to monitor.  Whenever the WAL is opened, written or synced its current
    :class:`WalIdentity` is captured.  Because the identity includes the salt
    pair and header checksum, a recycled WAL with an identical path and size
    is reported as a new generation rather than a duplicate.

    Example::

        vfs = WalIdentityVFS("wal-watch", watched={"/data/lab.db"})
        connection = apsw.Connection("/data/lab.db", vfs=vfs.name)
        # ... after work happens ...
        event = vfs.latest("/data/lab.db")
        if event and event.identity != cached_identity:
            process_new_commits(event)
    """

    def __init__(self, name: str, *, watched: set[str] | None = None, base: str = ""):
        super().__init__(name, base)
        self.name = name
        self._base = base
        # Normalise watched paths to absolute paths for robust matching.
        self._watched = {os.path.abspath(os.fspath(p)) for p in (watched or set())}
        self._events: dict[str, list["WalGenerationEvent"]] = {}
        self._latest: dict[str, WalGenerationEvent] = {}

    def watch(self, database_path: str) -> None:
        """Add a database path whose ``-wal`` file should be tracked."""
        self._watched.add(os.path.abspath(os.fspath(database_path)))

    @staticmethod
    def _wal_for(database_path: str) -> str:
        return os.path.abspath(os.path.abspath(database_path) + "-wal")

    def _is_watched_wal(self, filename: str) -> str | None:
        if not filename:
            return None
        candidate = os.path.abspath(filename)
        for database_path in self._watched:
            if candidate == self._wal_for(database_path):
                return database_path
        return None

    def _capture(self, database_path: str, wal_path: str) -> "WalGenerationEvent | None":
        try:
            snapshot = read_wal(wal_path)
        except (WalError, OSError):
            return None
        event = WalGenerationEvent(
            snapshot.identity, snapshot.file_size, snapshot.valid_end, snapshot.has_incomplete_tail
        )
        previous = self._latest.get(database_path)
        if previous is None or previous.identity.as_key() != event.identity.as_key():
            self._events.setdefault(database_path, []).append(event)
        self._latest[database_path] = event
        return event

    @staticmethod
    def _filename_of(name) -> str | None:
        if name is None:
            return None
        if isinstance(name, str):
            return name
        getter = getattr(name, "filename", None)
        if callable(getter):
            return getter()
        return getter

    def xOpen(self, name, flags):  # type: ignore[override]
        raw = self._filename_of(name)
        # Resolve to an absolute path once so classification here and the path
        # stored on the file object use the same canonical form.
        filename = os.path.abspath(raw) if raw else None
        file = _WalIdentityFile(self, raw, flags)
        if filename is not None:
            database_path = self._is_watched_wal(filename)
            if database_path is not None:
                file._wal_database_path = database_path
                file._filename = filename
                self._capture(database_path, filename)
        return file

    def latest(self, database_path: str) -> "WalGenerationEvent | None":
        """Most recently observed WAL generation event for a database."""
        return self._latest.get(os.path.abspath(os.fspath(database_path)))

    def history(self, database_path: str) -> "list[WalGenerationEvent]":
        """Distinct WAL generations observed for a database, in order."""
        return list(self._events.get(os.path.abspath(os.fspath(database_path)), []))

    def is_stale(self, database_path: str, cached: WalIdentity) -> bool:
        """Return True if the on-disk WAL differs from a cached identity.

        Uses salt/header identity rather than path or size, so a same-size
        recycled WAL is correctly reported as changed.
        """
        event = self.latest(database_path)
        if event is None:
            return True
        return event.identity.as_key() != cached.as_key()


@dataclass(frozen=True)
class WalGenerationEvent:
    """A WAL generation observed through :class:`WalIdentityVFS`."""

    identity: WalIdentity
    file_size: int
    valid_end: int
    has_incomplete_tail: bool


class _WalIdentityFile(apsw.VFSFile):
    def __init__(self, vfs: WalIdentityVFS, filename: str | None, flags):
        super().__init__(vfs._base, filename, flags)
        self._vfs = vfs
        self._filename = os.path.abspath(filename) if filename else None
        self._wal_database_path: str | None = None

    def _maybe_capture(self) -> None:
        if self._wal_database_path is not None and self._filename is not None:
            self._vfs._capture(self._wal_database_path, self._filename)

    def xWrite(self, data, offset):  # type: ignore[override]
        super().xWrite(data, offset)
        self._maybe_capture()

    def xSync(self, flags):  # type: ignore[override]
        result = super().xSync(flags)
        self._maybe_capture()
        return result

    def xTruncate(self, newsize):  # type: ignore[override]
        super().xTruncate(newsize)
        self._maybe_capture()
