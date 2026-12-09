"""Metadata-only catalog inspection for 7z archives.

Unlike :class:`py7zr.SevenZipFile`, which prepares an archive for full
extraction, the catalog reader only parses the archive *header*.  It never
decompresses a payload byte, so opening even a multi-gigabyte archive costs
only the memory needed to hold the (bounded) header and its directory records.

Because a header is not an all-or-nothing proposition, every catalog -- and
each entry within it -- carries an explicit :class:`CatalogStatus`:

* :data:`~CatalogStatus.TRUSTED` -- the mandatory header structure parsed and
  every record carries the full set of expected metadata.  Plain headers are
  authenticated by the signature-header CRC; an encoded header additionally
  needs a matching inner folder digest to be trusted.
* :data:`~CatalogStatus.PARTIAL` -- the directory is usable, but some records
  omit optional metadata (timestamps, attributes, ...) or an encoded header
  could not be independently authenticated.  The entries can still be listed,
  but callers that need every field must not treat the data as complete.
* :data:`~CatalogStatus.CORRUPT` -- a mandatory header structure was damaged,
  so no trustworthy directory can be produced.  :func:`read_catalog` raises
  :class:`py7zr.Bad7zFile` by default; pass ``strict=False`` to receive a
  corrupt catalog instead of an exception.
"""

from __future__ import annotations

import datetime
import enum
import os
import stat
from dataclasses import dataclass, field
from typing import IO, Union

from py7zr.exceptions import Bad7zFile
from py7zr.helpers import filetime_to_dt
from py7zr.py7zr import ArchiveFile, SevenZipFile

# Optional FilesInfo properties whose absence makes a record only partial.
# A member's name and its empty-stream flag belong to the record's mandatory
# identity.  Of the supplementary properties, the last-write time and the
# attribute word are the fields a fully-specified directory record carries;
# creation/access times are routinely omitted even by conforming writers.
_OPTIONAL_METADATA_KEYS = (
    "lastwritetime",
    "attributes",
)


class CatalogStatus(enum.IntEnum):
    """How trustworthy a catalog or one of its entries is.

    The values are ordered so that :func:`max` yields the worst of several
    statuses: a trusted catalog is better than a partial one, which is better
    than a corrupt one.
    """

    TRUSTED = 0
    PARTIAL = 1
    CORRUPT = 2


@dataclass
class CatalogEntry:
    """One directory record read from the archive header.

    The payload the record describes is never read, so only header-derived
    fields are available.

    :ivar filename: Member name using ``/`` as the path separator.
    :ivar is_directory: ``True`` for a directory entry.
    :ivar emptystream: ``True`` when the entry carries no data stream.
    :ivar uncompressed: Declared uncompressed size in bytes, or ``None``.
    :ivar crc32: Declared CRC32 of the data stream, or ``None``.
    :ivar lastwritetime: Modification time as a timezone-naive
        :class:`datetime.datetime`, or ``None`` when not stored.
    :ivar attributes: Raw stored attribute word, or ``None`` when not stored.
    :ivar status: Trust level of this individual record.
    """

    filename: str
    is_directory: bool
    emptystream: bool
    uncompressed: int | None
    crc32: int | None
    lastwritetime: datetime.datetime | None
    attributes: int | None
    status: CatalogStatus


@dataclass
class Catalog:
    """The result of a metadata-only archive scan.

    :ivar status: Aggregated trust level, the worst status among the entries
        (and the header that hosts them).
    :ivar encoded_header: ``True`` when the header database was encoded rather
        than stored as a plain header.
    :ivar entries: Directory records in archive order.
    """

    status: CatalogStatus
    encoded_header: bool
    entries: list[CatalogEntry] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self):
        return iter(self.entries)

    @property
    def names(self) -> list[str]:
        """Member names in archive order."""
        return [entry.filename for entry in self.entries]

    def is_trusted(self) -> bool:
        """``True`` when every record is fully trustworthy."""
        return self.status == CatalogStatus.TRUSTED

    def is_usable(self) -> bool:
        """``True`` when the directory can be listed (trusted or partial)."""
        return self.status != CatalogStatus.CORRUPT


def _entry_status(member: ArchiveFile, header_trusted: bool) -> CatalogStatus:
    info = member._file_info
    if not header_trusted or any(info.get(key) is None for key in _OPTIONAL_METADATA_KEYS):
        return CatalogStatus.PARTIAL
    return CatalogStatus.TRUSTED


def _build_entries(archive: SevenZipFile, header_trusted: bool) -> list[CatalogEntry]:
    entries: list[CatalogEntry] = []
    for member in archive.files:
        attributes = member._file_info.get("attributes")
        is_directory = (
            hasattr(stat, "FILE_ATTRIBUTE_DIRECTORY")
            and attributes is not None
            and bool(attributes & stat.FILE_ATTRIBUTE_DIRECTORY)
        )
        last_write = member.lastwritetime
        entries.append(
            CatalogEntry(
                filename=member.filename,
                is_directory=is_directory,
                emptystream=bool(member.emptystream),
                uncompressed=member.uncompressed,
                crc32=member.crc32,
                lastwritetime=filetime_to_dt(last_write) if last_write is not None else None,
                attributes=attributes,
                status=_entry_status(member, header_trusted),
            )
        )
    return entries


def read_catalog(
    file: Union[str, "os.PathLike[str]", IO[bytes]],
    *,
    password: str | None = None,
    strict: bool = True,
) -> Catalog:
    """Read only an archive's directory metadata, without touching payloads.

    The signature header and header database are parsed and integrity checked,
    but no content decompressor is run, so the uncompressed size of the members
    does not affect how much memory this uses.

    :param file: A path or a readable, seekable binary file object.
    :param password: Password for an encrypted header, if needed.
    :param strict: When ``True`` (the default) a structurally damaged header
        raises :class:`py7zr.Bad7zFile`. When ``False`` such an archive instead
        yields a :data:`~CatalogStatus.CORRUPT` catalog with no entries.
    :return: A :class:`Catalog` describing the archive directory.
    """
    try:
        archive = SevenZipFile(file, mode="r", password=password)
    except Bad7zFile:
        if strict:
            raise
        return Catalog(status=CatalogStatus.CORRUPT, encoded_header=False, entries=[])
    try:
        header = archive.header
        # A plain header is authenticated by the signature CRC.  An encoded
        # header is only independently trustworthy when every decoded folder
        # carried a matching inner digest.
        header_trusted = (not header.encoded) or header.digest_verified
        entries = _build_entries(archive, header_trusted)
        status = max((entry.status for entry in entries), default=CatalogStatus.TRUSTED)
        return Catalog(status=status, encoded_header=header.encoded, entries=entries)
    finally:
        archive.close()
