"""Build and audit a Loguru rotation/compression archive.

The helpers deliberately keep "which object holds a record" separate from "what the object
is called": the containers are opened from their bytes, and the record list comes from
``logger.parse`` rather than from the file name or the modification time.
"""

import builtins
import bz2
import contextlib
import datetime
import gzip
import hashlib
import io
import lzma
import os
import tarfile
import zipfile
import zlib

from loguru import logger

LOG_FORMAT = "{time:YYYY-MM-DD HH:mm:ss.SSS Z}|{level.name}|event={extra[event]}|{message}"
LINE_PATTERN = (
    r"(?m)^(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|event=(?P<event>[^|]+)\|(?P<message>.*)$"
)

KIND_RAW = "raw"
KIND_COMPRESSED = "compressed"

_GZIP_MAGIC = b"\x1f\x8b"
_BZ2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_LZMA_MAGIC = b"\x5d\x00\x00"


class ArchiveUnreadable(Exception):
    """Raised when an object exists but its records cannot be decoded."""

    def __init__(self, path, member, reason):
        self.path = path
        self.member = member
        self.reason = reason
        super().__init__("%s: %s" % (path, reason))


def force_utc_clock():
    """Make ``localtime`` and Loguru's records agree on UTC for the whole process."""
    os.environ["TZ"] = "UTC"
    if hasattr(__import__("time"), "tzset"):
        __import__("time").tzset()


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _head(path, size=8):
    with open(path, "rb") as file:
        return file.read(size)


def _gzip_embedded_name(path):
    """Read the optional original name from the gzip header without inflating."""
    with open(path, "rb") as file:
        data = file.read()
    if len(data) < 10 or data[:2] != _GZIP_MAGIC:
        return None
    flags = data[3]
    position = 10
    if flags & 0x04:  # FEXTRA
        extra_length = int.from_bytes(data[10:12], "little")
        position = 12 + extra_length
    if flags & 0x08:  # FNAME
        end = data.index(b"\x00", position)
        return data[position:end].decode("latin-1")
    return None


@contextlib.contextmanager
def _tar_reader(path):
    with tarfile.open(path, "r:*") as archive:
        members = [member for member in archive.getmembers() if member.isfile()]
        if len(members) != 1:
            raise ValueError("expected exactly one tar member, found %d" % len(members))
        member = members[0]
        with io.TextIOWrapper(archive.extractfile(member), encoding="utf8") as stream:
            yield member.name, stream


@contextlib.contextmanager
def _zip_reader(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != 1:
            raise ValueError("expected exactly one zip member, found %d" % len(names))
        with io.TextIOWrapper(archive.open(names[0]), encoding="utf8") as stream:
            yield names[0], stream


def object_kind(path):
    """Classify an object from its bytes, never from its extension."""
    head = _head(path)
    if head[:2] == _GZIP_MAGIC or head[:2] == b"PK":
        return KIND_COMPRESSED
    if head[:3] == _BZ2_MAGIC or head[:6] == _XZ_MAGIC or head[:3] == _LZMA_MAGIC:
        return KIND_COMPRESSED
    if len(head) >= 8 and _head(path, 265)[257:262] == b"ustar":
        return KIND_COMPRESSED
    return KIND_RAW


@contextlib.contextmanager
def _open_reader(path):
    """Yield ``(embedded_member_name, text_stream)`` for any supported container."""
    if zipfile.is_zipfile(path):
        with _zip_reader(path) as item:
            yield item
        return
    if tarfile.is_tarfile(path):
        with _tar_reader(path) as item:
            yield item
        return

    head = _head(path, 6)
    if head[:2] == _GZIP_MAGIC:
        with gzip.open(path, "rt", encoding="utf8") as stream:
            yield _gzip_embedded_name(path), stream
        return
    if head[:3] == _BZ2_MAGIC:
        with bz2.open(path, "rt", encoding="utf8") as stream:
            yield None, stream
        return
    if head[:6] == _XZ_MAGIC:
        with lzma.open(path, "rt", encoding="utf8") as stream:
            yield None, stream
        return
    if head[:3] == _LZMA_MAGIC:
        with lzma.open(path, "rt", encoding="utf8", format=lzma.FORMAT_ALONE) as stream:
            yield None, stream
        return
    with builtins.open(path, encoding="utf8") as stream:
        yield None, stream


def _parse_timestamp(text):
    for fmt in ("%Y-%m-%d %H:%M:%S.%f %z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError("unsupported timestamp: %r" % text)


READ_ERRORS = (
    OSError,
    EOFError,
    UnicodeDecodeError,
    ValueError,
    tarfile.TarError,
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
)


def read_records(path):
    """Parse every record of an object with ``logger.parse``.

    Raises :class:`ArchiveUnreadable` when the object exists but cannot be consumed (for
    example a truncated gzip stream).  Callers must keep that object as an *unknown*
    range, never as an empty result.
    """
    records = []
    member = _best_effort_member(path)
    try:
        with _open_reader(path) as (member, stream):
            for groups in logger.parse(stream, LINE_PATTERN):
                records.append(
                    {
                        "timestamp": _parse_timestamp(groups["timestamp"].strip()),
                        "timestamp_text": groups["timestamp"].strip(),
                        "level": groups["level"].strip(),
                        "event": groups["event"].strip(),
                        "message": groups["message"].strip(),
                        "container_member": member,
                    }
                )
    except READ_ERRORS as error:
        raise ArchiveUnreadable(path, member, str(error)) from error
    return member, records


def _best_effort_member(path):
    """Recover the embedded name even when the payload cannot be decoded."""
    try:
        head = _head(path, 6)
        if head[:2] == _GZIP_MAGIC:
            return _gzip_embedded_name(path)
    except OSError:
        return None
    return None


def describe_object(path):
    """Return a JSON-friendly description of one archive object."""
    stat = os.stat(path)
    description = {
        "path": os.path.abspath(path),
        "name": os.path.basename(path),
        "size": stat.st_size,
        "file_mtime": _iso(stat.st_mtime),
        "kind": object_kind(path),
        "sha256": sha256(path),
        "embedded_name": None,
        "readable": False,
        "reason": None,
        "records": [],
    }
    try:
        member, records = read_records(path)
    except ArchiveUnreadable as error:
        description["embedded_name"] = error.member
        description["reason"] = error.reason
        return description
    description["embedded_name"] = member
    description["readable"] = True
    description["records"] = records
    return description


def _iso(timestamp):
    return datetime.datetime.fromtimestamp(
        timestamp, tz=datetime.timezone.utc
    ).isoformat(timespec="seconds")


def find_records(objects, event):
    """Return the objects whose parsed records contain ``event`` exactly."""
    return [obj for obj in objects if any(r["event"] == event for r in obj["records"])]
