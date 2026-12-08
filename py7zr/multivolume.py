#
# p7zr library
#
# Copyright (c) 2024 Hiroshi Miura <miurahr@linux.com>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02110-1301  USA
#
"""Validating reader for split (multi-volume) 7z archives.

A split 7z archive is a sequence of numbered volume files
(``name.7z.0001``, ``name.7z.0002``, ...) that together hold one logical
byte stream.  Every volume except the last must have exactly the split
size; only the final volume may be shorter.

The third-party :mod:`multivolumefile` reader treats the volumes as a loose
concatenation, so a volume that is missing or only partially transferred is
silently papered over: the remaining volumes shift down in the logical
stream and the failure surfaces much later, if at all, as a member content
or CRC error with no hint about which volume was at fault.  Its
:meth:`~multivolumefile.MultiVolume.read` also drops bytes whenever a single
read call straddles a volume boundary.

:class:`MultiVolumeReader` presents the same logical file-like view but
makes the three possible read outcomes distinguishable:

* a missing numbered volume raises :class:`~py7zr.exceptions.MissingVolumeError`;
* a non-final volume that ends before its declared size raises
  :class:`~py7zr.exceptions.VolumeShortReadError`;
* the genuine end of the logical stream reads as an empty result, exactly
  like an ordinary file.

Reads that cross a volume boundary are continued into the next volume, so a
member whose packed data spans a boundary is reassembled intact.
"""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
from bisect import bisect_right
from dataclasses import dataclass
from typing import Optional, Union

from py7zr.exceptions import MissingVolumeError, VolumeShortReadError

__all__ = ["MultiVolumeReader", "VolumePosition"]

_READ_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class VolumePosition:
    """Where the reader stands inside the logical split stream.

    :ivar volume_index: zero-based index of the current volume.
    :ivar volume_offset: byte offset inside the current volume.
    :ivar logical_offset: byte offset from the start of the logical archive.
    """

    volume_index: int
    volume_offset: int
    logical_offset: int


class _StatResult:
    """Minimal ``os.stat_result``-like object describing the logical stream."""

    def __init__(self, first_stat: os.stat_result, total_size: int) -> None:
        self.st_size = total_size
        self.st_mode = first_stat.st_mode
        self.st_ino = 0
        self.st_dev = first_stat.st_dev
        self.st_nlink = first_stat.st_nlink
        self.st_uid = first_stat.st_uid
        self.st_gid = first_stat.st_gid
        self.st_atime = first_stat.st_atime
        self.st_ctime = first_stat.st_ctime
        self.st_mtime = first_stat.st_mtime
        self.st_atime_ns = first_stat.st_atime_ns
        self.st_ctime_ns = first_stat.st_ctime_ns
        self.st_mtime_ns = first_stat.st_mtime_ns


class MultiVolumeReader(io.RawIOBase, contextlib.AbstractContextManager):
    """Seekable binary reader over a numbered set of split 7z volumes.

    :param basename: base path of the split archive, i.e. the volume path
        without the ``.0001`` style suffix.
    :param ext_digits: number of digits used by the numbered suffixes.
    :param ext_start: number of the first volume suffix (usually ``1``).
    :param hex: when ``True`` the suffixes are hexadecimal instead of decimal.

    Volume layout is validated up front, so missing or truncated volumes are
    reported before any archive data is delivered.  Volume files are opened
    lazily, so a reader used only for a handful of random seeks keeps at most
    the touched files open and never buffers their contents.
    """

    def __init__(
        self,
        basename: Union[pathlib.Path, str],
        *,
        ext_digits: int = 4,
        ext_start: int = 1,
        hex: bool = False,
    ) -> None:
        if isinstance(basename, str):
            basename = pathlib.Path(basename)
        self.name = str(basename)
        self._ext_digits = ext_digits
        self._ext_start = ext_start
        self._hex = hex
        self._closed = False
        self._volume_paths: list[pathlib.Path] = []
        self._volume_sizes: list[int] = []
        self._volume_offsets: list[int] = []
        self._files: list[Optional[io.BufferedReader]] = []
        self._position = 0
        self._discover_and_validate()

    # -- discovery ---------------------------------------------------------

    def _volume_path(self, number: int) -> pathlib.Path:
        spec = "x" if self._hex else "d"
        suffix = f".{number:0{self._ext_digits}{spec}}"
        return pathlib.Path(self.name + suffix)

    def _discover_and_validate(self) -> None:
        first_number = self._ext_start
        first_path = self._volume_path(first_number)
        if not first_path.exists():
            # The caller may have assumed the default digit width while the
            # archive on disk uses another one; fall back to glob discovery
            # before declaring the archive absent.
            discovered = self._glob_volumes()
            if not discovered:
                raise FileNotFoundError(f"No split archive volume found: {first_path}")
            self._ext_digits = len(discovered[0].suffix) - 1
            paths = discovered
        else:
            paths = []
            number = first_number
            while True:
                path = self._volume_path(number)
                if not path.exists():
                    break
                paths.append(path)
                number += 1
            # A later volume may still be present after a gap; the first absent
            # number in an unbroken prefix is the missing volume.
            if self._has_later_volume(number):
                raise MissingVolumeError(self.name, number - first_number)

        sizes: list[int] = []
        offsets: list[int] = []
        logical = 0
        for path in paths:
            size = path.stat().st_size
            offsets.append(logical)
            sizes.append(size)
            logical += size

        full_sizes = sizes[:-1]
        if full_sizes:
            expected_size = max(full_sizes)
            for index, size in enumerate(full_sizes):
                if size != expected_size:
                    raise VolumeShortReadError(
                        str(paths[index]),
                        index,
                        expected_size,
                        size,
                        offsets[index] + expected_size,
                    )
        self._volume_paths = paths
        self._volume_sizes = sizes
        self._volume_offsets = offsets
        self._files = [None] * len(paths)
        self._total_size = logical

    def _glob_volumes(self) -> list[pathlib.Path]:
        """Return on-disk volumes matching the base name, sorted and gap-checked."""
        base = pathlib.Path(self.name)
        candidates = sorted(base.parent.glob(base.name + ".*"))
        numbered: list[tuple[int, pathlib.Path]] = []
        base16 = self._hex
        for candidate in candidates:
            suffix = candidate.suffix[1:]
            if not suffix or not suffix.isalnum():
                continue
            try:
                number = int(suffix, 16 if base16 else 10)
            except ValueError:
                continue
            numbered.append((number, candidate))
        if not numbered:
            return []
        for index, (number, _path) in enumerate(numbered):
            if number != self._ext_start + index:
                raise MissingVolumeError(self.name, index)
        return [path for _number, path in numbered]

    def _has_later_volume(self, first_missing_number: int) -> bool:
        parent = pathlib.Path(self.name).parent
        stem = pathlib.Path(self.name).name
        for candidate in parent.glob(stem + ".*"):
            suffix = candidate.suffix[1:]
            if len(suffix) != self._ext_digits or not suffix.isalnum():
                continue
            try:
                candidate_number = int(suffix, 16 if self._hex else 10)
            except ValueError:
                continue
            if candidate_number >= first_missing_number:
                return True
        return False

    @classmethod
    def from_multivolume(cls, mvf: "object") -> "MultiVolumeReader":
        """Wrap a :class:`multivolumefile.MultiVolume`-like object.

        The original object is left open and unchanged; callers keep owning
        its lifetime.  This lets code that already holds a multivolumefile
        handle get the stricter validation without re-deriving the base path.
        """
        digits = getattr(mvf, "_digits", 4)
        start = getattr(mvf, "_start", 1)
        hex_suffix = getattr(mvf, "_hex", False)
        return cls(getattr(mvf, "name"), ext_digits=digits, ext_start=start, hex=hex_suffix)

    # -- properties --------------------------------------------------------

    @property
    def total_size(self) -> int:
        """Total logical size across every volume, in bytes."""
        return self._total_size

    @property
    def volume_count(self) -> int:
        """Number of volume files that make up the archive."""
        return len(self._volume_paths)

    def position_info(self) -> VolumePosition:
        """Return the current volume index, in-volume offset and logical offset."""
        index = self._locate_index(self._position)
        if index >= len(self._volume_paths):
            index = len(self._volume_paths) - 1
        volume_offset = self._position - self._volume_offsets[index]
        return VolumePosition(index, volume_offset, self._position)

    def stat(self) -> _StatResult:
        """Return stat-like metadata for the logical stream."""
        return _StatResult(self._volume_paths[0].stat(), self._total_size)

    # -- internal helpers --------------------------------------------------

    def _locate_index(self, position: int) -> int:
        return max(0, bisect_right(self._volume_offsets, position) - 1)

    def _open_volume(self, index: int) -> io.BufferedReader:
        file = self._files[index]
        if file is None:
            file = open(self._volume_paths[index], "rb")
            self._files[index] = file
        return file

    def _sync_volume(self, index: int, volume_offset: int) -> io.BufferedReader:
        file = self._open_volume(index)
        if file.tell() != volume_offset:
            file.seek(volume_offset, io.SEEK_SET)
        return file

    # -- RawIOBase interface ----------------------------------------------

    def readable(self) -> bool:
        return not self._closed

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return not self._closed

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        raise RuntimeError("fileno() is not supported for a multi-volume reader")

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if self._closed:
            raise ValueError("I/O operation on closed file.")
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._position + offset
        elif whence == io.SEEK_END:
            target = self._total_size + offset
        else:
            raise ValueError(f"invalid whence ({whence}, should be 0, 1 or 2)")
        if target < 0:
            raise ValueError("negative seek position")
        self._position = target
        return target

    def readinto(self, b) -> int:
        data = self.read(len(b))
        b[: len(data)] = data
        return len(data)

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed file.")
        if size is None or size < 0:
            return self.readall()
        if size == 0 or self._position >= self._total_size:
            # Genuine end of the logical archive: same contract as a plain file.
            return b""
        remaining = min(size, self._total_size - self._position)
        parts: list[bytes] = []
        while remaining > 0:
            index = self._locate_index(self._position)
            if index >= len(self._volume_paths):
                break
            volume_start = self._volume_offsets[index]
            volume_offset = self._position - volume_start
            file = self._sync_volume(index, volume_offset)
            chunk_size = min(remaining, _READ_CHUNK)
            chunk = file.read(chunk_size)
            if not chunk:
                if index < len(self._volume_paths) - 1:
                    # A full volume never ends early: this means the file
                    # shrank after the up-front layout validation.
                    raise VolumeShortReadError(
                        str(self._volume_paths[index]),
                        index,
                        self._volume_sizes[index],
                        file.seek(0, io.SEEK_END),
                        self._volume_offsets[index] + self._volume_sizes[index],
                    )
                break
            parts.append(chunk)
            self._position += len(chunk)
            remaining -= len(chunk)
        return b"".join(parts)

    def readall(self) -> bytes:
        parts: list[bytes] = []
        while True:
            chunk = self.read(_READ_CHUNK)
            if not chunk:
                break
            parts.append(chunk)
        return b"".join(parts)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for file in self._files:
            if file is not None:
                file.close()
        self._files = []

    @property
    def closed(self) -> bool:
        return self._closed

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()
