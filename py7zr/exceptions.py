#
# p7zr library
#
# Copyright (c) 2019 Hiroshi Miura <miurahr@linux.com>
# Copyright (c) 2004-2015 by Joachim Bauch, mail@joachim-bauch.de
# 7-Zip Copyright (C) 1999-2010 Igor Pavlov
# LZMA SDK Copyright (C) 1999-2010 Igor Pavlov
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
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
#


from __future__ import annotations

from typing import Any


class ArchiveError(Exception):
    """Base class for exceptions."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


class Bad7zFile(ArchiveError):
    """Raised when a file is not a valid 7z archive or its headers are malformed."""


class CrcError(ArchiveError):
    """Exception raised for CRC error when decompression.

    Attributes:
      expected -- expected CRC bytes
      actual -- actual CRC data
      filename -- filename that has CRC error
    """

    def __init__(self, expected: Any, actual: Any, filename: Any) -> None:
        super().__init__(expected, actual, filename)
        self.expected = expected
        self.actual = actual
        self.filename = filename


class UnsupportedCompressionMethodError(ArchiveError):
    """Exception raised for unsupported compression parameter given.

    Attributes:
      data -- unknown property data
      message -- explanation of error
    """

    def __init__(self, data: Any, message: Any) -> None:
        super().__init__(data, message)
        self.data = data
        self.message = message


class DecompressionError(ArchiveError):
    """Raised when extraction fails, for example when a directory cannot be created."""


class MissingVolumeError(Bad7zFile):
    """Raised when a numbered volume of a split (multi-volume) 7z archive is absent.

    Attributes:
      path -- base path of the split archive, without the numbered suffix
      volume_index -- zero-based index of the first volume that could not be found
    """

    def __init__(self, path: Any, volume_index: int) -> None:
        self.path = path
        self.volume_index = volume_index
        super().__init__(f"Missing volume {volume_index + 1} of split archive: {path}")


class VolumeShortReadError(Bad7zFile):
    """Raised when a non-final volume ends before its declared size.

    This distinguishes a truncated volume inside the archive from a normal
    end-of-archive condition: the last volume is allowed to be shorter, every
    other volume must hold exactly the split size.

    Attributes:
      path -- path of the truncated volume file
      volume_index -- zero-based index of the truncated volume
      expected_size -- size the volume should have, derived from the full volumes
      actual_size -- size the volume actually has on disk
      logical_offset -- logical archive offset where the volume was expected to end
    """

    def __init__(
        self,
        path: Any,
        volume_index: int,
        expected_size: int,
        actual_size: int,
        logical_offset: int,
    ) -> None:
        self.path = path
        self.volume_index = volume_index
        self.expected_size = expected_size
        self.actual_size = actual_size
        self.logical_offset = logical_offset
        super().__init__(
            f"Volume {volume_index + 1} ({path}) is truncated: "
            f"expected {expected_size} bytes, got {actual_size} bytes"
        )


class InternalError(ArchiveError):
    """Raised on an unexpected internal state; indicates a bug in py7zr."""


class PasswordRequired(Exception):
    """Raised when reading or writing an encrypted archive without a password."""


class DecompressionBombError(ArchiveError):
    """Exception raised when decompressed size exceeds the configured limit."""

    pass


class AbsolutePathError(Exception):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
