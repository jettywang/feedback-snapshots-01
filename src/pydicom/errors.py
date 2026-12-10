# Copyright 2008-2018 pydicom authors. See LICENSE file for details.
"""Module for pydicom exception classes"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from pydicom.dataset import Dataset
    from pydicom.sequence import Sequence


class InvalidDicomError(Exception):
    """Exception that is raised when the the file does not appear to be DICOM.

    Usually raised when the "DICM" prefix is not present at position 128 in
    the file.

    To force reading the file (because maybe it is a DICOM file without
    a header), use ``dcmread(..., force=True)``.
    """

    def __init__(self, *args: Any) -> None:
        if not args:
            args = ("The specified file is not a valid DICOM file.",)
        Exception.__init__(self, *args)


class BytesLengthException(Exception):
    """Exception that is raised for an unexpected number of bytes."""

    pass


class TruncatedDatasetError(EOFError):
    """An :class:`EOFError` raised when reading reaches the end of file before
    a dataset or sequence item is complete.

    It optionally carries the partially read objects so the caller can retain
    the data that was successfully read before the truncation.
    """

    def __init__(
        self,
        *args: Any,
        partial_dataset: "Dataset | None" = None,
        partial_sequence: "Sequence | None" = None,
    ) -> None:
        super().__init__(*args)
        self.partial_dataset = partial_dataset
        self.partial_sequence = partial_sequence

