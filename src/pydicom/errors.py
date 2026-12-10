# Copyright 2008-2018 pydicom authors. See LICENSE file for details.
"""Module for pydicom exception classes"""

from typing import Any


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


class RLESegmentDecodeError(ValueError):
    """An RLE Lossless frame segment does not contain enough decoded bytes.

    Raised when a segment of an RLE encoded frame decodes to fewer bytes than
    required by the image pixel module dimensions. The failure is attributed to
    the owning frame and the position of the segment in the RLE header so that
    callers can report the exact truncated fragment without receiving a
    partially decoded frame.

    .. versionadded:: 3.1

    Attributes
    ----------
    frame_index : int | None
        The zero-based index of the frame containing the incomplete segment,
        or ``None`` if the frame context was not supplied to the decoder.
    segment_index : int | None
        The zero-based position of the segment in the frame's RLE header
        offset table.
    expected_length : int | None
        The number of decoded bytes expected for the segment's sample plane.
    actual_length : int | None
        The number of bytes actually decoded from the segment.
    """

    def __init__(
        self,
        *args: Any,
        frame_index: int | None = None,
        segment_index: int | None = None,
        expected_length: int | None = None,
        actual_length: int | None = None,
    ) -> None:
        super().__init__(*args)
        self.frame_index = frame_index
        self.segment_index = segment_index
        self.expected_length = expected_length
        self.actual_length = actual_length


def rle_segment_length_message(
    actual_length: int,
    expected_length: int,
    segment_index: int,
    frame_index: int | None = None,
) -> str:
    """Return the canonical RLE segment length mismatch message.

    The leading part of the message keeps the historical wording so existing
    ``ValueError`` matching continues to work, while the trailing
    ``frame_index``/``segment_index`` fields give the exact location of the
    incomplete segment.
    """
    frame = "?" if frame_index is None else frame_index
    return (
        "The amount of decoded RLE segment data doesn't match the expected "
        f"amount ({actual_length} vs. {expected_length} bytes) "
        f"[frame_index={frame}, segment_index={segment_index}]"
    )
