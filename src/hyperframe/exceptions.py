"""
Exceptions that can be thrown by hyperframe.
"""
from __future__ import annotations


class HyperframeError(Exception):
    """
    The base class for all exceptions for the hyperframe module.

    .. versionadded:: 6.0.0
    """


class UnknownFrameError(HyperframeError):
    """
    A frame of unknown type was received.

    .. versionchanged:: 6.0.0
        Changed base class from `ValueError` to :class:`HyperframeError`
    """

    def __init__(self, frame_type: int, length: int) -> None:
        #: The type byte of the unknown frame that was received.
        self.frame_type = frame_type

        #: The length of the data portion of the unknown frame.
        self.length = length

    def __str__(self) -> str:
        return (
            f"UnknownFrameError: Unknown frame type 0x{self.frame_type:X} received, length {self.length} bytes"
        )


class InvalidPaddingError(HyperframeError):
    """
    A frame with invalid padding was received.

    .. versionchanged:: 6.0.0
        Changed base class from `ValueError` to :class:`HyperframeError`
    """


class InvalidFrameError(HyperframeError):
    """
    Parsing a frame failed because the data was not laid out appropriately.

    .. versionadded:: 3.0.2

    .. versionchanged:: 6.0.0
        Changed base class from `ValueError` to :class:`HyperframeError`
    """


class InvalidDataError(HyperframeError):
    """
    Content or data of a frame was is invalid or violates the specification.

    .. versionadded:: 6.0.0
    """


class RecordingError(HyperframeError):
    """
    A recorded frame stream or its outer session envelope could not be
    traversed safely.

    .. versionadded:: 6.2.0
    """


class TruncatedFrameError(RecordingError):
    """
    A frame is shorter than the length declared in its nine-byte header.

    The exception carries the exact failure boundary (the frame start offset,
    the declared body length and the number of bytes actually available) so
    that callers can stop at the boundary and resume from an independent
    outer session boundary instead of consuming following frames as body.

    .. versionadded:: 6.2.0
    """

    def __init__(  # noqa: PLR0913 - every field is part of the failure boundary
        self,
        *,
        stage: str,
        session_index: int,
        frame_index: int,
        offset: int,
        frame_type: int | None,
        declared_length: int | None,
        available: int,
        expected_end: int | None = None,
        session_length: int | None = None,
        file_offset: int | None = None,
    ) -> None:
        #: Which part of the frame was cut short: ``"header"`` or ``"body"``.
        self.stage = stage

        #: Zero-based index of the session containing the damaged frame.
        self.session_index = session_index

        #: Zero-based index of the damaged frame within its session.
        self.frame_index = frame_index

        #: Offset of the frame header start relative to the session payload.
        self.offset = offset

        #: Absolute offset of the frame header start in the recording file,
        #: when the outer container provides one.
        self.file_offset = file_offset

        #: The frame type byte from the header, or ``None`` when the header
        #: itself was truncated before the type byte was available.
        self.frame_type = frame_type

        #: The body length declared by the header, or ``None`` when the
        #: header was truncated.
        self.declared_length = declared_length

        #: Number of body (or header) bytes actually available at the
        #: failure boundary.
        self.available = available

        #: Offset at which the frame would end if its declared length were
        #: satisfied (``offset + 9 + declared_length``).
        self.expected_end = expected_end

        #: Total length of the enclosing session payload, when known.
        self.session_length = session_length

        if stage == "header":
            detail = (
                f"truncated frame header at session {session_index} "
                f"frame {frame_index} offset {offset}: expected 9 header bytes, "
                f"found {available}"
            )
        else:
            type_text = f"0x{frame_type:02X}" if frame_type is not None else "unknown"
            detail = (
                f"truncated frame body at session {session_index} frame {frame_index} "
                f"offset {offset} type {type_text}: header declares {declared_length} "
                f"body bytes but only {available} are available"
            )
            if expected_end is not None:
                detail += f"; declared frame end={expected_end}"
            if session_length is not None:
                detail += f"; session payload length={session_length}"

        super().__init__(f"TruncatedFrameError: {detail}")


class RecordingFormatError(RecordingError):
    """
    The outer recording container (magic or session envelope) is malformed.

    .. versionadded:: 6.2.0
    """

    def __init__(self, message: str, *, offset: int | None = None) -> None:
        #: Byte offset at which the malformed envelope was encountered.
        self.offset = offset
        detail = f"RecordingFormatError: {message}"
        if offset is not None:
            detail += f" (offset {offset})"
        super().__init__(detail)
