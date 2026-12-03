"""Managed reads that pin one device collection to a stable, re-readable record.

The device collection worker reuses a single memory block for every acquisition.
Reading straight from that reusable material through a ``memoryview`` or a stream
lets a later collection overwrite the bytes that an earlier batch approval,
dynamic parse or audit was based on. This module adds an *optional* managed entry
on top of the existing ``bytes``, ``memoryview`` and normal stream entries:

* :class:`ManagedReader.capture` reads one collection through the source's own
  read path, records every read call and retains an owned, immutable copy of the
  consumed material (the snapshot).
* A completed capture hands back a :class:`CapturedRecord` bound to that one
  snapshot. Batch checking, dynamic cstruct parsing and audit output all refer to
  the same completed input, and :meth:`CapturedRecord.reread` re-parses the
  frozen snapshot repeatedly without touching the collector again.
* If the collection ends early (a read raises or cstruct reaches EOF), the
  managed entry returns a :class:`CapturedRecord` with
  :attr:`CapturedRecord.status` set to :attr:`CaptureStatus.INCOMPLETE` instead
  of delivering a complete record. The managed layer never seeks or drains the
  underlying sequential stream, so ordinary stream reads continue at their own
  position.

The existing ``Type.read`` / ``Type.reads`` / ``cstruct.read`` entries keep
working as the original "read once" path.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from io import BytesIO
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from dissect.cstruct.dump import dumpstruct
from dissect.cstruct.exception import Error as CStructError
from dissect.cstruct.types.structure import Structure, asdict
from dissect.cstruct.util import normalize_endianness

if TYPE_CHECKING:
    from typing import BinaryIO

    from dissect.cstruct.cstruct import AllowedEndianness, Endianness, cstruct

T = TypeVar("T", bound=Structure)

_LABEL_FIELDS = ("batch_id", "batch", "batch_number")


class CaptureStatus(str, Enum):
    """Outcome of a managed collection capture."""

    COMPLETE = "complete"
    """The full record was read and decoded from the pinned material."""

    INCOMPLETE = "incomplete"
    """The collection ended early; no complete record was delivered."""


class CapturePhase(str, Enum):
    """Stage at which an incomplete capture stopped."""

    READ = "read"
    """The source read path raised, for example an injected read interruption."""

    PARSE = "parse"
    """cstruct decoding failed, typically a short read / EOF or invalid data."""


class CaptureIncompleteError(CStructError):
    """Raised when an incomplete :class:`CapturedRecord` is used as a complete record."""

    def __init__(self, record: CapturedRecord[Any]) -> None:
        self.record = record
        detail = f"{type(record.error).__name__}: {record.error}" if record.error is not None else str(record.phase)
        super().__init__(
            f"Collection capture is incomplete (status={record.status.value}, phase={record.phase}): {detail}"
        )


# Backwards-compatible short name for the incomplete-capture exception.
CaptureIncomplete = CaptureIncompleteError


@dataclass(frozen=True)
class ReadEvent:
    """One read call observed on a managed capture's read path."""

    sequence: int
    """1-based index of the read call."""

    requested: int | None
    """Number of bytes requested from the source; ``None`` for a bare ``read()``."""

    returned: int
    """Number of bytes the source returned."""

    position: int | None
    """Stream position immediately before the call, when it could be determined."""

    path: str = "stream.read"
    """Label of the read path that was invoked."""

    raised: str | None = None
    """Exception type name when the read call raised instead of returning data."""


class _CaptureReadStream:
    """Stream wrapper that records read calls and accumulates the consumed bytes."""

    __slots__ = ("_raw", "_events", "_path", "_chunks", "_bytes_read", "_sequence", "read_raised")

    def __init__(self, raw: BinaryIO, events: list[ReadEvent], path: str) -> None:
        self._raw = raw
        self._events = events
        self._path = path
        self._chunks: list[bytes] = []
        self._bytes_read = 0
        self._sequence = 0
        self.read_raised = False

    @property
    def bytes_read(self) -> int:
        """Total number of bytes successfully returned by read calls."""
        return self._bytes_read

    @property
    def snapshot(self) -> bytes:
        """Concatenation of every chunk consumed through this wrapper, in call order."""
        return b"".join(self._chunks)

    def read(self, size: int = -1) -> bytes:
        self._sequence += 1
        requested = None if size is None or size < 0 else int(size)
        position = self._position_before()
        try:
            data = self._raw.read(-1 if requested is None else requested)
        except Exception as exc:
            self.read_raised = True
            self._events.append(ReadEvent(self._sequence, requested, 0, position, self._path, type(exc).__name__))
            raise

        if data is None:
            data = b""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Read path returned unsupported type {type(data).__name__}")

        chunk = bytes(data)
        self._chunks.append(chunk)
        self._bytes_read += len(chunk)
        self._events.append(ReadEvent(self._sequence, requested, len(chunk), position, self._path))
        return chunk

    def tell(self) -> int:
        return self._raw.tell()

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._raw.seek(offset, whence)

    def seekable(self) -> bool:
        seekable = getattr(self._raw, "seekable", None)
        return bool(seekable()) if callable(seekable) else False

    def close(self) -> None:
        close = getattr(self._raw, "close", None)
        if callable(close):
            close()

    def _position_before(self) -> int | None:
        try:
            return self._raw.tell()
        except Exception:
            return None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


@dataclass
class CapturedRecord(Generic[T]):
    """One delivered collection, bound to the exact material consumed for it.

    A complete record owns an immutable :attr:`snapshot` and the structure parsed
    from the managed read path. All later reads go through :meth:`reread` on the
    snapshot, so reusing the worker buffer or continuing the source stream cannot
    change what the delivered record means.
    """

    status: CaptureStatus
    """Whether the collection completed."""

    record_type: type[T]
    """The cstruct structure type used to decode the record."""

    snapshot: bytes | None
    """Owned frozen copy of the record material; ``None`` when nothing was read."""

    structure: T | None
    """The structure decoded during capture, or ``None`` for incomplete captures."""

    capture_version: Any
    """Deterministic collection version assigned to this capture."""

    source_kind: str
    """Kind of source the capture started from (``bytes``/``memoryview``/.../``stream``)."""

    events: tuple[ReadEvent, ...]
    """Read-path events observed while decoding the capture."""

    bytes_read: int
    """Number of material bytes consumed through the managed read path."""

    endian: Endianness | None
    """Resolved endianness used for decoding."""

    batch_field: str | None
    """Name of the batch-number field on the record type."""

    version_field: str | None
    """Name of the embedded deterministic record-version field."""

    phase: CapturePhase | None = None
    """Stage at which an incomplete capture stopped."""

    error: BaseException | None = None
    """Original exception that made the capture incomplete, if any."""

    @property
    def complete(self) -> bool:
        """``True`` when a full record was captured and decoded."""
        return self.status is CaptureStatus.COMPLETE and self.structure is not None

    @property
    def incomplete(self) -> bool:
        """``True`` when the collection ended early and no record was delivered."""
        return not self.complete

    @property
    def digest(self) -> str | None:
        """SHA-256 hex digest of the frozen snapshot, the semantic identity of the input."""
        return hashlib.sha256(self.snapshot).hexdigest() if self.snapshot is not None else None

    @property
    def read_path(self) -> tuple[ReadEvent, ...]:
        """The recorded read calls made through the managed entry."""
        return self.events

    @property
    def batch_id(self) -> Any:
        """Batch number value from the captured structure (same input as parsing/audit)."""
        return self._field_value(self.batch_field)

    @property
    def record_version(self) -> Any:
        """Deterministic record version embedded in the captured bytes."""
        return self._field_value(self.version_field)

    def _field_value(self, name: str | None) -> Any:
        if name is None or self.structure is None:
            return None
        return getattr(self.structure, name, None)

    def reread(self, *, endian: AllowedEndianness | None = None) -> T:
        """Re-parse the frozen snapshot into a fresh structure.

        Every call decodes :attr:`snapshot` anew, so the result is stable even
        after the collector reuses its memory or the source stream moves on.
        """
        if not self.complete:
            raise CaptureIncompleteError(self)
        resolved = normalize_endianness(endian) if endian is not None else self.endian
        return self.record_type.reads(self.snapshot, endian=resolved)  # type: ignore[arg-type]

    parse = reread

    def as_dict(self, *, endian: AllowedEndianness | None = None) -> dict[str, Any]:
        """Return the field values of a fresh re-parse of the same snapshot."""
        return asdict(self.reread(endian=endian))

    def audit(
        self,
        *,
        output: str = "dict",
        color: bool = False,
        endian: AllowedEndianness | None = None,
    ) -> Any:
        """Render the cstruct audit layout from a re-parse of the same snapshot.

        The dump's hex bytes are explicitly the frozen :attr:`snapshot`, so the
        audit output references exactly the completed input used for the batch
        check and body parsing.
        """
        if not self.complete:
            raise CaptureIncompleteError(self)
        parsed = self.reread(endian=endian)
        return dumpstruct(parsed, data=self.snapshot, output=output, color=color)  # type: ignore[arg-type]

    def audit_dict(self, *, endian: AllowedEndianness | None = None) -> dict[str, Any]:
        """Return the structured audit tree (``dumpstruct(output="dict")``)."""
        return self.audit(output="dict", endian=endian)

    def audit_text(self, *, color: bool = False, endian: AllowedEndianness | None = None) -> str:
        """Return the human-readable audit report (hex dump plus field layout)."""
        return self.audit(output="string", color=color, endian=endian)

    def open_stream(self) -> BytesIO:
        """Open a fresh sequential stream over the frozen snapshot."""
        if self.snapshot is None:
            raise CaptureIncompleteError(self)
        return BytesIO(self.snapshot)

    def check_batch(self, expected: Any, *, field: str | None = None) -> bool:
        """Check the batch number against ``expected`` using a fresh parse of the snapshot.

        Byte/char-array batch fields are compared after stripping NUL padding and
        surrounding whitespace.
        """
        if not self.complete:
            return False
        if field is not None:
            name = field
        elif self.batch_field is not None:
            name = self.batch_field
        else:
            name = next(
                (candidate for candidate in _LABEL_FIELDS if hasattr(self.structure, candidate)),
                None,
            )
        if name is None:
            return False
        actual = getattr(self.reread(), name)
        return _normalize_label(actual) == _normalize_label(expected)

    def raise_for_status(self) -> CapturedRecord[T]:
        """Return the record when complete; raise :class:`CaptureIncompleteError` otherwise."""
        if not self.complete:
            raise CaptureIncompleteError(self)
        return self

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable evidence summary of the delivery."""
        return {
            "status": self.status.value,
            "complete": self.complete,
            "record_type": self.record_type.__name__,
            "capture_version": self.capture_version,
            "source_kind": self.source_kind,
            "bytes_read": self.bytes_read,
            "digest": self.digest,
            "batch_id": _label_text(self.batch_id),
            "record_version": self.record_version,
            "read_calls": len(self.events),
            "phase": self.phase.value if self.phase is not None else None,
            "error": f"{type(self.error).__name__}: {self.error}" if self.error is not None else None,
        }

    def __getattr__(self, name: str) -> Any:
        # Convenience: field access on a delivered record forwards to its structure.
        structure = self.__dict__.get("structure")
        if structure is not None and hasattr(structure, name):
            return getattr(structure, name)
        raise AttributeError(name)


class ManagedReader(Generic[T]):
    """Optional managed-read entry that pins one collection to one delivered record.

    Args:
        record_type: The cstruct structure class to decode. Either this or both
            ``cs`` and ``type_name`` must be provided.
        cs: The :class:`~dissect.cstruct.cstruct.cstruct` instance owning the type.
        type_name: Name of the structure type on ``cs``.
        batch_field: Field holding the batch number, used for batch checks/audit.
        version_field: Field holding the deterministic embedded record version.
        endian: Default endianness; defaults to the record type's cstruct endian.
    """

    def __init__(
        self,
        record_type: type[T] | cstruct | None = None,
        type_name: str | None = None,
        *,
        cs: cstruct | None = None,
        batch_field: str | None = "batch_id",
        version_field: str | None = "record_version",
        endian: AllowedEndianness | None = None,
    ) -> None:
        if record_type is not None and not isinstance(record_type, type):
            # Allow ManagedReader(cs, "DeviceRecord") as well as ManagedReader(cs.DeviceRecord).
            cs = record_type
            record_type = None
        if record_type is None:
            if cs is None or type_name is None:
                raise TypeError("ManagedReader requires a record type, or a cstruct instance plus type_name")
            record_type = cs.resolve(type_name)
        self.record_type = record_type
        self.cs = cs or getattr(record_type, "__cs__", None)
        self.batch_field = batch_field
        self.version_field = version_field
        self.endian = endian
        self._version_counter = 0

    def capture(
        self,
        source: Any,
        *,
        capture_version: Any = None,
        endian: AllowedEndianness | None = None,
        batch_field: str | None = None,
        version_field: str | None = None,
    ) -> CapturedRecord[T]:
        """Capture one collection from ``source`` and deliver a stable record.

        ``source`` may be ``bytes``, ``memoryview``, ``bytearray`` or any
        file-like object with ``read``. Bytes-like material is copied immediately
        so a reused worker buffer cannot alias the delivered record. Stream
        sources are read through a recording wrapper; the cstruct decode drives
        the same read calls the ordinary entry would make.

        Early termination is reported as a
        :class:`CapturedRecord` with :attr:`CapturedRecord.status`
        ``INCOMPLETE``; the original failure is available on
        :attr:`CapturedRecord.error`.
        """
        resolved_endian = self._resolve_endian(endian)
        batch_name = self.batch_field if batch_field is None else batch_field
        version_name = self.version_field if version_field is None else version_field
        source_kind, raw_stream = _prepare_source(source)

        if capture_version is None:
            self._version_counter += 1
            capture_version = self._version_counter

        events: list[ReadEvent] = []
        recorder = _CaptureReadStream(raw_stream, events, path=f"{source_kind}.read")

        structure: T | None = None
        phase: CapturePhase | None = None
        error: BaseException | None = None
        try:
            structure = self.record_type.read(recorder, endian=resolved_endian)  # type: ignore[arg-type]
        except Exception as exc:
            error = exc
            phase = CapturePhase.READ if recorder.read_raised else CapturePhase.PARSE

        return CapturedRecord(
            status=CaptureStatus.COMPLETE if error is None else CaptureStatus.INCOMPLETE,
            record_type=self.record_type,
            snapshot=recorder.snapshot or None,
            structure=structure if error is None else None,
            capture_version=capture_version,
            source_kind=source_kind,
            events=tuple(events),
            bytes_read=recorder.bytes_read,
            endian=resolved_endian,
            batch_field=batch_name,
            version_field=version_name,
            phase=phase,
            error=error,
        )

    def _resolve_endian(self, endian: AllowedEndianness | None) -> Endianness:
        if endian is not None:
            return normalize_endianness(endian)
        if self.endian is not None:
            return normalize_endianness(self.endian)
        return self.record_type.__cs__.endian


def capture_record(
    record_type: type[T],
    source: Any,
    *,
    capture_version: Any = None,
    endian: AllowedEndianness | None = None,
    batch_field: str | None = "batch_id",
    version_field: str | None = "record_version",
) -> CapturedRecord[T]:
    """Functional managed-read entry for a concrete cstruct structure type."""
    return ManagedReader(
        record_type,
        batch_field=batch_field,
        version_field=version_field,
    ).capture(
        source,
        capture_version=capture_version,
        endian=endian,
    )


def managed_read(
    cs: cstruct,
    type_name: str,
    source: Any,
    *,
    capture_version: Any = None,
    endian: AllowedEndianness | None = None,
    batch_field: str | None = "batch_id",
    version_field: str | None = "record_version",
) -> CapturedRecord[Any]:
    """Functional managed-read entry resolving ``type_name`` on a cstruct instance."""
    return ManagedReader(
        cs=cs,
        type_name=type_name,
        batch_field=batch_field,
        version_field=version_field,
    ).capture(
        source,
        capture_version=capture_version,
        endian=endian,
    )


def _prepare_source(source: Any) -> tuple[str, BinaryIO]:
    """Normalize a supported source to a stream and report its material kind."""
    if isinstance(source, bytes):
        return "bytes", BytesIO(source)
    if isinstance(source, memoryview):
        # Copy immediately: the view may alias the worker's reusable memory block.
        return "memoryview", BytesIO(bytes(source))
    if isinstance(source, bytearray):
        return "bytearray", BytesIO(bytes(source))
    if hasattr(source, "read"):
        return "stream", source
    raise TypeError("Managed capture expects bytes, memoryview, bytearray or a file-like stream with read()")


def _normalize_label(value: Any) -> str:
    """Normalize a batch/label value (bytes-like or str) for comparison."""
    if isinstance(value, str):
        return value.strip("\x00").strip()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).rstrip(b"\x00").decode("utf-8", errors="replace").strip()
    return str(value)


def _label_text(value: Any) -> str | None:
    """Return a JSON-safe text rendering of a label field, or ``None``."""
    if value is None:
        return None
    return _normalize_label(value)
