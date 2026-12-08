"""Two aligned budgets for a segmented MessagePack telemetry archive.

The archive is a concatenation of MessagePack records (one unpacked object per
record).  Two boundaries must stay explicit and must not be conflated:

* :attr:`ArchiveLimits.max_input_bytes` -- the *input buffer budget*.  It caps
  how many inbound bytes the unpacker is allowed to hold while reassembling a
  value that has not completed yet (the memory the receiver actually occupies
  because segments arrive in short reads).
* :attr:`ArchiveLimits.max_value_bytes` -- the *per-value agreement*.  It is
  the largest single binary/string/extension payload the archive convention
  permits in one record.  A declared length above this is rejected at the
  header, before the body is accumulated.

The two numbers are aligned by the invariant ``max_value_bytes <=
max_input_bytes``: a value the agreement allows must be representable inside
the input buffer budget.  The legal large sample is deliberately smaller than
both limits so a complete large value is still received normally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MiB = 1024 * 1024

#: The one legal large binary field used by the acceptance corpus (8 MiB).
LEGAL_LARGE_BYTES = 8 * MiB

#: Convention: no single bin/str/ext payload may exceed 16 MiB.
DEFAULT_MAX_VALUE_BYTES = 16 * MiB

#: Receiver input-buffer budget and the "legal stream extra memory" gate
#: (20 MiB) from the task acceptance.
DEFAULT_MAX_INPUT_BYTES = 20 * MiB

#: Element-count cap for arrays/maps (our records have a handful of entries).
DEFAULT_MAX_CONTAINER_ITEMS = 1_000_000

#: Simulated segment size for short-read delivery.
DEFAULT_CHUNK_SIZE = 4096

#: Initial unpacker buffer / read size.  A small starting capacity keeps the
#: geometric growth slack tight around the legal 8 MiB value.
DEFAULT_READ_SIZE = 64 * 1024


class ArchiveBudgetError(ValueError):
    """Base class for explicit archive budget / framing failures."""

    #: Short machine-readable kind, used in evidence tables.
    kind = "archive_budget"


class RecordValueTooLarge(ArchiveBudgetError):
    """A record declares a single value longer than the agreed limit."""

    kind = "record_value_too_large"

    def __init__(
        self,
        *,
        field: str,
        declared: int,
        limit: int,
        offset: int | None = None,
        records_delivered: int = 0,
    ) -> None:
        self.field = field
        self.declared = declared
        self.limit = limit
        self.offset = offset
        self.records_delivered = records_delivered
        super().__init__(
            f"declared {field} length {declared} bytes exceeds agreed max "
            f"{limit} bytes at stream offset {offset}; "
            f"{records_delivered} earlier record(s) already delivered"
        )


class InputBufferBudgetExceeded(ArchiveBudgetError):
    """The unpacker's held input buffer would exceed the input budget."""

    kind = "input_buffer_full"

    def __init__(
        self,
        *,
        limit: int,
        records_delivered: int = 0,
        cause: BaseException | None = None,
    ) -> None:
        self.limit = limit
        self.records_delivered = records_delivered
        self.cause = cause
        super().__init__(
            f"input buffer would exceed {limit} bytes; "
            f"{records_delivered} earlier record(s) already delivered"
        )


class ArchiveTruncated(ArchiveBudgetError):
    """The stream ended while a declared value was still incomplete."""

    kind = "archive_truncated"

    def __init__(
        self,
        *,
        pending_bytes: int,
        records_delivered: int,
        declared_length: int | None = None,
    ) -> None:
        self.pending_bytes = pending_bytes
        self.records_delivered = records_delivered
        self.declared_length = declared_length
        super().__init__(
            f"archive truncated with {pending_bytes} unparsed byte(s) and no "
            f"EOF-completed value (declared={declared_length}); "
            f"{records_delivered} record(s) delivered before truncation"
        )


class ArchiveFormatRejected(ArchiveBudgetError):
    """The byte stream violates MessagePack framing."""

    kind = "archive_format_error"


@dataclass(frozen=True)
class ArchiveLimits:
    """The two aligned budgets plus delivery tuning."""

    max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    max_container_items: int = DEFAULT_MAX_CONTAINER_ITEMS
    chunk_size: int = DEFAULT_CHUNK_SIZE
    read_size: int = DEFAULT_READ_SIZE

    def __post_init__(self) -> None:
        if self.max_value_bytes <= 0 or self.max_input_bytes <= 0:
            raise ValueError("budget sizes must be positive")
        if self.max_value_bytes > self.max_input_bytes:
            raise ValueError(
                "alignment invariant violated: max_value_bytes "
                f"({self.max_value_bytes}) must be <= max_input_bytes "
                f"({self.max_input_bytes})"
            )
        if self.read_size > self.max_input_bytes:
            raise ValueError("read_size must be <= max_input_bytes")
        if self.chunk_size <= 0:
            raise ValueError("chunk_size must be positive")

    @classmethod
    def default(cls) -> "ArchiveLimits":
        return cls()


_LEN_LIMIT_RE = re.compile(
    r"(?P<declared>\d+) exceeds max_(?P<field>bin|str|raw|ext|array|map)_len\((?P<limit>\d+)\)"
)

#: Map msgpack's internal length-limit option names to archive field names.
_FIELD_ALIASES = {
    "raw": "str",
    "str": "str",
    "bin": "bin",
    "ext": "ext",
    "array": "array_count",
    "map": "map_count",
}


def classify_unpack_error(exc: BaseException, *, records_delivered: int) -> ArchiveBudgetError | None:
    """Translate a msgpack unpack failure into the archive error hierarchy.

    Returns ``None`` when the error is not a budget/framing condition handled
    here (the caller should let it propagate).
    """
    from msgpack import BufferFull, FormatError

    if isinstance(exc, BufferFull):
        return InputBufferBudgetExceeded(
            limit=DEFAULT_MAX_INPUT_BYTES,
            records_delivered=records_delivered,
            cause=exc,
        )
    if isinstance(exc, FormatError):
        return ArchiveFormatRejected(str(exc))
    if isinstance(exc, ValueError):
        match = _LEN_LIMIT_RE.search(str(exc))
        if match:
            field = _FIELD_ALIASES.get(match.group("field"), match.group("field"))
            return RecordValueTooLarge(
                field=field,
                declared=int(match.group("declared")),
                limit=int(match.group("limit")),
                records_delivered=records_delivered,
            )
    return None


def select_backend(name: str):
    """Return the msgpack module implementing the requested backend.

    ``"c"`` forces the compiled extension (and fails loudly if unavailable);
    ``"py"`` forces the pure-Python fallback; ``"auto"`` uses msgpack's
    default selection.
    """
    import msgpack

    if name == "py":
        from msgpack import fallback

        return fallback, "fallback"
    if name == "c":
        # Use the compiled extension module directly so an explicit "c" cell
        # still exercises the C implementation when MSGPACK_PUREPYTHON makes
        # the package-level default select the fallback.
        from msgpack import _cmsgpack

        if not hasattr(_cmsgpack, "Unpacker"):
            raise RuntimeError("C msgpack backend (_cmsgpack) is unavailable")
        return _cmsgpack, "cmsgpack"
    if name == "auto":
        import msgpack

        backend = (
            "cmsgpack" if msgpack.Unpacker.__module__ == "msgpack._cmsgpack" else "fallback"
        )
        return msgpack, backend
    raise ValueError(f"unknown backend: {name!r} (want 'c', 'py' or 'auto')")


def pending_input_bytes(unpacker, backend: str) -> int:
    """Count bytes still held but not yet parsed by *unpacker*.

    This is the receiver's view of "input memory currently occupied" at a
    boundary / after an incomplete unpack.  Both backends keep the live
    unconsumed suffix in a private buffer; we read the same accounting the
    unpacker itself maintains.
    """
    if backend == "cmsgpack":
        head = getattr(unpacker, "buf_head", 0)
        tail = getattr(unpacker, "buf_tail", 0)
        return max(0, tail - head)
    buffer = getattr(unpacker, "_buffer", None)
    if buffer is None:
        return 0
    checkpoint = getattr(unpacker, "_buf_checkpoint", 0)
    return max(0, len(buffer) - checkpoint)
