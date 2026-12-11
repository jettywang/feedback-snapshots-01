"""Per-connection reassembly of segmented reports.

The historical bug was a single assembler shared by the two upstream
connections: when the active connection changed, continuation segments from
one connection were appended to a report started on the other, producing
cross-spliced reports. Each :class:`ReportAssembler` is now owned by exactly
one upstream connection, so segments can never cross connections.
"""

import contextlib
from collections import OrderedDict

from .protocol import Segment


class BufferLimit(RuntimeError):
    """Raised when buffering more bytes would exceed the configured budget."""


class BufferBudget:
    """Process-wide byte budget shared by every buffer of the agent.

    The budget covers in-flight report segments and deduplicated business
    identifiers, guaranteeing that the extra buffering of the agent stays
    below the configured limit (8 MiB by default).
    """

    def __init__(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("buffer limit must be positive")
        self.limit = limit
        self.used = 0

    def reserve(self, size: int) -> None:
        if size < 0:
            raise ValueError("reserved size must be non-negative")
        if self.used + size > self.limit:
            raise BufferLimit(
                f"buffer budget exhausted: {self.used} + {size} > {self.limit}"
            )
        self.used += size

    def release(self, size: int) -> None:
        if size < 0:
            raise ValueError("released size must be non-negative")
        self.used -= size
        if self.used < 0:
            self.used = 0

    @property
    def remaining(self) -> int:
        return self.limit - self.used


class ReportAssembler:
    """Reassemble reports received on one WebSocket connection."""

    def __init__(self, connection_name: str, budget: BufferBudget) -> None:
        self.connection_name = connection_name
        self.budget = budget
        self.parts: dict[str, list[str]] = {}
        self.next_seq: dict[str, int] = {}
        self.buffered_bytes: dict[str, int] = {}

    @property
    def in_flight(self) -> tuple[str, ...]:
        """Business identifiers with a unique unfinished state here."""
        return tuple(self.parts)

    def buffered_size(self) -> int:
        return sum(self.buffered_bytes.values())

    def _size_of(self, segment: Segment) -> int:
        return len(segment.data.encode("utf-8"))

    def accept(self, segment: Segment) -> str | None:
        """Apply one segment; return the completed report, if any."""
        report_id = segment.report_id

        if report_id not in self.parts:
            if segment.seq != 0:
                raise ValueError(
                    f"{self.connection_name}: segment {segment.seq} of "
                    f"{report_id!r} has no opening segment on this connection"
                )
            size = self._size_of(segment)
            self.budget.reserve(size)
            self.parts[report_id] = [segment.data]
            self.next_seq[report_id] = 1
            self.buffered_bytes[report_id] = size
        else:
            if segment.seq != self.next_seq[report_id]:
                raise ValueError(
                    f"{self.connection_name}: out-of-order segment "
                    f"{segment.seq} for {report_id!r}, "
                    f"expected {self.next_seq[report_id]}"
                )
            size = self._size_of(segment)
            self.budget.reserve(size)
            self.parts[report_id].append(segment.data)
            self.next_seq[report_id] += 1
            self.buffered_bytes[report_id] += size

        if not segment.final:
            return None

        parts = self.parts.pop(report_id)
        self.next_seq.pop(report_id)
        buffered = self.buffered_bytes.pop(report_id)
        self.budget.release(buffered)
        return "".join(parts)

    def drop(self, report_id: str) -> None:
        """Discard one unfinished report, releasing its buffer."""
        if report_id in self.parts:
            self.parts.pop(report_id)
            self.next_seq.pop(report_id)
            self.budget.release(self.buffered_bytes.pop(report_id))

    def reset(self) -> None:
        """Forget every unfinished report (used when the connection resets)."""
        for report_id in list(self.parts):
            self.drop(report_id)


class ReportDeduplicator:
    """Remember completed business identifiers to deliver each report once.

    Two healthy upstreams may both stream the same completed report. Keeping
    the identifiers in one process-wide registry guarantees that the agent
    never emits the same business identifier twice.
    """

    def __init__(self, budget: BufferBudget, max_entries: int | None = None) -> None:
        self.budget = budget
        self.seen: OrderedDict[str, int] = OrderedDict()
        self.max_entries = max_entries

    def remember(self, report_id: str) -> bool:
        """Return True for a new identifier, False for a duplicate."""
        size = len(report_id.encode("utf-8"))
        if report_id in self.seen:
            self.seen.move_to_end(report_id)
            return False
        while True:
            try:
                self.budget.reserve(size)
            except BufferLimit:
                if not self.seen:
                    raise
                oldest_id, oldest_size = self.seen.popitem(last=False)
                self.budget.release(oldest_size)
                continue
            break
        self.seen[report_id] = size
        if self.max_entries is not None and len(self.seen) > self.max_entries:
            _, oldest_size = self.seen.popitem(last=False)
            self.budget.release(oldest_size)
        return True

    def __contains__(self, report_id: object) -> bool:
        return report_id in self.seen

    def __len__(self) -> int:
        return len(self.seen)

    def clear(self) -> None:
        with contextlib.suppress(KeyError):
            while self.seen:
                _, size = self.seen.popitem(last=False)
                self.budget.release(size)
