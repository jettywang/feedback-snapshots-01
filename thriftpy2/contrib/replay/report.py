"""Business reporting over an offline Thrift replay batch.

Classification is driven by two independent facts:

1. the wire scan (:mod:`thriftpy2.contrib.replay.wire`), which proves whether
   a capture contains a structurally complete message body and pinpoints any
   missing tail;
2. the exact set of service names still registered.

A name that merely looks like a live service can never make a truncated
capture healthy, and a complete call to a service that is no longer
registered is kept as a queryable retired historical record instead of being
dropped or merged into an error bucket.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional, Union

from .errors import MalformedMessageError, ReplayError, TruncatedMessageError
from .model import ParsedMessage, coerce_registry
from .wire import iter_stream, parse_message

__all__ = [
    "ReplayStatus",
    "ReplayRecord",
    "RetiredHistory",
    "ReplayReport",
    "classify_message",
    "classify_stream",
    "classify_chunks",
    "replay_batch",
]


class ReplayStatus(str, Enum):
    """Outcome of classifying one captured call.

    The string values are stable and can be compared directly with plain
    strings (``record.status == "truncated"``).
    """

    HEALTHY = "healthy"
    RETIRED = "retired"
    TRUNCATED = "truncated"
    MALFORMED = "malformed"

    # Readable aliases for callers that think in terms of completeness.
    ACTIVE = "healthy"
    COMPLETE = "healthy"
    DECOMMISSIONED = "retired"
    INCOMPLETE = "truncated"
    INVALID = "malformed"


@dataclass(frozen=True)
class ErrorLocation:
    """Structured failure boundary for a record that could not be decoded."""

    kind: str
    message: str
    offset: Optional[int] = None
    needed: Optional[int] = None
    available: Optional[int] = None
    what: Optional[str] = None
    message_index: Optional[int] = None
    message_start: Optional[int] = None
    frame_start: Optional[int] = None

    @classmethod
    def from_error(cls, error: ReplayError) -> "ErrorLocation":
        if isinstance(error, TruncatedMessageError):
            return cls(
                kind=ReplayStatus.TRUNCATED.value,
                message=str(error),
                offset=error.offset,
                needed=error.needed,
                available=error.available,
                what=error.what,
                message_index=error.message_index,
                message_start=error.message_start,
                frame_start=error.frame_start,
            )
        if isinstance(error, MalformedMessageError):
            return cls(
                kind=ReplayStatus.MALFORMED.value,
                message=str(error),
                offset=error.offset,
                what=getattr(error, "message", None),
                message_index=error.message_index,
                message_start=error.message_start,
                frame_start=error.frame_start,
            )
        return cls(kind="error", message=str(error))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "message": self.message,
            "offset": self.offset,
            "needed": self.needed,
            "available": self.available,
            "what": self.what,
            "message_index": self.message_index,
            "message_start": self.message_start,
            "frame_start": self.frame_start,
        }


@dataclass
class ReplayRecord:
    """One row of the business report.

    Healthy and retired rows preserve the original service, method, message
    type and sequence id verbatim, together with their byte span. Truncated
    and malformed rows carry the dedicated error and :class:`ErrorLocation`;
    when the message header decoded before the failure, the identity fields
    are populated from that header as well so the request can still be
    attributed.
    """

    status: ReplayStatus
    index: int
    service: Optional[str] = None
    method: Optional[str] = None
    name: Optional[str] = None
    seqid: Optional[int] = None
    message_type: Optional[int] = None
    start: Optional[int] = None
    end: Optional[int] = None
    error: Optional[ReplayError] = None
    location: Optional[ErrorLocation] = None

    @property
    def size(self) -> Optional[int]:
        if self.start is None or self.end is None:
            return None
        return self.end - self.start

    @property
    def complete(self) -> bool:
        return self.status in (ReplayStatus.HEALTHY, ReplayStatus.RETIRED)

    def identity(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "method": self.method,
            "name": self.name,
            "message_type": self.message_type,
            "seqid": self.seqid,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "index": self.index,
            "service": self.service,
            "method": self.method,
            "name": self.name,
            "seqid": self.seqid,
            "message_type": self.message_type,
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "error": self.location.to_dict() if self.location else None,
        }


class RetiredHistory:
    """Queryable store of complete calls aimed at decommissioned services.

    Every row is a structurally complete message, so the historical call can
    always be located by service, method and/or sequence id.
    """

    def __init__(self, records: Optional[Iterable[ReplayRecord]] = None):
        self._records: list[ReplayRecord] = list(records or ())

    def add(self, record: ReplayRecord) -> None:
        self._records.append(record)

    def all(self) -> list[ReplayRecord]:
        return list(self._records)

    # Descriptive alias used by the report vocabulary.
    def records(self) -> list[ReplayRecord]:
        return self.all()

    def find(
        self,
        *,
        service: Optional[str] = None,
        method: Optional[str] = None,
        seqid: Optional[int] = None,
    ) -> list[ReplayRecord]:
        """Return retired rows matching every provided identifier."""
        result = self._records
        if service is not None:
            result = [r for r in result if r.service == service]
        if method is not None:
            result = [r for r in result if r.method == method]
        if seqid is not None:
            result = [r for r in result if r.seqid == seqid]
        return list(result)

    def query(self, **kwargs: Any) -> list[ReplayRecord]:
        return self.find(**kwargs)

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self):
        return iter(self._records)

    def __contains__(self, record: ReplayRecord) -> bool:
        return record in self._records


@dataclass
class ReplayReport:
    """Aggregate classification result for one replay batch."""

    active_services: frozenset
    records: list[ReplayRecord] = field(default_factory=list)
    retired_history: RetiredHistory = field(default_factory=RetiredHistory)
    source: Optional[str] = None

    def add(self, record: ReplayRecord) -> ReplayRecord:
        self.records.append(record)
        if record.status is ReplayStatus.RETIRED:
            self.retired_history.add(record)
        return record

    @property
    def healthy(self) -> list[ReplayRecord]:
        return [r for r in self.records if r.status is ReplayStatus.HEALTHY]

    @property
    def retired(self) -> list[ReplayRecord]:
        return self.retired_history.all()

    @property
    def truncated(self) -> list[ReplayRecord]:
        return [r for r in self.records if r.status is ReplayStatus.TRUNCATED]

    @property
    def malformed(self) -> list[ReplayRecord]:
        return [r for r in self.records if r.status is ReplayStatus.MALFORMED]

    def counts(self) -> dict[ReplayStatus, int]:
        result = {status: 0 for status in ReplayStatus}
        for record in self.records:
            result[record.status] += 1
        return result

    def summary(self) -> dict[str, int]:
        return {status.value: self.counts()[status] for status in ReplayStatus}

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "active_services": sorted(self.active_services),
            "counts": self.summary(),
            "records": [record.to_dict() for record in self.records],
        }

    def render_text(self) -> str:
        active = ", ".join(sorted(self.active_services)) or "(none)"
        lines = [
            "Thrift replay report",
            f"  active services: {active}",
            f"  counts: {self.summary()}",
        ]
        for record in self.records:
            identity = f"{record.service or '-'}:{record.method or '-'}" f"#seq={record.seqid}"
            if record.complete:
                lines.append(
                    f"  [{record.status.value:>9}] #{record.index} "
                    f"{identity} bytes={record.size}"
                )
            else:
                loc = record.location
                at = f" byte {loc.offset}" if loc and loc.offset is not None else ""
                lines.append(
                    f"  [{record.status.value:>9}] #{record.index} "
                    f"{identity}{at} - {record.error}"
                )
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render_text()


def _record_from_message(message: ParsedMessage, index: int, registry: frozenset) -> ReplayRecord:
    # Structural completeness is established first. A prefix that happens to
    # hold a registered-looking service name can never rescue a missing body
    # because this function only receives fully scanned messages.
    if message.service is not None and message.service not in registry:
        status = ReplayStatus.RETIRED
    else:
        # A plain call carries no service token on the wire; without a
        # service identity it cannot be proven retired, so a complete body
        # counts as healthy.
        status = ReplayStatus.HEALTHY

    return ReplayRecord(
        status=status,
        index=index,
        service=message.service,
        method=message.method,
        name=message.name,
        seqid=message.seqid,
        message_type=message.message_type,
        start=message.start,
        end=message.end,
    )


def _record_from_error(error: ReplayError, index: int) -> ReplayRecord:
    if isinstance(error, TruncatedMessageError):
        status = ReplayStatus.TRUNCATED
    else:
        status = ReplayStatus.MALFORMED

    header = getattr(error, "header", None)
    offset = getattr(error, "offset", None)
    return ReplayRecord(
        status=status,
        index=index,
        service=getattr(header, "service", None),
        method=getattr(header, "method", None),
        name=getattr(header, "name", None),
        seqid=getattr(header, "seqid", None),
        message_type=getattr(header, "message_type", None),
        start=offset,
        end=offset,
        error=error,
        location=ErrorLocation.from_error(error),
    )


def classify_stream(
    data: bytes,
    active_services: Union[str, Iterable[str], None],
    *,
    framed: bool = False,
    strict_read: bool = True,
    chunk_size: Optional[int] = None,
    source: Optional[str] = None,
    engine: str = "wire",
) -> ReplayReport:
    """Classify every call in one captured stream and return a full report.

    ``active_services`` is the set of service names still registered.
    Membership is tested exactly: near-identical spellings never match, so a
    decommissioned ``order_legacy`` and a live ``order_legacy_v2`` stay
    distinct.

    Truncated or malformed captures never abort the batch: each becomes its
    own row with a dedicated error and an absolute byte location, while
    already-decoded header identity is preserved on that row.

    ``engine`` selects the parsing entry:

    * ``"wire"`` (default): the position-tracked, chunk-invariant scanner,
      which also honours ``chunk_size``;
    * ``"protocol"``: thriftpy2's own ``TBinaryProtocol.read_message_begin``
      and ``binary.skip`` entry, used to prove the report matches the real
      decoding path.
    """
    registry = coerce_registry(active_services)
    report = ReplayReport(active_services=registry, source=source)
    if engine == "wire":
        records = iter_stream(data, framed=framed, strict_read=strict_read, chunk_size=chunk_size)
    elif engine == "protocol":
        if chunk_size is not None:
            raise ValueError(
                "chunk_size is only supported by the 'wire' engine; the "
                "'protocol' engine reads through the library protocol"
            )
        from .protocol_entry import iter_stream_via_protocol

        records = iter_stream_via_protocol(data, framed=framed, strict_read=strict_read)
    else:
        raise ValueError(f"unknown replay engine: {engine!r}")

    for index, (message, error) in enumerate(records):
        if error is not None:
            report.add(_record_from_error(error, index))
        else:
            report.add(_record_from_message(message, index, registry))
    return report


def classify_message(
    data: bytes,
    active_services: Union[str, Iterable[str], None],
    *,
    framed: bool = False,
    strict_read: bool = True,
    chunk_size: Optional[int] = None,
) -> ReplayRecord:
    """Classify one standalone complete captured call.

    Truncated or malformed single messages surface as the dedicated
    :class:`~thriftpy2.contrib.replay.errors.ReplayError` so callers can react
    directly; use :func:`classify_stream` to collect failure rows in a batch.
    """
    message = parse_message(data, framed=framed, strict_read=strict_read, chunk_size=chunk_size)
    registry = coerce_registry(active_services)
    return _record_from_message(message, 0, registry)


def replay_batch(
    records: Iterable[bytes],
    active_services: Union[str, Iterable[str], None],
    *,
    framed: bool = False,
    strict_read: bool = True,
    chunk_size: Optional[int] = None,
) -> ReplayReport:
    """Classify an iterable of independent captured calls.

    Each element is one complete-or-not capture of a single call (the common
    shape of a replay manifest that stores one blob per record). Unlike
    :func:`classify_stream`, records are not concatenated: a truncation in one
    blob is isolated to its own row and never affects attribution of the
    others. ``framed`` applies per blob.
    """
    registry = coerce_registry(active_services)
    report = ReplayReport(active_services=registry)
    for index, blob in enumerate(records):
        try:
            message = parse_message(
                blob, framed=framed, strict_read=strict_read, chunk_size=chunk_size
            )
        except ReplayError as error:
            error.message_index = index
            if error.message_start is None:
                error.message_start = 0
            report.add(_record_from_error(error, index))
        else:
            report.add(_record_from_message(message, index, registry))
    return report


def classify_chunks(
    chunks: Iterable[bytes],
    active_services: Union[str, Iterable[str], None],
    *,
    framed: bool = False,
    strict_read: bool = True,
    source: Optional[str] = None,
) -> ReplayReport:
    """Classify a capture delivered as an ordered sequence of byte chunks.

    Physical chunk boundaries carry no Thrift framing meaning, so the chunks
    are reassembled in order and scanned with the fast cursor engine. Absolute
    offsets in the report refer to the reassembled capture; splitting the same
    bytes at different points therefore yields identical classification and
    failure locations.
    """
    return classify_stream(
        b"".join(chunks), active_services, framed=framed, strict_read=strict_read, source=source
    )
