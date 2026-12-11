"""Inspection agent consuming segmented reports over two WebSocket upstreams."""

from .agent import DEFAULT_BUFFER_LIMIT, PatrolAgent, UpstreamReader, UpstreamStatus
from .protocol import (
    ProtocolError,
    Segment,
    encode_report,
    encode_segment,
    parse_segment,
)
from .reassembly import BufferBudget, BufferLimit, ReportAssembler, ReportDeduplicator


__all__ = [
    "DEFAULT_BUFFER_LIMIT",
    "BufferBudget",
    "BufferLimit",
    "PatrolAgent",
    "ProtocolError",
    "ReportAssembler",
    "ReportDeduplicator",
    "Segment",
    "UpstreamReader",
    "UpstreamStatus",
    "encode_report",
    "encode_segment",
    "parse_segment",
]
