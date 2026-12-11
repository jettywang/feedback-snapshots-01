"""Wire protocol for segmented inspection reports.

An upstream pushes one report as several JSON text frames. Every frame
describes one segment of one report:

* ``id``: business identifier of the report (string);
* ``seq``: zero-based position of the segment inside the report;
* ``data``: payload of the segment (string, empty by default);
* ``final``: ``true`` on the last segment of the report.

Segmentation lives at the application level on purpose: it lets each
WebSocket connection reassemble reports with state that is scoped to that
connection instead of sharing one assembler between two upstreams.
"""

import json
from dataclasses import dataclass
from typing import Any


class ProtocolError(ValueError):
    """Raised when a frame does not conform to the segment protocol."""


@dataclass(frozen=True)
class Segment:
    """One segment of a report."""

    report_id: str
    seq: int
    data: str
    final: bool


def parse_segment(message: str | bytes) -> Segment:
    """Decode and validate one WebSocket frame."""
    if isinstance(message, bytes):
        try:
            message = message.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError("segment frame is not valid UTF-8") from exc
    try:
        raw: Any = json.loads(message)
    except json.JSONDecodeError as exc:
        raise ProtocolError("segment frame is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ProtocolError("segment frame must be a JSON object")

    report_id = raw.get("id")
    if not isinstance(report_id, str) or not report_id:
        raise ProtocolError("segment frame requires a non-empty 'id' string")

    seq = raw.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ProtocolError("segment frame requires a non-negative 'seq' integer")

    data = raw.get("data", "")
    if not isinstance(data, str):
        raise ProtocolError("segment frame 'data' must be a string")

    final = raw.get("final", False)
    if not isinstance(final, bool):
        raise ProtocolError("segment frame 'final' must be a boolean")

    return Segment(report_id=report_id, seq=seq, data=data, final=final)


def encode_segment(
    report_id: str, seq: int, data: str = "", final: bool = False
) -> str:
    """Encode one segment as a JSON text frame."""
    return json.dumps(
        {"id": report_id, "seq": seq, "data": data, "final": final},
        separators=(",", ":"),
    )


def encode_report(report_id: str, data: str, fragment_size: int) -> list[str]:
    """Encode a full report as an ordered list of segment frames."""
    if fragment_size <= 0:
        raise ValueError("fragment_size must be positive")
    chunks = [data[i : i + fragment_size] for i in range(0, len(data), fragment_size)]
    if not chunks:
        chunks = [""]
    return [
        encode_segment(report_id, seq, chunk, final=seq == len(chunks) - 1)
        for seq, chunk in enumerate(chunks)
    ]
