"""Decoder for the gateway streaming envelope (marker ``GW1``).

Wire layout::

    GW1
    {"backend":"a","generation":2}
    <raw member bytes>
    GW1
    {"sha256":"..."}
"""

from __future__ import annotations

import json
from dataclasses import dataclass

MARKER = b"GW1\n"


@dataclass
class Envelope:
    header: dict[str, object]
    body: bytes
    trailer: dict[str, object]

    @property
    def backend(self) -> str:
        return str(self.header["backend"])

    @property
    def generation(self) -> int:
        return int(self.header["generation"])

    @property
    def sha256(self) -> str:
        return str(self.trailer["sha256"])


def parse_envelope(raw: bytes) -> Envelope:
    if not raw.startswith(MARKER):
        raise ValueError("missing GW1 envelope marker at head")
    header_end = raw.index(b"\n", len(MARKER)) + 1
    header = json.loads(raw[len(MARKER):header_end - 1])
    tail_marker = raw.rindex(MARKER)
    body = raw[header_end:tail_marker].rstrip(b"\n")
    trailer = json.loads(raw[tail_marker + len(MARKER):].strip())
    return Envelope(header=header, body=body, trailer=trailer)
