"""Read TCP delivery counters from the kernel.

The reliable signal that a downstream client has stopped reading is not the
proxy's write buffer (bytes reach the kernel send buffer almost immediately)
but the kernel's *acknowledged byte* counter: ``tcpi_bytes_acked`` only grows
when the peer's TCP stack acks data, which on loopback happens once the peer
drains it. A counter that stops advancing therefore means the client is not
reading. Everything degrades gracefully to ``None`` on platforms without
``TCP_INFO``.
"""

from __future__ import annotations

import socket
import struct

# struct tcp_info layout (Linux, u64 fields):
#   tcpi_bytes_acked    @ 120
#   tcpi_bytes_received @ 128
_ACKED_OFFSET = 120
_TCP_INFO_LEN = 248


def bytes_acked(stream: socket.socket) -> int | None:
    """Return cumulative bytes acknowledged by the peer, or None."""
    try:
        raw = stream.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, _TCP_INFO_LEN)
    except (OSError, AttributeError):
        return None
    if len(raw) < _ACKED_OFFSET + 8:
        return None
    return struct.unpack_from("Q", raw, _ACKED_OFFSET)[0]
