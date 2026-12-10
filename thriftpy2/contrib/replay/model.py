"""Data models and name handling for offline replay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional, Union

from ...thrift import TMultiplexedProcessor

SEPARATOR = TMultiplexedProcessor.SEPARATOR


@dataclass(frozen=True)
class MessageHeader:
    """The identity block decoded from a binary ``message begin``.

    ``name`` is the raw wire name; for multiplexed calls it is
    ``"service:method"`` and :attr:`service`/:attr:`method` are the split
    parts. ``service`` is ``None`` for plain (non-multiplexed) calls.
    """

    name: str
    message_type: int
    seqid: Optional[int]
    service: Optional[str] = None
    method: Optional[str] = None

    @classmethod
    def from_wire_name(cls, name: str, message_type: int, seqid: Optional[int]) -> "MessageHeader":
        service, method = split_service_method(name)
        return cls(
            name=name, message_type=message_type, seqid=seqid, service=service, method=method
        )

    def identity(self) -> dict:
        """JSON-friendly request identity preserved from the wire."""
        return {
            "name": self.name,
            "service": self.service,
            "method": self.method,
            "message_type": self.message_type,
            "seqid": self.seqid,
        }


@dataclass(frozen=True)
class ParsedMessage:
    """Metadata recovered from one structurally complete message.

    ``start``/``end`` are absolute byte offsets into the buffer that was
    scanned (for framed input ``start`` points at the message payload, after
    the four-byte frame length prefix).
    """

    name: str
    service: Optional[str]
    method: Optional[str]
    message_type: int
    seqid: int
    start: int
    end: int
    framed: bool = False
    header: Optional[MessageHeader] = None

    @property
    def size(self) -> int:
        return self.end - self.start

    def identity(self) -> dict:
        return {
            "name": self.name,
            "service": self.service,
            "method": self.method,
            "message_type": self.message_type,
            "seqid": self.seqid,
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "framed": self.framed,
        }


def split_service_method(name: str) -> tuple[Optional[str], str]:
    """Split a multiplexed ``service:method`` wire name.

    Returns ``(None, name)`` for a plain call without a service separator.
    Only the first separator splits the pair, so method names containing a
    colon (or names such as ``svc:a:b``) keep their full method part.
    """
    if SEPARATOR in name:
        service, method = name.split(SEPARATOR, 1)
        return service, method
    return None, name


def coerce_registry(active_services: Union[str, Iterable[str], None]):
    """Normalise the registered-service set used for classification.

    Membership is exact and case-sensitive: look-alike spellings such as
    ``order_legacy`` and ``order_legacy_v2`` never match each other. A single
    string is treated as one service name rather than as an iterable of
    characters. Mappings contribute their keys (service names).
    """
    if active_services is None:
        return frozenset()
    if isinstance(active_services, str):
        return frozenset((active_services,))
    if isinstance(active_services, frozenset):
        return active_services
    if isinstance(active_services, dict):
        return frozenset(active_services.keys())
    return frozenset(active_services)
