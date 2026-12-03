"""Local stand-ins for AnyIO transport streams.

No real sockets or TLS sessions are opened. The fakes reproduce the exact
``extra_attributes`` shapes and failure semantics of:

* ``anyio.abc.SocketStream`` halves (``_SocketProvider``),
* ``anyio.streams.tls.TLSStream`` and its underlying ``ssl.SSLObject``,
* ``anyio.streams.stapled.StapledByteStream``.

Every getter is instrumented so the approval layer can record who was actually
called when a value was materialized.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from anyio._core._typedattr import TypedAttributeProvider
from anyio.abc import ByteReceiveStream, ByteSendStream, ByteStream, SocketAttribute
from anyio.streams.tls import TLSAttribute

Getter = Callable[[], Any]


class HandshakeNotDone(ValueError):
    """Mirrors ``ValueError: handshake not done yet`` from real SSLObject."""


@dataclass(eq=False)
class CallLog:
    records: list[tuple[str, str, object | None]] = field(default_factory=list)

    def record(self, provider_id: str, phase: str, attribute: object | None) -> None:
        self.records.append((provider_id, phase, attribute))


@dataclass(eq=False)
class FakeTransportHalf(TypedAttributeProvider):
    """A one-directional socket-backed stream half with instrumented getters."""

    provider_id: str
    call_log: CallLog
    _attributes: dict[object, Getter]
    _peer_candidate: tuple[str, int] | None = None
    _peer_confirmed: tuple[str, int] | None = None

    def __post_init__(self) -> None:
        if self._peer_candidate is not None:
            self._attributes.setdefault(
                SocketAttribute.remote_address, self._remote_address_getter
            )

    def _remote_address_getter(self) -> tuple[str, int] | None:
        self.call_log.record(
            self.provider_id, "materialize", SocketAttribute.remote_address
        )
        return self._peer_confirmed or self._peer_candidate

    def confirm_peer(self, address: tuple[str, int]) -> None:
        self._peer_confirmed = address

    @property
    def extra_attributes(self) -> Mapping[object, Getter]:
        self.call_log.record(self.provider_id, "wrap", None)
        return dict(self._attributes)

    async def aclose(self) -> None:
        return None


@dataclass(eq=False)
class FakeSendStream(FakeTransportHalf, ByteSendStream):
    async def send(self, item: bytes) -> None:
        return None


@dataclass(eq=False)
class FakeReceiveStream(FakeTransportHalf, ByteReceiveStream):
    async def receive(self, max_bytes: int = 65536) -> bytes:
        return b""


@dataclass(eq=False)
class FakeTLSSession:
    """Stand-in for ``ssl.SSLObject`` with real pre-handshake failure semantics."""

    session_id: str
    call_log: CallLog
    _cipher: tuple[str, str, int] | None = None
    _tls_version: str | None = None
    _alpn: str | None = None
    _peer_cert_binary: bytes | None = None
    handshake_done: bool = False

    def complete_handshake(
        self,
        *,
        cipher: tuple[str, str, int],
        tls_version: str,
        alpn: str | None,
        peer_cert_binary: bytes,
    ) -> None:
        self._cipher = cipher
        self._tls_version = tls_version
        self._alpn = alpn
        self._peer_cert_binary = peer_cert_binary
        self.handshake_done = True

    def cipher(self) -> tuple[str, str, int] | None:
        self.call_log.record(self.session_id, "materialize", TLSAttribute.cipher)
        return self._cipher

    def version(self) -> str | None:
        self.call_log.record(self.session_id, "materialize", TLSAttribute.tls_version)
        return self._tls_version

    def selected_alpn_protocol(self) -> str | None:
        self.call_log.record(self.session_id, "materialize", TLSAttribute.alpn_protocol)
        return self._alpn

    def getpeercert(self, binary_form: bool) -> Any:
        self.call_log.record(
            self.session_id,
            "materialize",
            TLSAttribute.peer_certificate_binary
            if binary_form
            else TLSAttribute.peer_certificate,
        )
        if not self.handshake_done:
            raise HandshakeNotDone("handshake not done yet")
        return self._peer_cert_binary if binary_form else {"subject": ()}


@dataclass(eq=False)
class FakeTLSStream(ByteStream):
    """Reproduces ``TLSStream.extra_attributes`` layering and override order."""

    stream_id: str
    transport_stream: ByteStream
    tls_session: FakeTLSSession
    standard_compatible: bool = True
    call_log: CallLog | None = None

    async def aclose(self) -> None:
        await self.transport_stream.aclose()

    async def receive(self, max_bytes: int = 65536) -> bytes:
        return await self.transport_stream.receive(max_bytes)

    async def send(self, item: bytes) -> None:
        await self.transport_stream.send(item)

    async def send_eof(self) -> None:
        return None

    @property
    def extra_attributes(self) -> Mapping[object, Getter]:
        session = self.tls_session
        return {
            **self.transport_stream.extra_attributes,
            TLSAttribute.alpn_protocol: session.selected_alpn_protocol,
            TLSAttribute.cipher: session.cipher,
            TLSAttribute.peer_certificate: lambda: session.getpeercert(False),
            TLSAttribute.peer_certificate_binary: lambda: session.getpeercert(True),
            TLSAttribute.standard_compatible: lambda: self.standard_compatible,
            TLSAttribute.tls_version: session.version,
        }


def socket_attributes(
    provider_id: str,
    call_log: CallLog,
    *,
    family: int = 2,
    local_address: tuple[str, int] = ("10.0.0.1", 40000),
) -> dict[object, Getter]:
    """Build the getter map a real ``_SocketProvider`` would expose."""

    def get_family() -> int:
        call_log.record(provider_id, "materialize", SocketAttribute.family)
        return family

    def get_local_address() -> tuple[str, int]:
        call_log.record(provider_id, "materialize", SocketAttribute.local_address)
        return local_address

    return {
        SocketAttribute.family: get_family,
        SocketAttribute.local_address: get_local_address,
    }
