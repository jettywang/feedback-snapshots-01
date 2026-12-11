from __future__ import annotations

import asyncio
import datetime
import ipaddress
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aioquic.h3.connection import H3_ALPN
from aioquic.quic import events as quic_events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

from hypercorn.app_wrappers import ASGIWrapper
from hypercorn.asyncio.task_group import TaskGroup
from hypercorn.asyncio.worker_context import WorkerContext
from hypercorn.config import Config
from hypercorn.events import RawData
from hypercorn.protocol.quic import QuicProtocol
from hypercorn.typing import ConnectionState
from tests.helpers import empty_framework


def _write_leaf(path: Path, root_key, root_cert, name: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2035, 1, 1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    (path / f"{name}.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (path / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


@pytest.fixture()
def certificates(tmp_path: Path) -> dict[str, Path]:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2035, 1, 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    root_path = tmp_path / "root.crt"
    root_path.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    _write_leaf(tmp_path, root_key, root_cert, "old")
    _write_leaf(tmp_path, root_key, root_cert, "new")
    return {"root": root_path, "old": tmp_path / "old", "new": tmp_path / "new"}


class _DatagramEndpoint(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.transport: asyncio.DatagramTransport

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.queue.put_nowait(data)

    @property
    def port(self) -> int:
        return self.transport.get_extra_info("socket").getsockname()[1]


class _Clock:
    """A controllable monotonic clock shared by the QUIC connections."""

    def __init__(self) -> None:
        self.value = 1000.0

    def time(self) -> float:
        return self.value

    def advance(self, delta: float = 1.0) -> None:
        self.value += delta


class _TestWorkerContext(WorkerContext):
    def __init__(self, clock: _Clock) -> None:
        super().__init__(None)
        self._clock = clock

    def time(self) -> float:  # type: ignore[override]
        return self._clock.time()

    @staticmethod
    async def sleep(wait: float | int) -> None:
        await asyncio.sleep(0)


async def _handshake(
    client_endpoint: _DatagramEndpoint,
    server_endpoint: _DatagramEndpoint,
    client_addr: tuple[str, int],
    protocol: QuicProtocol,
    clock: _Clock,
    session_ticket,
) -> dict:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    configuration.load_verify_locations(cafile=protocol.config.ca_certs)
    configuration.server_name = "localhost"
    if session_ticket is not None:
        configuration.session_ticket = session_ticket
    client = QuicConnection(
        configuration=configuration,
        session_ticket_handler=lambda ticket: setattr(configuration, "session_ticket", ticket),
    )
    server_addr = ("127.0.0.1", server_endpoint.port)
    client.connect(server_addr, now=clock.time())

    async def pump() -> None:
        clock.advance()
        for data, _addr in client.datagrams_to_send(now=clock.time()):
            server_endpoint.transport.sendto(data, server_addr)
        while not server_endpoint.queue.empty():
            await protocol.handle(
                RawData(data=server_endpoint.queue.get_nowait(), address=client_addr)
            )
        await asyncio.sleep(0)
        while not client_endpoint.queue.empty():
            client.receive_datagram(
                client_endpoint.queue.get_nowait(), server_addr, now=clock.time()
            )

    result: dict = {}
    for _ in range(20):
        await pump()
        event = client.next_event()
        while event is not None:
            if isinstance(event, quic_events.HandshakeCompleted):
                result["session_resumed"] = event.session_resumed
                result["early_data_accepted"] = event.early_data_accepted
                result["peer_certificate"] = (
                    event.peer_certificates[0] if event.peer_certificates else None
                )
            event = client.next_event()
        if result:
            break

    # Keep pumping so the server processes the client's Finished and issues a ticket.
    for _ in range(10):
        await pump()
        client.next_event()

    assert result, "handshake did not complete"
    result["session_ticket"] = configuration.session_ticket
    return result


@pytest.mark.asyncio
async def test_certificate_rotation_rejects_old_tickets(certificates: dict[str, Path]) -> None:
    loop = asyncio.get_running_loop()
    _client_transport, client_endpoint = await loop.create_datagram_endpoint(
        _DatagramEndpoint, local_addr=("127.0.0.1", 0)
    )
    _server_transport, server_endpoint = await loop.create_datagram_endpoint(
        _DatagramEndpoint, local_addr=("127.0.0.1", 0)
    )
    client_addr = ("127.0.0.1", client_endpoint.port)
    clock = _Clock()

    config = Config()
    config.certfile = str(certificates["old"].with_suffix(".crt"))
    config.keyfile = str(certificates["old"].with_suffix(".key"))
    config.ca_certs = str(certificates["root"])

    async with TaskGroup(loop) as task_group:

        async def send(event: RawData) -> None:
            client_endpoint.transport.sendto(event.data, client_addr)

        protocol = QuicProtocol(
            ASGIWrapper(empty_framework),
            config,
            _TestWorkerContext(clock),
            task_group,
            ConnectionState({}),
            ("127.0.0.1", server_endpoint.port),
            send,
        )

        # A full handshake presents the original material and yields a ticket.
        first = await _handshake(
            client_endpoint, server_endpoint, client_addr, protocol, clock, None
        )
        old_fingerprint = first["peer_certificate"].fingerprint(hashes.SHA256())
        assert first["session_resumed"] is False
        assert first["session_ticket"] is not None
        assert len(protocol.ticket_store) == 1

        # The same ticket resumes the session while the material is unchanged.
        resumed = await _handshake(
            client_endpoint,
            server_endpoint,
            client_addr,
            protocol,
            clock,
            first["session_ticket"],
        )
        assert resumed["session_resumed"] is True

        established_before_rotation = {
            id(connection) for connection in protocol.connections.values()
        }
        assert established_before_rotation

        # Rotate the certificate material, which invalidates outstanding tickets.
        config.certfile = str(certificates["new"].with_suffix(".crt"))
        config.keyfile = str(certificates["new"].with_suffix(".key"))
        protocol.reload_certificates()

        assert len(protocol.ticket_store) == 0
        # Already established connections are left untouched by the rotation.
        assert {
            id(connection) for connection in protocol.connections.values()
        } == established_before_rotation

        # The retired ticket can no longer resume: a full handshake using the new
        # material takes place and 0-RTT data is not accepted.
        rejected = await _handshake(
            client_endpoint,
            server_endpoint,
            client_addr,
            protocol,
            clock,
            first["session_ticket"],
        )
        assert rejected["session_resumed"] is False
        assert rejected["early_data_accepted"] is False
        assert rejected["peer_certificate"].fingerprint(hashes.SHA256()) != old_fingerprint

        # A brand new connection is authenticated solely with the new material.
        fresh = await _handshake(
            client_endpoint, server_endpoint, client_addr, protocol, clock, None
        )
        assert fresh["session_resumed"] is False
        assert fresh["peer_certificate"].fingerprint(hashes.SHA256()) != old_fingerprint
        assert fresh["session_ticket"] is not None

        # Close the server-side connections so no idle timer outlives the test.
        for connection in list(protocol.connections.values()):
            await connection.task.stop()

    client_endpoint.transport.close()
    server_endpoint.transport.close()
