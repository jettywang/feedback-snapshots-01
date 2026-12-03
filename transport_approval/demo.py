"""End-to-end review scenario using local stream stand-ins only."""

from __future__ import annotations

from anyio.abc import SocketAttribute
from anyio.streams.stapled import StapledByteStream
from anyio.streams.tls import TLSAttribute

from transport_approval.approval import (
    APPROVED_FIELDS,
    ApprovalPolicy,
    PermissionRecord,
    approve_connection,
)
from transport_approval.fakes import (
    CallLog,
    FakeReceiveStream,
    FakeSendStream,
    FakeTLSStream,
    FakeTLSSession,
    socket_attributes,
)
from transport_approval.names import attr_name
from transport_approval.provenance import collect_evidence, explain_evidence

DISPLAY_PEER = ("203.0.113.10", 443)
LOCAL = ("10.0.0.1", 40000)
CIPHER = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 4865)
CERT_DER = b"\x30\x82-fake-der-cert"


def build_streams() -> tuple[
    FakeSendStream,
    FakeReceiveStream,
    FakeReceiveStream,
    FakeTLSStream,
    CallLog,
]:
    call_log = CallLog()

    # Two healthy underlying streams that report the SAME displayed peer.
    send = FakeSendStream(
        provider_id="send-A",
        call_log=call_log,
        _attributes=socket_attributes("send-A", call_log, local_address=LOCAL),
        _peer_candidate=DISPLAY_PEER,
    )
    receive = FakeReceiveStream(
        provider_id="recv-B",
        call_log=call_log,
        _attributes=socket_attributes("recv-B", call_log, local_address=LOCAL),
        _peer_candidate=DISPLAY_PEER,
    )

    # A distinct object that only shares the same displayed peer address.
    receive_namesake = FakeReceiveStream(
        provider_id="recv-B2",
        call_log=call_log,
        _attributes=socket_attributes("recv-B2", call_log, local_address=LOCAL),
        _peer_candidate=DISPLAY_PEER,
    )

    tls_session = FakeTLSSession(session_id="tls-1", call_log=call_log)
    combined = StapledByteStream(send_stream=send, receive_stream=receive)
    tls_stream = FakeTLSStream(
        stream_id="tls-wrapper",
        transport_stream=combined,
        tls_session=tls_session,
        call_log=call_log,
    )
    return send, receive, receive_namesake, tls_stream, call_log


def build_policy(
    receive: FakeReceiveStream, tls_stream: FakeTLSStream
) -> ApprovalPolicy:
    # Socket grants are bound to the genuine receive-side object identity.
    socket_grants = [
        PermissionRecord("recv-B", id(receive), attr_name(key), value)
        for key, value in (
            (SocketAttribute.remote_address, DISPLAY_PEER),
            (SocketAttribute.local_address, LOCAL),
            (SocketAttribute.family, 2),
        )
    ]
    tls_grants = [
        PermissionRecord("tls-wrapper", id(tls_stream), attr_name(key), value)
        for key, value in (
            (TLSAttribute.cipher, CIPHER),
            (TLSAttribute.tls_version, "TLSv1.3"),
            (TLSAttribute.alpn_protocol, "h2"),
            (TLSAttribute.peer_certificate_binary, CERT_DER),
        )
    ]
    return ApprovalPolicy([*socket_grants, *tls_grants])


def run() -> None:
    send, receive, receive_namesake, tls_stream, call_log = build_streams()
    policy = build_policy(receive, tls_stream)

    print("=== provenance on the pre-handshake combined TLS stream ===")
    pre = collect_evidence(
        tls_stream, allowed_keys=set(APPROVED_FIELDS), call_log=call_log
    )
    for item in pre:
        print(" ", explain_evidence(item))

    print("\n=== approval BEFORE handshake (TLS getters not usable yet) ===")
    print(approve_connection(tls_stream, policy, call_log=call_log).transcript())

    # The socket peer was only a candidate; confirm it once the handshake lands.
    receive.confirm_peer(DISPLAY_PEER)
    send.confirm_peer(DISPLAY_PEER)
    tls_stream.tls_session.complete_handshake(
        cipher=CIPHER,
        tls_version="TLSv1.3",
        alpn="h2",
        peer_cert_binary=CERT_DER,
    )

    print("\n=== approval AFTER handshake on the genuine combined stream ===")
    decision = approve_connection(tls_stream, policy, call_log=call_log)
    print(decision.transcript())
    print("emitted fields:", sorted(decision.emitted))

    print("\n=== replace the receive side with the same-named object ===")
    swapped = StapledByteStream(send_stream=send, receive_stream=receive_namesake)
    swapped_tls = FakeTLSStream(
        stream_id="tls-wrapper",
        transport_stream=swapped,
        tls_session=tls_stream.tls_session,
        call_log=call_log,
    )
    print(approve_connection(swapped_tls, policy, call_log=call_log).transcript())

    print("\n=== raw getter call order recorded during the whole run ===")
    for ident, phase, attribute in call_log.records:
        name = attr_name(attribute) if attribute is not None else "<mapping>"
        print(f"  {phase:11s} {ident:12s} {name}")


if __name__ == "__main__":
    run()
