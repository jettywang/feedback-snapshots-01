"""Focused tests for transport-evidence provenance and id-bound approval."""

from __future__ import annotations

import pytest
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

PEER = ("203.0.113.10", 443)
LOCAL = ("10.0.0.1", 40000)
CIPHER = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 4865)
CERT = b"der"


def _half(cls: type, ident: str, log: CallLog) -> object:
    return cls(
        provider_id=ident,
        call_log=log,
        _attributes=socket_attributes(ident, log, local_address=LOCAL),
        _peer_candidate=PEER,
    )


def _stack(
    log: CallLog,
    *,
    receive: FakeReceiveStream | None = None,
) -> tuple[FakeSendStream, FakeReceiveStream, FakeTLSStream]:
    send = _half(FakeSendStream, "send-A", log)
    receive = receive or _half(FakeReceiveStream, "recv-B", log)
    session = FakeTLSSession(session_id="tls-1", call_log=log)
    combined = StapledByteStream(send_stream=send, receive_stream=receive)
    tls = FakeTLSStream(
        stream_id="tls-wrapper",
        transport_stream=combined,
        tls_session=session,
        call_log=log,
    )
    return send, receive, tls


def test_receive_side_wins_conflicting_attribute() -> None:
    log = CallLog()
    _send, receive, tls = _stack(log)
    evidence = {
        item.attribute: item
        for item in collect_evidence(tls, allowed_keys=set(APPROVED_FIELDS))
    }
    remote = evidence[attr_name(SocketAttribute.remote_address)]
    assert remote.selected_by == "recv-B"
    assert remote.wrapping_layer == "tls-wrapper"
    assert remote.materialized_by == "recv-B"


def test_peer_address_is_only_a_candidate_before_confirmation() -> None:
    log = CallLog()
    _send, receive, tls = _stack(log)
    item = next(
        item
        for item in collect_evidence(tls)
        if item.attribute == attr_name(SocketAttribute.remote_address)
    )
    assert item.value == PEER
    assert receive._peer_confirmed is None
    receive.confirm_peer(PEER)
    assert receive._peer_confirmed == PEER


def test_tls_peer_certificate_unavailable_before_handshake() -> None:
    log = CallLog()
    _s, _r, tls = _stack(log)
    item = next(
        item
        for item in collect_evidence(tls)
        if item.attribute == attr_name(TLSAttribute.peer_certificate_binary)
    )
    assert item.available is False
    assert "HandshakeNotDone" in item.error
    assert explain_evidence(item).endswith(f"unavailable ({item.error})]")


def test_only_approved_fields_are_emitted() -> None:
    log = CallLog()
    _s, receive, tls = _stack(log)
    receive.confirm_peer(PEER)
    tls.tls_session.complete_handshake(
        cipher=CIPHER, tls_version="TLSv1.3", alpn="h2", peer_cert_binary=CERT
    )
    policy = ApprovalPolicy(
        [
            PermissionRecord("recv-B", id(receive), attr_name(key), value)
            for key, value in (
                (SocketAttribute.remote_address, PEER),
                (SocketAttribute.local_address, LOCAL),
                (SocketAttribute.family, 2),
            )
        ]
        + [
            PermissionRecord("tls-wrapper", id(tls), attr_name(key), value)
            for key, value in (
                (TLSAttribute.cipher, CIPHER),
                (TLSAttribute.tls_version, "TLSv1.3"),
                (TLSAttribute.alpn_protocol, "h2"),
                (TLSAttribute.peer_certificate_binary, CERT),
            )
        ]
    )
    decision = approve_connection(tls, policy, call_log=log)
    assert decision.allowed
    assert set(decision.emitted) == {attr_name(key) for key in APPROVED_FIELDS}
    assert decision.peer == PEER


def test_pre_handshake_approval_denies_without_invoking_authorization() -> None:
    log = CallLog()
    _s, _r, tls = _stack(log)
    decision = approve_connection(tls, ApprovalPolicy(()), call_log=log)
    assert decision.allowed is False
    assert "before handshake" in decision.reason
    assert decision.emitted == {}


def test_same_named_object_cannot_borrow_grant() -> None:
    log = CallLog()
    _s, receive, tls = _stack(log)
    receive.confirm_peer(PEER)
    tls.tls_session.complete_handshake(
        cipher=CIPHER, tls_version="TLSv1.3", alpn="h2", peer_cert_binary=CERT
    )
    policy = ApprovalPolicy(
        [PermissionRecord("recv-B", id(receive), attr_name(SocketAttribute.family), 2)]
        + [
            PermissionRecord("tls-wrapper", id(tls), attr_name(key), value)
            for key, value in (
                (TLSAttribute.cipher, CIPHER),
                (TLSAttribute.tls_version, "TLSv1.3"),
                (TLSAttribute.alpn_protocol, "h2"),
                (TLSAttribute.peer_certificate_binary, CERT),
            )
        ]
    )
    namesake = _half(FakeReceiveStream, "recv-B2", log)
    swapped = StapledByteStream(
        send_stream=tls.transport_stream.send_stream, receive_stream=namesake
    )
    swapped_tls = FakeTLSStream(
        stream_id="tls-wrapper",
        transport_stream=swapped,
        tls_session=tls.tls_session,
        call_log=log,
    )
    decision = approve_connection(swapped_tls, policy, call_log=log)
    assert decision.allowed is False
    transcript = decision.transcript()
    assert "cannot be borrowed" in transcript
    assert "recv-B2" in transcript


def test_getter_call_order_records_wrap_then_materialize() -> None:
    log = CallLog()
    _s, receive, tls = _stack(log)
    collect_evidence(tls, call_log=log)
    phases = [phase for _ident, phase, _attr in log.records]
    assert phases.count("wrap") >= 2
    first_materialize = phases.index("materialize")
    assert all(phase == "wrap" for phase in phases[:first_materialize])


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
