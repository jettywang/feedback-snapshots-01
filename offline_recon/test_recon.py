"""Offline acceptance tests for the loopback/cooked traffic merge."""

import copy

import pytest

from dpkt import ip, pcap

from offline_recon import (
    CaptureKind,
    Direction,
    MergedReport,
    ReconciliationError,
    UNKNOWN_INTERFACE,
    assert_report_invariants,
    build_business_flow,
    build_captures,
    merge_reports,
    reconcile_capture,
)
from offline_recon.capture_builder import expected_linktype
from offline_recon.model import SLL2_INTERFACE_NAME


@pytest.fixture(scope='module')
def flow():
    return build_business_flow()


@pytest.fixture(scope='module')
def capture_paths(tmp_path_factory, flow):
    out_dir = tmp_path_factory.mktemp('captures')
    return build_captures(str(out_dir), flow)


@pytest.fixture(scope='module')
def report(capture_paths, flow):
    return merge_reports(capture_paths, flow)


def test_business_flow_is_bidirectional_ipv6_udp(flow):
    assert len(flow) == 2
    for datagram in flow:
        packet = datagram.build_ip6()
        assert packet.v == 6
        assert packet.nxt == ip.IP_PROTO_UDP
        assert packet.plen == datagram.transport_bytes
    # The two datagrams are opposite directions of one 5-tuple conversation.
    request, reply = flow
    assert request.direction is Direction.OUTBOUND
    assert reply.direction is Direction.INBOUND
    assert request.src == reply.dst and request.dst == reply.src
    assert request.sport == reply.dport and request.dport == reply.sport
    # Payloads differ, so payload equality cannot collapse the two directions.
    assert request.payload != reply.payload


def test_each_capture_declares_a_single_linktype(capture_paths):
    for kind in (CaptureKind.LOOPBACK, CaptureKind.COOKED_V1, CaptureKind.COOKED_V2):
        with open(capture_paths[kind], 'rb') as fileobj:
            reader = pcap.Reader(fileobj)
            assert reader.datalink() == expected_linktype(kind)
            # Every frame in the file shares that one declared container.
            assert len(reader.readpkts()) == 2


def test_loopback_covers_both_null_header_byte_orders(capture_paths):
    import struct

    from dpkt.pcap import Reader

    with open(capture_paths[CaptureKind.LOOPBACK], 'rb') as fileobj:
        families = [
            struct.unpack('>I', frame[:4])[0] for _ts, frame in Reader(fileobj)
        ]
    # First frame big-endian 30, second little-endian 30 on the wire.
    assert families == [30, 0x1E000000]


def test_per_capture_network_bytes_match_shared_flow(capture_paths, flow):
    expected = [datagram.network_bytes for datagram in flow]
    expected_payload = [datagram.payload for datagram in flow]
    for kind in (CaptureKind.LOOPBACK, CaptureKind.COOKED_V1, CaptureKind.COOKED_V2):
        reconciliation = reconcile_capture(kind, capture_paths[kind], flow)
        assert reconciliation.packet_count == len(flow)
        recovered = [item.network_bytes for item in reconciliation.observations]
        assert recovered == expected
        assert [item.payload for item in reconciliation.observations] == expected_payload
        # Container overhead is stripped; business byte totals are flow totals.
        assert reconciliation.network_byte_total == sum(map(len, expected))
        assert reconciliation.payload_byte_total == sum(map(len, expected_payload))


def test_direction_and_interface_evidence_is_container_specific(capture_paths, flow):
    loopback = reconcile_capture(CaptureKind.LOOPBACK, capture_paths[CaptureKind.LOOPBACK], flow)
    cooked_v1 = reconcile_capture(CaptureKind.COOKED_V1, capture_paths[CaptureKind.COOKED_V1], flow)
    cooked_v2 = reconcile_capture(CaptureKind.COOKED_V2, capture_paths[CaptureKind.COOKED_V2], flow)

    # Loopback frames carry neither direction nor interface.
    assert all(item.direction is None for item in loopback.observations)
    assert all(item.interface is None for item in loopback.observations)
    assert loopback.known_direction_count == 0
    assert loopback.known_interface_count == 0

    # SLL v1 carries direction but no interface index.
    assert [item.direction for item in cooked_v1.observations] == [
        Direction.OUTBOUND,
        Direction.INBOUND,
    ]
    assert all(item.interface is None for item in cooked_v1.observations)
    assert cooked_v1.known_direction_count == 2
    assert cooked_v1.known_interface_count == 0

    # SLL2 carries both direction and the interface index.
    assert [item.direction for item in cooked_v2.observations] == [
        Direction.OUTBOUND,
        Direction.INBOUND,
    ]
    assert all(item.interface is not None for item in cooked_v2.observations)
    assert {item.interface.index for item in cooked_v2.observations} == {3}
    assert cooked_v2.known_interface_count == 2


def test_merged_report_keeps_three_observations_per_datagram(report, flow):
    assert report.capture_count == 3
    # Three collectors x two datagrams; identical payloads do not de-duplicate.
    assert report.observation_count == len(flow) * 3
    totals = report.protocol_totals
    assert totals['next_header'] == ip.IP_PROTO_UDP
    assert totals['ethertype'] == 0x86DD
    assert totals['packets'] == 6
    assert totals['network_bytes'] == sum(
        len(datagram.network_bytes) for datagram in flow
    ) * 3
    assert totals['payload_bytes'] == sum(len(datagram.payload) for datagram in flow) * 3


def test_merged_report_groups_only_evidence_backed_dimensions(report):
    directions = report.direction_groups
    # Loopback contributes no direction rows; two cooked captures do.
    assert set(directions) == {Direction.OUTBOUND, Direction.INBOUND}
    for bucket in directions.values():
        assert bucket['packets'] == 2
    assert len(report.known_direction_observations) == 4

    interfaces = report.interface_groups
    assert set(interfaces) == {SLL2_INTERFACE_NAME, UNKNOWN_INTERFACE}
    assert interfaces[SLL2_INTERFACE_NAME]['packets'] == 2
    assert interfaces[UNKNOWN_INTERFACE]['packets'] == 4
    assert interfaces[UNKNOWN_INTERFACE]['index'] is None

    unattributed_kinds = {
        item.capture for item in report.unattributed_interface_observations
    }
    assert unattributed_kinds == {CaptureKind.LOOPBACK, CaptureKind.COOKED_V1}


def test_payload_dedup_must_be_detected(report):
    """Anti-pattern: collapsing equal-payload observations into one."""

    seen_payloads = set()
    deduped = []
    for item in report.observations:
        if item.payload in seen_payloads:
            continue
        seen_payloads.add(item.payload)
        deduped.append(item)

    tampered = MergedReport(
        reconciliations=list(report.reconciliations),
        observations=deduped,
    )
    assert tampered.observation_count == 2  # the bug loses four observations
    with pytest.raises(ReconciliationError):
        assert_report_invariants(tampered)


def test_loopback_direction_backfill_must_be_detected(report):
    """Anti-pattern: copying cooked direction onto loopback observations."""

    direction_by_seq = {
        item.seq: item.direction
        for item in report.observations
        if item.capture is CaptureKind.COOKED_V1
    }
    tampered_observations = []
    for item in report.observations:
        cloned = copy.copy(item)
        if cloned.capture is CaptureKind.LOOPBACK:
            cloned.direction = direction_by_seq[cloned.seq]
        tampered_observations.append(cloned)

    tampered = MergedReport(
        reconciliations=list(report.reconciliations),
        observations=tampered_observations,
    )
    assert any(
        item.capture is CaptureKind.LOOPBACK and item.direction is not None
        for item in tampered.observations
    )
    with pytest.raises(ReconciliationError):
        assert_report_invariants(tampered)


def test_dropping_a_capture_must_be_detected(report):
    partial = MergedReport(
        reconciliations=report.reconciliations[:2],
        observations=[
            item
            for item in report.observations
            if item.capture is not CaptureKind.COOKED_V2
        ],
    )
    with pytest.raises(ReconciliationError):
        assert_report_invariants(partial)
