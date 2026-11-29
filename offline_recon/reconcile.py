"""dpkt-backed parsing, per-capture reconciliation and merged reporting."""

from dpkt import ip, ip6, loopback, pcap, sll, sll2

from .capture_builder import expected_linktype
from .model import (
    CaptureKind,
    CaptureReconciliation,
    Direction,
    InterfaceGroup,
    MergedReport,
    Observation,
    SLL2_INTERFACE_INDEX,
    SLL2_INTERFACE_NAME,
    SLL_TYPE_SENT_BY_US,
    SLL_TYPE_TO_US,
    build_business_flow,
    flow_key,
)

LINKTYPE_TO_KIND = {
    pcap.DLT_NULL: CaptureKind.LOOPBACK,
    pcap.DLT_LINUX_SLL: CaptureKind.COOKED_V1,
    pcap.DLT_LINUX_SLL2: CaptureKind.COOKED_V2,
}

_COOKED_DIRECTION = {
    SLL_TYPE_TO_US: Direction.INBOUND,
    SLL_TYPE_SENT_BY_US: Direction.OUTBOUND,
}


class ReconciliationError(AssertionError):
    """Raised when a capture contradicts the expected business flow."""


def _unwrap(kind, frame):
    """Parse one link container and return (link_object, ip6_packet)."""

    if kind is CaptureKind.LOOPBACK:
        link = loopback.Loopback(frame)
        if link.family not in (24, 28, 30):
            raise ReconciliationError(
                'loopback frame is not IPv6 (family=%r)' % (link.family,)
            )
    elif kind is CaptureKind.COOKED_V1:
        link = sll.SLL(frame)
        if link.ethtype != 0x86DD:
            raise ReconciliationError('SLL frame is not IPv6 (ethtype=0x%04x)' % link.ethtype)
    elif kind is CaptureKind.COOKED_V2:
        link = sll2.SLL2(frame)
        if link.ethtype != 0x86DD:
            raise ReconciliationError('SLL2 frame is not IPv6 (ethtype=0x%04x)' % link.ethtype)
    else:  # pragma: no cover - guarded by the linktype map
        raise ReconciliationError('unsupported capture kind %r' % (kind,))

    ip6_packet = link.data
    if not isinstance(ip6_packet, ip6.IP6) or ip6_packet.v != 6:
        raise ReconciliationError('container did not yield an IPv6 packet')
    return link, ip6_packet


def _evidence(kind, link):
    """Extract direction/interface only from fields the container really has."""

    direction = None
    interface = None
    raw_type = None

    if kind in (CaptureKind.COOKED_V1, CaptureKind.COOKED_V2):
        raw_type = link.type
        direction = _COOKED_DIRECTION.get(raw_type)
        if direction is None:
            raise ReconciliationError(
                'cooked packet type %r has no direction mapping' % (raw_type,)
            )

    if kind is CaptureKind.COOKED_V2:
        if link.intindex <= 0:
            raise ReconciliationError('SLL2 interface index must be 1-based')
        interface = InterfaceGroup(index=link.intindex, name=SLL2_INTERFACE_NAME)

    return direction, interface, raw_type


def parse_capture(kind, path):
    """Read a single-linktype pcap and return ordered observations."""

    expected = expected_linktype(kind)
    observations = []
    with open(path, 'rb') as fileobj:
        reader = pcap.Reader(fileobj)
        actual_linktype = reader.datalink()
        if actual_linktype != expected:
            raise ReconciliationError(
                '%s: expected linktype %d but file declares %d'
                % (kind.value, expected, actual_linktype)
            )
        parsed_kind = LINKTYPE_TO_KIND.get(actual_linktype)
        if parsed_kind is None or parsed_kind is not kind:
            raise ReconciliationError(
                '%s: linktype %d is not a supported single container'
                % (kind.value, actual_linktype)
            )
        for seq, (timestamp, frame) in enumerate(reader):
            link, ip6_packet = _unwrap(kind, frame)
            direction, interface, raw_type = _evidence(kind, link)
            if ip6_packet.nxt != ip.IP_PROTO_UDP:
                raise ReconciliationError('expected UDP business flow, got nxt=%d' % ip6_packet.nxt)
            observations.append(
                Observation(
                    capture=kind,
                    seq=seq,
                    timestamp=timestamp,
                    ip6_packet=ip6_packet,
                    payload=bytes(ip6_packet.data.data),
                    network_bytes=bytes(ip6_packet),
                    direction=direction,
                    interface=interface,
                    raw_direction_type=raw_type,
                )
            )
    return observations


def reconcile_capture(kind, path, flow=None):
    """Parse one capture and prove its network bytes match the shared flow."""

    if flow is None:
        flow = build_business_flow()
    observations = parse_capture(kind, path)
    expected_bytes = [datagram.network_bytes for datagram in flow]
    expected_payloads = [datagram.payload for datagram in flow]
    expected_keys = [flow_key(datagram.build_ip6()) for datagram in flow]

    if len(observations) != len(flow):
        raise ReconciliationError(
            '%s: expected %d packets but parsed %d'
            % (kind.value, len(flow), len(observations))
        )

    for index, (observation, wire_bytes, payload, key) in enumerate(
        zip(observations, expected_bytes, expected_payloads, expected_keys)
    ):
        # Network-layer bytes recovered from each container must be identical.
        if observation.network_bytes != wire_bytes:
            raise ReconciliationError(
                '%s: packet %d IPv6 bytes differ from the shared flow'
                % (kind.value, index)
            )
        if observation.payload != payload:
            raise ReconciliationError(
                '%s: packet %d UDP payload mismatch' % (kind.value, index)
            )
        if observation.flow != key:
            raise ReconciliationError(
                '%s: packet %d flow 5-tuple mismatch' % (kind.value, index)
            )
        # IPv6 self-consistency: declared payload length must equal UDP on wire.
        if observation.ip6_packet.plen != observation.transport_bytes:
            raise ReconciliationError(
                '%s: packet %d IPv6 payload length inconsistent' % (kind.value, index)
            )

    return CaptureReconciliation(
        kind=kind,
        linktype=expected_linktype(kind),
        observations=observations,
        expected_network_bytes=expected_bytes,
    )


def merge_reports(paths, flow=None):
    """Reconcile every capture and merge protocol totals/group evidence."""

    if flow is None:
        flow = build_business_flow()
    reconciliations = [
        reconcile_capture(kind, paths[kind], flow)
        for kind in (CaptureKind.LOOPBACK, CaptureKind.COOKED_V1, CaptureKind.COOKED_V2)
        if kind in paths
    ]
    observations = [
        observation
        for reconciliation in reconciliations
        for observation in reconciliation.observations
    ]
    report = MergedReport(reconciliations=reconciliations, observations=observations)
    assert_report_invariants(report, flow)
    return report


def assert_report_invariants(report, flow=None):
    """Hard guarantees the merged report must always satisfy."""

    if flow is None:
        flow = build_business_flow()
    captures = {item.kind for item in report.reconciliations}
    expected_captures = {
        CaptureKind.LOOPBACK,
        CaptureKind.COOKED_V1,
        CaptureKind.COOKED_V2,
    }
    if captures != expected_captures:
        raise ReconciliationError(
            'merge must keep all three collector observations, got %r'
            % sorted(c.value for c in captures)
        )

    # Every capture records the whole flow: no payload-based de-duplication.
    if report.observation_count != len(flow) * len(expected_captures):
        raise ReconciliationError(
            'expected %d observations (no de-duplication), got %d'
            % (len(flow) * len(expected_captures), report.observation_count)
        )

    totals = report.protocol_totals
    if totals['packets'] != report.observation_count:
        raise ReconciliationError('protocol packet total must count every observation')
    if totals['network_bytes'] != sum(
        len(datagram.network_bytes)
        for datagram in flow
        for _ in expected_captures
    ):
        raise ReconciliationError('aggregated IPv6 byte total is inconsistent')
    if totals['payload_bytes'] != sum(
        len(datagram.payload)
        for datagram in flow
        for _ in expected_captures
    ):
        raise ReconciliationError('aggregated business payload total is inconsistent')
    if totals['next_header'] != ip.IP_PROTO_UDP:
        raise ReconciliationError('only the UDP business flow should be counted')
    if totals['ethertype'] != 0x86DD:
        raise ReconciliationError('only IPv6 should be counted')

    # Direction may only come from cooked containers; loopback carries none.
    loopback_observations = [
        item for item in report.observations if item.capture is CaptureKind.LOOPBACK
    ]
    if any(item.direction is not None for item in loopback_observations):
        raise ReconciliationError(
            'loopback records must not receive direction backfilled from cooked'
        )
    cooked_observations = [
        item for item in report.observations if item.capture is not CaptureKind.LOOPBACK
    ]
    if any(item.direction is None for item in cooked_observations):
        raise ReconciliationError('every cooked observation must expose its direction')
    if len(report.known_direction_observations) != len(cooked_observations):
        raise ReconciliationError('direction grouping must count cooked evidence only')

    direction_groups = report.direction_groups
    if set(direction_groups) != {Direction.INBOUND, Direction.OUTBOUND}:
        raise ReconciliationError('cooked flow must yield both inbound and outbound evidence')
    for bucket in direction_groups.values():
        if bucket['packets'] != len(expected_captures) - 1:
            raise ReconciliationError('each direction has one cooked record per capture')

    # Interface evidence exists only for SLL2; everything else stays unattributed.
    interface_groups = report.interface_groups
    if set(interface_groups) != {SLL2_INTERFACE_NAME, 'unknown-interface'}:
        raise ReconciliationError('interface grouping mixes known and unknown evidence')
    if interface_groups[SLL2_INTERFACE_NAME]['packets'] != len(flow):
        raise ReconciliationError('only SLL2 packets may be attributed to a known interface')
    unattributed = report.unattributed_interface_observations
    if len(unattributed) != len(flow) * 2:
        raise ReconciliationError('loopback and SLL v1 records must remain unattributed')
    if any(item.interface is not None for item in unattributed):
        raise ReconciliationError('unattributed bucket contains an attributed record')

    return True
