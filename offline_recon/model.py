"""Shared traffic, observation and grouping model for the offline audit.

The same IPv6/UDP business flow is recorded three times, once per link
container. Everything that is evidence-derived (direction, interface) is kept
explicitly optional so a container without the corresponding field can never
borrow evidence from another capture.
"""

from dataclasses import dataclass, field
import enum

from dpkt import ethernet, ip, ip6, udp

# Addresses/ports of the single IPv6 business conversation under audit.
CLIENT_ADDR = b'\x20\x01\x0d\xb8' + b'\x00' * 11 + b'\x01'   # 2001:db8::1
SERVER_ADDR = b'\x20\x01\x0d\xb8' + b'\x00' * 11 + b'\x02'   # 2001:db8::2
CLIENT_PORT = 41414
SERVER_PORT = 5353
FLOW_LABEL = 0x01A2B
HOP_LIMIT = 64

# Linux cooked packet types (SLL v1 and v2 share these numeric meanings).
SLL_TYPE_SENT_BY_US = 4
SLL_TYPE_TO_US = 0

# Interface index that SLL2 records in the test flow; SLL v1/loopback have none.
SLL2_INTERFACE_INDEX = 3
SLL2_INTERFACE_NAME = 'eth0'


class CaptureKind(enum.Enum):
    """The single linktype each synthetic capture is allowed to contain."""

    LOOPBACK = 'loopback'
    COOKED_V1 = 'cooked_v1'
    COOKED_V2 = 'cooked_v2'


class Direction(enum.Enum):
    """Only populated when the link container itself carries direction."""

    OUTBOUND = 'outbound'   # cooked type 4, "sent by us"
    INBOUND = 'inbound'     # cooked type 0, "to us"


# Sentinel bucket for observations that cannot be attributed to a known
# interface (loopback has no index; SLL v1 does not carry one either).
UNKNOWN_INTERFACE = 'unknown-interface'


@dataclass(frozen=True)
class InterfaceGroup:
    """An interface attribution bucket backed by capture evidence."""

    index: object
    name: str


@dataclass(frozen=True)
class TrafficDatagram:
    """One IPv6/UDP datagram of the business flow, with its expected wire bytes."""

    seq: int
    src: bytes
    dst: bytes
    sport: int
    dport: int
    payload: bytes
    direction: Direction
    timestamp: float

    def build_ip6(self):
        udp_pkt = udp.UDP(sport=self.sport, dport=self.dport, data=self.payload)
        udp_pkt.ulen = len(bytes(udp_pkt))
        ip6_pkt = ip6.IP6(
            nxt=ip.IP_PROTO_UDP,
            hlim=HOP_LIMIT,
            src=self.src,
            dst=self.dst,
            data=udp_pkt,
        )
        ip6_pkt.flow = FLOW_LABEL
        ip6_pkt.plen = len(bytes(udp_pkt))
        return ip6_pkt

    @property
    def network_bytes(self):
        """Original network-layer bytes, identical across all three captures."""

        return bytes(self.build_ip6())

    @property
    def transport_bytes(self):
        return len(self.network_bytes) - ip6.IP6.__hdr_len__


def build_business_flow():
    """The bidirectional IPv6/UDP conversation recorded by every collector."""

    request = TrafficDatagram(
        seq=0,
        src=CLIENT_ADDR,
        dst=SERVER_ADDR,
        sport=CLIENT_PORT,
        dport=SERVER_PORT,
        payload=b'GET /audit/flow?seq=0',
        direction=Direction.OUTBOUND,
        timestamp=1_700_000_000.100,
    )
    reply = TrafficDatagram(
        seq=1,
        src=SERVER_ADDR,
        dst=CLIENT_ADDR,
        sport=SERVER_PORT,
        dport=CLIENT_PORT,
        payload=b'200 OK audit-ack-seq=1-padded',
        direction=Direction.INBOUND,
        timestamp=1_700_000_000.200,
    )
    return (request, reply)


def flow_key(network_packet):
    """5-tuple key for a parsed IPv6 packet; direction is preserved via ordering."""

    transport = network_packet.data
    return (
        network_packet.src,
        network_packet.dst,
        network_packet.nxt,
        transport.sport,
        transport.dport,
    )


@dataclass
class Observation:
    """One parsed packet from one capture.

    ``direction`` and ``interface`` stay ``None`` unless the parsed link header
    actually carries the information; they must never be backfilled from a
    different collector.
    """

    capture: CaptureKind
    seq: int
    timestamp: float
    ip6_packet: ip6.IP6
    payload: bytes
    network_bytes: bytes
    direction: Direction = None
    interface: InterfaceGroup = None
    raw_direction_type: int = None

    @property
    def flow(self):
        return flow_key(self.ip6_packet)

    @property
    def network_bytes_len(self):
        return len(self.network_bytes)

    @property
    def transport_bytes(self):
        return self.network_bytes_len - ip6.IP6.__hdr_len__

    @property
    def payload_len(self):
        return len(self.payload)


@dataclass
class CaptureReconciliation:
    """Per-capture reconciliation result against the expected business flow."""

    kind: CaptureKind
    linktype: int
    observations: list = field(default_factory=list)
    expected_network_bytes: list = field(default_factory=list)

    @property
    def packet_count(self):
        return len(self.observations)

    @property
    def network_byte_total(self):
        return sum(item.network_bytes_len for item in self.observations)

    @property
    def payload_byte_total(self):
        return sum(item.payload_len for item in self.observations)

    @property
    def known_direction_count(self):
        return sum(1 for item in self.observations if item.direction is not None)

    @property
    def known_interface_count(self):
        return sum(1 for item in self.observations if item.interface is not None)


@dataclass
class MergedReport:
    """Aggregated view across every accepted capture."""

    reconciliations: list = field(default_factory=list)
    observations: list = field(default_factory=list)

    @property
    def capture_count(self):
        return len(self.reconciliations)

    @property
    def observation_count(self):
        return len(self.observations)

    @property
    def protocol_totals(self):
        """Protocol-level totals that are allowed to be summed across captures."""

        packets = len(self.observations)
        network_bytes = sum(item.network_bytes_len for item in self.observations)
        payload_bytes = sum(item.payload_len for item in self.observations)
        return {
            'next_header': ip.IP_PROTO_UDP,
            'ethertype': ethernet.ETH_TYPE_IP6,
            'packets': packets,
            'network_bytes': network_bytes,
            'payload_bytes': payload_bytes,
        }

    @property
    def direction_groups(self):
        """Only observations whose own link header exposes a direction."""

        groups = {}
        for item in self.observations:
            if item.direction is None:
                continue
            bucket = groups.setdefault(
                item.direction, {'packets': 0, 'network_bytes': 0, 'payload_bytes': 0}
            )
            bucket['packets'] += 1
            bucket['network_bytes'] += item.network_bytes_len
            bucket['payload_bytes'] += item.payload_len
        return groups

    @property
    def interface_groups(self):
        """Known interfaces plus an explicit bucket for unattributable records."""

        groups = {}
        for item in self.observations:
            key = item.interface.name if item.interface is not None else UNKNOWN_INTERFACE
            bucket = groups.setdefault(
                key,
                {
                    'index': item.interface.index if item.interface is not None else None,
                    'packets': 0,
                    'network_bytes': 0,
                    'payload_bytes': 0,
                },
            )
            bucket['packets'] += 1
            bucket['network_bytes'] += item.network_bytes_len
            bucket['payload_bytes'] += item.payload_len
        return groups

    @property
    def unattributed_interface_observations(self):
        return [item for item in self.observations if item.interface is None]

    @property
    def known_direction_observations(self):
        return [item for item in self.observations if item.direction is not None]
