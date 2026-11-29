"""Synthetic single-linktype pcap fixtures for the offline acceptance run.

Each file carries the same IPv6 business flow but exactly one link container:

* loopback (DLT_NULL): BSD null header, once big-endian and once little-endian;
* Linux cooked v1 (DLT_LINUX_SLL): 16-byte SLL header with a packet type;
* Linux cooked v2 (DLT_LINUX_SLL2): 20-byte SLL2 header with packet type and
  a 1-based interface index.

The pcap *file* endianness is left to dpkt's Writer (host order); the loopback
byte-order coverage required by the audit concerns the 4-byte null family
field inside the frames.
"""

import os
import struct

from dpkt import arp, ethernet, loopback, pcap, sll, sll2

from .model import (
    CaptureKind,
    SLL2_INTERFACE_INDEX,
    SLL_TYPE_SENT_BY_US,
    SLL_TYPE_TO_US,
    TrafficDatagram,
    build_business_flow,
)

# DLT_NULL/BSD uses AF_INET6 = 30; dpkt.Loopback also accepts 24/28, but 30 is
# the value the existing loopback parser tests exercise for IPv6.
LOOPBACK_AF_INET6 = 30

CAPTURE_SPECS = (
    (CaptureKind.LOOPBACK, 'loopback_endian.pcap', pcap.DLT_NULL),
    (CaptureKind.COOKED_V1, 'linux_sll_v1.pcap', pcap.DLT_LINUX_SLL),
    (CaptureKind.COOKED_V2, 'linux_sll_v2.pcap', pcap.DLT_LINUX_SLL2),
)


def _loopback_frame(datagram, big_endian):
    """Wrap the network-layer bytes in a BSD null header of either endianness."""

    header = struct.pack('>I' if big_endian else '<I', LOOPBACK_AF_INET6)
    return header + datagram.network_bytes


def _cooked_v1_frame(datagram):
    packet_type = (
        SLL_TYPE_SENT_BY_US
        if datagram.direction.value == 'outbound'
        else SLL_TYPE_TO_US
    )
    header = sll.SLL(
        type=packet_type,
        hrd=arp.ARP_HRD_ETH,
        hlen=6,
        hdr=b'\x00' * 8,
        ethtype=ethernet.ETH_TYPE_IP6,
    )
    header.data = datagram.network_bytes
    return bytes(header)


def _cooked_v2_frame(datagram):
    packet_type = (
        SLL_TYPE_SENT_BY_US
        if datagram.direction.value == 'outbound'
        else SLL_TYPE_TO_US
    )
    header = sll2.SLL2(
        ethtype=ethernet.ETH_TYPE_IP6,
        mbz=0,
        intindex=SLL2_INTERFACE_INDEX,
        hrd=arp.ARP_HRD_ETH,
        type=packet_type,
        hlen=6,
        hdr=b'\x00' * 8,
    )
    header.data = datagram.network_bytes
    return bytes(header)


def _frame_for(kind, datagram):
    if kind is CaptureKind.LOOPBACK:
        # The two datagrams intentionally differ in null-header byte order.
        return _loopback_frame(datagram, big_endian=(datagram.seq == 0))
    if kind is CaptureKind.COOKED_V1:
        return _cooked_v1_frame(datagram)
    if kind is CaptureKind.COOKED_V2:
        return _cooked_v2_frame(datagram)
    raise ValueError('unsupported capture kind: %r' % (kind,))


def build_captures(out_dir, flow=None):
    """Write the three pcap files and return a map of kind -> absolute path."""

    if flow is None:
        flow = build_business_flow()
    os.makedirs(out_dir, exist_ok=True)
    paths = {}
    for kind, filename, linktype in CAPTURE_SPECS:
        path = os.path.join(out_dir, filename)
        with open(path, 'wb') as fileobj:
            writer = pcap.Writer(fileobj, linktype=linktype)
            for datagram in flow:
                writer.writepkt_time(_frame_for(kind, datagram), datagram.timestamp)
            writer.close()
        paths[kind] = path
    return paths


def expected_linktype(kind):
    for candidate, _filename, linktype in CAPTURE_SPECS:
        if candidate is kind:
            return linktype
    raise KeyError(kind)
