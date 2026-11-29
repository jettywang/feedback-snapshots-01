"""Offline acceptance fixtures for merging loopback and Linux cooked captures.

The package builds three synthetic single-linktype pcap files carrying the same
IPv6 business flow, parses each link container with dpkt, reconciles the network
layer bytes per capture and merges the protocol statistics without inventing
direction or interface evidence that a capture does not carry.
"""

from .model import (
    CaptureKind,
    Direction,
    InterfaceGroup,
    Observation,
    TrafficDatagram,
    UNKNOWN_INTERFACE,
    build_business_flow,
    flow_key,
)
from .capture_builder import build_captures
from .reconcile import (
    ReconciliationError,
    MergedReport,
    parse_capture,
    reconcile_capture,
    merge_reports,
    assert_report_invariants,
)

__all__ = (
    'CaptureKind',
    'Direction',
    'InterfaceGroup',
    'Observation',
    'TrafficDatagram',
    'UNKNOWN_INTERFACE',
    'build_business_flow',
    'flow_key',
    'build_captures',
    'ReconciliationError',
    'MergedReport',
    'parse_capture',
    'reconcile_capture',
    'merge_reports',
    'assert_report_invariants',
)
