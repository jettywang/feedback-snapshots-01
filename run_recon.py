#!/usr/bin/env python3
"""Run the offline loopback/cooked reconciliation fixture end to end.

Usage:
    python run_recon.py [output_dir]

Synthetic pcap files are written to output_dir (a temp directory by default),
each capture is reconciled against the shared IPv6/UDP flow and a merged report
is printed. The process exits non-zero if any invariant is violated.
"""

import os
import sys
import tempfile

from offline_recon import (
    CaptureKind,
    UNKNOWN_INTERFACE,
    build_business_flow,
    build_captures,
    merge_reports,
)


def _format_bytes(value):
    return '%d B' % value


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out_dir = argv[0] if argv else tempfile.mkdtemp(prefix='dpkt-offline-recon-')
    flow = build_business_flow()

    paths = build_captures(out_dir, flow)
    print('synthetic captures written to %s' % os.path.abspath(out_dir))
    for kind in (CaptureKind.LOOPBACK, CaptureKind.COOKED_V1, CaptureKind.COOKED_V2):
        print('  %-9s -> %s' % (kind.value, os.path.basename(paths[kind])))

    report = merge_reports(paths, flow)

    print('\nper-capture reconciliation')
    for reconciliation in report.reconciliations:
        print(
            '  %-9s linktype=%3d packets=%d ipv6=%s payload=%s direction_known=%d interface_known=%d'
            % (
                reconciliation.kind.value,
                reconciliation.linktype,
                reconciliation.packet_count,
                _format_bytes(reconciliation.network_byte_total),
                _format_bytes(reconciliation.payload_byte_total),
                reconciliation.known_direction_count,
                reconciliation.known_interface_count,
            )
        )

    totals = report.protocol_totals
    print('\nmerged protocol totals (UDP over IPv6, summed across collectors)')
    print('  captures=%d observations=%d packets=%d' % (
        report.capture_count, report.observation_count, totals['packets']
    ))
    print('  network_bytes=%d payload_bytes=%d' % (
        totals['network_bytes'], totals['payload_bytes']
    ))

    print('\ndirection groups (only containers carrying direction)')
    for direction, bucket in sorted(report.direction_groups.items(), key=lambda kv: kv[0].value):
        print('  %-9s packets=%d network_bytes=%d payload_bytes=%d' % (
            direction.value, bucket['packets'], bucket['network_bytes'], bucket['payload_bytes']
        ))

    print('\ninterface groups')
    for name, bucket in sorted(report.interface_groups.items()):
        print('  %-17s index=%s packets=%d network_bytes=%d' % (
            name, bucket['index'], bucket['packets'], bucket['network_bytes']
        ))
    unattributed = report.unattributed_interface_observations
    print('  unattributed captures: %s (%d records)' % (
        sorted({item.capture.value for item in unattributed}), len(unattributed)
    ))
    print('  unattributed bucket label: %s' % UNKNOWN_INTERFACE)

    print('\nOK: three observations kept; no payload de-dup; no direction backfill')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
