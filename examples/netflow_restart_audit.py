# -*- coding: utf-8 -*-
"""Offline audit of exporter restart / flow loss from dpkt-parsed NetFlow v5.

The audit is driven only by header fields that dpkt exposes on
``dpkt.netflow.Netflow5``: version, count, sys_uptime, unix_sec, unix_nsec,
flow_sequence, engine_type and engine_id.  Two fictional exporter traces are
built as real NetFlow v5 datagrams, parsed back with dpkt, and then classified
per exporter.

Identity rule: the exporter identity is supplied by the offline caller and is
passed into :func:`classify` explicitly.  The UDP/IP source address of the
captured packet is never trusted as identity; state is keyed by the caller
provided id only.

When time and sequence evidence contradict each other and a restart, a counter
rollover or a late record cannot be told apart, the raw parsed fields are kept
unchanged and the row is marked ``REVIEW`` instead of being silently repaired.

Run ``python examples/netflow_restart_audit.py`` to execute the built-in
repeatable self-check, or add ``--markdown`` to also emit the review table.
"""
from __future__ import absolute_import
from __future__ import print_function

import argparse
import struct

from dpkt.netflow import Netflow5

MOD32 = 1 << 32
HALF32 = 1 << 31
NF5_RECORD_LEN = 48

# Classification labels.
BASELINE = 'BASELINE'
OK = 'OK'
LOSS = 'LOSS'
RESTART = 'RESTART'
LATE_OR_REORDERED = 'LATE_OR_REORDERED'
DUPLICATE = 'DUPLICATE'
SEQ_WRAP = 'SEQ_WRAP'
UPTIME_WRAP = 'UPTIME_WRAP'
REVIEW = 'REVIEW'

# Labels that legitimately advance the per-exporter anchor.
ANCHOR_LABELS = (BASELINE, OK, LOSS, RESTART, SEQ_WRAP, UPTIME_WRAP)


def u32_delta(previous, current):
    """Modular distance ``current - previous`` between two uint32 counters."""
    return (current - previous) % MOD32


class Observation(object):
    """One exported datagram, with every field taken from dpkt parsing."""

    __slots__ = ('exporter_id', 'order', 'version', 'count', 'sys_uptime',
                 'unix_sec', 'unix_nsec', 'flow_sequence', 'engine_type',
                 'engine_id')

    def __init__(self, exporter_id, order, nf):
        self.exporter_id = exporter_id
        self.order = order
        self.version = nf.version
        self.count = nf.count
        self.sys_uptime = nf.sys_uptime
        self.unix_sec = nf.unix_sec
        self.unix_nsec = nf.unix_nsec
        self.flow_sequence = nf.flow_sequence
        self.engine_type = nf.engine_type
        self.engine_id = nf.engine_id

    def key_tuple(self):
        return (self.version, self.count, self.sys_uptime, self.unix_sec,
                self.unix_nsec, self.flow_sequence, self.engine_type,
                self.engine_id)


class Verdict(object):
    """Conclusion for one datagram relative to the exporter's anchor."""

    __slots__ = ('label', 'missing_flows', 'delta_seq', 'delta_uptime',
                 'time_regressed', 'note')

    def __init__(self, label, missing_flows=0, delta_seq=None,
                 delta_uptime=None, time_regressed=False, note=''):
        self.label = label
        self.missing_flows = missing_flows
        self.delta_seq = delta_seq
        self.delta_uptime = delta_uptime
        self.time_regressed = time_regressed
        self.note = note


def build_and_parse(exporter_id, order, count, sys_uptime, unix_sec,
                    unix_nsec, flow_sequence, engine_type, engine_id):
    """Build a NetFlow v5 datagram and return an Observation parsed by dpkt.

    Records are zero padded; the audit only relies on header fields, but the
    round trip proves the values really come out of dpkt's parser.
    """
    # version H, count H, sys_uptime I, unix_sec I, unix_nsec I,
    # flow_sequence I, engine_type B, engine_id B, reserved H -> 24 bytes.
    header = struct.pack(
        '!HHIIIIBBH', 5, count, sys_uptime, unix_sec, unix_nsec,
        flow_sequence, engine_type, engine_id, 0)
    if len(header) != Netflow5.__hdr_len__:
        raise AssertionError('header length mismatch: got %d, expected %d'
                             % (len(header), Netflow5.__hdr_len__))
    datagram = header + (b'\x00' * NF5_RECORD_LEN) * count
    nf = Netflow5(datagram)
    if bytes(nf) != datagram:
        raise AssertionError('dpkt round trip changed the datagram bytes')
    if nf.count != count or nf.flow_sequence != flow_sequence:
        raise AssertionError('dpkt did not parse back the supplied fields')
    return Observation(exporter_id, order, nf)


def classify(anchor, current):
    """Classify ``current`` against the previous anchor for one exporter.

    ``anchor`` is the last datagram that advanced the exporter's counters
    (late, duplicate and review rows never replace it).  ``None`` means this is
    the first datagram observed for the caller-provided exporter identity.
    """
    if anchor is None:
        return Verdict(BASELINE, note='first datagram for this exporter; '
                                      'no neighbour to compare')

    delta_seq = u32_delta(anchor.flow_sequence, current.flow_sequence)
    delta_uptime = u32_delta(anchor.sys_uptime, current.sys_uptime)
    time_regressed = ((current.unix_sec, current.unix_nsec)
                      < (anchor.unix_sec, anchor.unix_nsec))
    seq_backward = delta_seq > HALF32
    uptime_dropped = delta_uptime > HALF32
    expected_seq = anchor.count

    if current.key_tuple() == anchor.key_tuple():
        return Verdict(DUPLICATE, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='identical parsed header tuple; datagram observed '
                            'again, no new flows')

    # Backward sequence plus a regressed export clock means the datagram
    # belongs to an already observed window and simply arrived late.
    if seq_backward and time_regressed:
        return Verdict(LATE_OR_REORDERED, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='sequence inside an already observed window and '
                            'export time regressed; not counted as loss')

    # Uptime rollback together with a sequence reset while the wall clock kept
    # advancing is the reliable restart signature.
    if uptime_dropped and seq_backward:
        return Verdict(RESTART, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='sys_uptime rollback and flow_sequence reset '
                            'while the export clock advanced')

    # From here on the evidence is ambiguous: retain raw fields and flag.
    if uptime_dropped:
        return Verdict(REVIEW, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='uptime rollback with a forward sequence; '
                            'restart vs uptime rollover plus loss cannot be '
                            'separated; raw fields retained')

    if seq_backward:
        return Verdict(REVIEW, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='sequence regressed while clocks advanced; '
                            'contradictory evidence; raw fields retained')

    if delta_seq == 0:
        return Verdict(REVIEW, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='zero sequence advance without an identical '
                            'tuple; malformed or ambiguous; raw fields '
                            'retained')

    crossed_seq_wrap = current.flow_sequence < anchor.flow_sequence
    crossed_uptime_wrap = current.sys_uptime < anchor.sys_uptime
    if delta_seq == expected_seq:
        if crossed_seq_wrap:
            label = SEQ_WRAP
            note = ('sequence crossed the uint32 boundary; modular advance '
                    'matches count, no loss')
        elif crossed_uptime_wrap:
            label = UPTIME_WRAP
            note = ('sys_uptime crossed the uint32 boundary with a small '
                    'modular delta; sequence advance still matches count, '
                    'no restart and no loss')
        else:
            label = OK
            note = 'sequence advance matches the declared record count'
        return Verdict(label, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed, note=note)

    if delta_seq < expected_seq:
        return Verdict(REVIEW, delta_seq=delta_seq,
                       delta_uptime=delta_uptime,
                       time_regressed=time_regressed,
                       note='sequence advanced by fewer flows than the header '
                            'declares; malformed or ambiguous; raw fields '
                            'retained')

    missing = delta_seq - expected_seq
    note = 'uptime and time monotonic; gap exceeds the declared record count'
    if crossed_seq_wrap:
        note += '; gap crosses the uint32 sequence boundary'
    if crossed_uptime_wrap:
        note += '; uptime crosses the uint32 boundary as well'
    return Verdict(LOSS, missing_flows=missing, delta_seq=delta_seq,
                   delta_uptime=delta_uptime, time_regressed=time_regressed,
                   note=note)


def fictional_trace_a():
    """First fictional exporter: loss, restart, late copy, duplicate, review."""
    exporter_id = 'EXP-A (identity supplied by offline caller)'
    rows = [
        # order, count, sys_uptime, unix_sec, unix_nsec, flow_sequence,
        # engine_type, engine_id
        (1, 5, 10000, 1000, 100000, 100, 1, 11),
        (2, 5, 15000, 1001, 200000, 105, 1, 11),
        # Gap: seq advances by 8 while only 5 flows are declared -> 3 missing.
        (3, 5, 20000, 1002, 300000, 113, 1, 11),
        # Restart: uptime collapses and seq resets while wall clock advances.
        (4, 5, 500, 1010, 400000, 2, 1, 11),
        (5, 5, 5500, 1011, 500000, 7, 1, 11),
        # Late copy: seq inside the post-restart window, export clock back.
        (6, 5, 4000, 1009, 600000, 4, 1, 11),
        # Exact duplicate of order 5.
        (7, 5, 5500, 1011, 500000, 7, 1, 11),
        # Ambiguous: uptime drops but seq keeps moving forward -> REVIEW.
        (8, 5, 900, 1012, 700000, 16, 1, 11),
    ]
    return [build_and_parse(exporter_id, *row) for row in rows]


def fictional_trace_b():
    """Second fictional exporter: sequence wrap, uptime wrap, restart, loss."""
    exporter_id = 'EXP-B (identity supplied by offline caller)'
    rows = [
        (1, 5, 4294965000, 2000, 100000, 4294967290, 2, 22),
        (2, 5, 4294966000, 2001, 200000, 4294967295, 2, 22),
        # Late copy of an already observed window; does not move the anchor.
        (3, 5, 4294965500, 2000, 500000, 4294967292, 2, 22),
        # flow_sequence crosses 2^32 with an exact +count modular advance.
        (4, 5, 4294967000, 2002, 300000, 4, 2, 22),
        # sys_uptime crosses 2^32: raw value drops near zero while its modular
        # advance stays small (100 ms) and seq still advances by count.
        (5, 5, 100, 2003, 400000, 9, 2, 22),
        (6, 5, 1100, 2004, 500000, 14, 2, 22),
        # Genuine restart: uptime resets low AND seq resets, wall clock ahead.
        (7, 5, 200, 2005, 600000, 2, 2, 22),
        # Loss after restart: seq jumps by more than the declared count.
        (8, 5, 5000, 2006, 700000, 15, 2, 22),
    ]
    return [build_and_parse(exporter_id, *row) for row in rows]


def run_audit(observations):
    """State machine keyed strictly by the caller-provided exporter id."""
    anchors = {}
    results = []
    for obs in observations:
        verdict = classify(anchors.get(obs.exporter_id), obs)
        results.append((obs, verdict))
        if verdict.label in ANCHOR_LABELS:
            anchors[obs.exporter_id] = obs
    return results


def expected_labels():
    return {
        ('EXP-A (identity supplied by offline caller)', 1): BASELINE,
        ('EXP-A (identity supplied by offline caller)', 2): OK,
        ('EXP-A (identity supplied by offline caller)', 3): LOSS,
        ('EXP-A (identity supplied by offline caller)', 4): RESTART,
        ('EXP-A (identity supplied by offline caller)', 5): OK,
        ('EXP-A (identity supplied by offline caller)', 6): LATE_OR_REORDERED,
        ('EXP-A (identity supplied by offline caller)', 7): DUPLICATE,
        ('EXP-A (identity supplied by offline caller)', 8): REVIEW,
        ('EXP-B (identity supplied by offline caller)', 1): BASELINE,
        ('EXP-B (identity supplied by offline caller)', 2): OK,
        ('EXP-B (identity supplied by offline caller)', 3): LATE_OR_REORDERED,
        ('EXP-B (identity supplied by offline caller)', 4): SEQ_WRAP,
        ('EXP-B (identity supplied by offline caller)', 5): UPTIME_WRAP,
        ('EXP-B (identity supplied by offline caller)', 6): OK,
        ('EXP-B (identity supplied by offline caller)', 7): RESTART,
        ('EXP-B (identity supplied by offline caller)', 8): LOSS,
    }


def self_check(results):
    expected = expected_labels()
    for obs, verdict in results:
        key = (obs.exporter_id, obs.order)
        if expected[key] != verdict.label:
            raise AssertionError(
                '%s order %d: expected %s got %s'
                % (obs.exporter_id, obs.order, expected[key], verdict.label))
    loss_by_row = dict(((obs.exporter_id, obs.order), verdict.missing_flows)
                       for obs, verdict in results)
    assert loss_by_row[(
        'EXP-A (identity supplied by offline caller)', 3)] == 3
    assert loss_by_row[(
        'EXP-B (identity supplied by offline caller)', 8)] == 8
    assert sum(1 for _, v in results if v.label == REVIEW) == 1
    assert sum(1 for _, v in results
               if v.label == LATE_OR_REORDERED) == 2
    assert sum(1 for _, v in results if v.label == RESTART) == 2
    # REVIEW rows must retain the raw parsed values untouched.
    for obs, verdict in results:
        if verdict.label == REVIEW:
            assert obs.flow_sequence == 16 and obs.sys_uptime == 900


def format_text_table(results):
    header = ('exporter | # | ver | cnt | sys_uptime | unix_sec.nsec | '
              'flow_seq | d_seq mod2^32 | d_uptime mod2^32 | time_back | '
              'missing | label | note')
    lines = [header, '-' * len(header)]
    for obs, v in results:
        lines.append('{id} | {order} | {ver} | {cnt} | {up} | {s}.{ns} | '
                     '{seq} | {dseq} | {dup} | {back} | {miss} | {label} | '
                     '{note}'.format(
                         id=obs.exporter_id.split(' ')[0], order=obs.order,
                         ver=obs.version, cnt=obs.count, up=obs.sys_uptime,
                         s=obs.unix_sec, ns=obs.unix_nsec,
                         seq=obs.flow_sequence, dseq=v.delta_seq,
                         dup=v.delta_uptime, back=v.time_regressed,
                         miss=v.missing_flows, label=v.label, note=v.note))
    return '\n'.join(lines)


def format_markdown_table(results):
    lines = [
        '| exporter | order | version | count | sys_uptime | unix_sec | '
        'unix_nsec | flow_sequence | d_seq (mod 2^32) | d_uptime (mod 2^32) '
        '| time regressed | missing flows | label | conclusion |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | '
        '--- | --- | --- |',
    ]
    for obs, v in results:
        lines.append(
            '| {id} | {order} | {ver} | {cnt} | {up} | {s} | {ns} | {seq} | '
            '{dseq} | {dup} | {back} | {miss} | {label} | {note} |'.format(
                id=obs.exporter_id.split(' ')[0], order=obs.order,
                ver=obs.version, cnt=obs.count, up=obs.sys_uptime,
                s=obs.unix_sec, ns=obs.unix_nsec, seq=obs.flow_sequence,
                dseq=v.delta_seq, dup=v.delta_uptime,
                back=str(v.time_regressed).lower(), miss=v.missing_flows,
                label=v.label, note=v.note))
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--markdown', action='store_true',
                        help='also print the audit table as Markdown')
    args = parser.parse_args()

    observations = fictional_trace_a() + fictional_trace_b()
    results = run_audit(observations)
    self_check(results)

    print('self-check OK: %d datagrams, %d exporters, all labels match'
          % (len(results), 2))
    print('')
    if args.markdown:
        print(format_markdown_table(results))
    else:
        print(format_text_table(results))


if __name__ == '__main__':
    main()
