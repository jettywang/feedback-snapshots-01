"""Audit what a Snoop preview hides against what is really on disk.

The platform preview renders only the leading ``PREVIEW_OCTETS`` of each
record.  This script answers the investigator's question for every frame: are
the unseen bytes still in the capture (a preview-only clip) or did the
collector never store them (capture-time truncation / dropped frames)?

Frames and the gaps between them are printed in the original capture order.
The cumulative drops counter is treated as evidence about an interval only;
it is never used to invent content for a frame that does not exist.
"""
import os

import dpkt.snoop as snoop


def _data_path(name):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        'data', name)


def audit_report(path):
    """Return the ordered, human-readable audit lines for one snoop file."""
    lines = []
    lines.append('snoop capture: %s' % path)
    lines.append(
        'preview window: first %d stored octets of each record'
        % snoop.PREVIEW_OCTETS)
    lines.append('')

    with open(path, 'rb') as fh:
        rows = list(snoop.iter_audit(snoop.Reader(fh)))

    for row in rows:
        if isinstance(row, snoop.IntervalAudit):
            if row.status == snoop.INTERVAL_CAPTURE_DROPS:
                lines.append(
                    '  [%s] collector dropped %d frame(s) here; no records '
                    'exist and none can be reconstructed'
                    % (row.position, row.drop_delta))
            else:
                lines.append(
                    '  [%s] unobserved interval: no record and no drop '
                    'evidence, contents unknown' % row.position)
            continue

        line = (
            '  frame #%d  wire=%d  stored=%d  record=%d  preview=[%d,%d)'
            % (row.index, row.orig_len, row.incl_len, row.rec_len,
               row.preview_start, row.preview_end))
        if row.status == snoop.FRAME_CAPTURE_TRUNCATED:
            line += (
                '  CAPTURE-TRUNCATED (%d wire octets were never stored)'
                % row.unsaved_len)
        elif row.status == snoop.FRAME_PREVIEW_CLIPPED:
            line += (
                '  preview-clip (%d stored octets hidden, still on disk)'
                % row.stored_hidden_len)
        else:
            line += '  fully visible'
        lines.append(line)

    return '\n'.join(lines)


def test():
    """Print the audit for both committed sample captures."""
    for name in ('snoop_preview_clip.snoop', 'snoop_capture_gap.snoop'):
        print(audit_report(_data_path(name)))
        print('')


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        print(audit_report(sys.argv[1]))
    else:
        test()
