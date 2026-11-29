"""
Review an in-memory pcap capture in batches with dpkt.pcap.ReviewReader.

No external files are read: the capture is built in memory, the review
aborts at a fixed record index, resumes to completion, and the result is
verified against a plain full traversal of the same capture.
"""
from dpkt.compat import BytesIO
from dpkt.pcap import Reader, ReviewReader, Writer

RECORDS = 5
ABORT_AT = 2  # fixed record index at which the batch review stops


def build_capture(count=RECORDS):
    """Build a pcap stream in memory; nothing is read from disk."""
    fobj = BytesIO()
    writer = Writer(fobj)
    for i in range(count):
        writer.writepkt(bytes(bytearray([i])) * (i + 1), ts=float(i))
    return fobj.getvalue()


def main():
    data = build_capture()

    # reference: plain full traversal of the whole capture
    expected = list(Reader(BytesIO(data)))

    reader = ReviewReader(BytesIO(data))
    reviewed = []

    def audit(ts, pkt):
        # stop the batch once the fixed record index is reached
        if len(reviewed) == ABORT_AT:
            return False
        reviewed.append((ts, pkt))

    # first batch: the callback stops midway at record #ABORT_AT
    reader.dispatch(0, audit)
    print('after abort :', reader.explain())
    assert reader.stop_reason == ReviewReader.STOP_ABORTED
    assert reader.pending is not None and reader.pending.index == ABORT_AT

    # resume: the read-but-unconfirmed record is re-delivered first,
    # then the rest of the capture is walked to the end
    reviewed.extend(list(reader))
    print('after resume:', reader.explain())
    assert reader.stop_reason == ReviewReader.STOP_EOF
    assert reader.pending is None

    # abort + resume covers exactly the same records as a full traversal
    assert reviewed == expected
    print('OK: abort/resume review matches full traversal (%d records)' % len(expected))


if __name__ == '__main__':
    main()
