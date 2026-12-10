"""P95 overhead check for offline Thrift replay batch classification.

Compares the new replay classification pass against the library's own
decoding/skipping entry over the same healthy multiplexed batch:

* baseline: one ``TBinaryProtocol`` over the concatenated capture, repeated
  ``read_message_begin`` + ``binary.skip(STRUCT)`` (the real parse entry,
  without report construction);
* replay:  ``thriftpy2.contrib.replay.classify_stream`` (position-tracked
  wire scanner + business report), both unfragmented and with small read
  chunks.

The task acceptance requires the healthy batch query P95 to grow by no more
than 20%. Run:  .venv/bin/python benchmark/replay_p95.py
"""

from __future__ import annotations

import argparse
import statistics
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from thriftpy2.contrib.replay import classify_stream  # noqa: E402
from thriftpy2.protocol.binary import (  # noqa: E402
    TBinaryProtocol,
    skip as binary_skip,
)
from thriftpy2.thrift import TMessageType, TType  # noqa: E402
from thriftpy2.transport.memory import TMemoryBuffer  # noqa: E402

ACTIVE = frozenset({"pricing", "legacy_order2"})
DEFAULT_BATCH_COUNT = 256


def complex_body(seed: int = 0) -> bytes:
    """Representative healthy args: scalar, string, list<i32>, nested struct."""
    return b"".join(
        (
            bytes([TType.I32]),
            struct.pack("!h", 1),
            struct.pack("!i", 42 + seed),
            bytes([TType.STRING]),
            struct.pack("!h", 2),
            struct.pack("!i", 5),
            b"hello",
            bytes([TType.LIST]),
            struct.pack("!h", 3),
            bytes([TType.I32]),
            struct.pack("!i", 8),
            struct.pack("!iiiiiiii", *range(seed, seed + 8)),
            bytes([TType.STRUCT]),
            struct.pack("!h", 4),
            bytes([TType.I64]),
            struct.pack("!h", 1),
            struct.pack("!q", 7_000 + seed),
            bytes([TType.STOP]),
            bytes([TType.STOP]),
        )
    )


def encode(name: str, seqid: int, body: bytes) -> bytes:
    buffer = TMemoryBuffer()
    protocol = TBinaryProtocol(buffer)
    protocol.write_message_begin(name, TMessageType.CALL, seqid)
    buffer.write(body)
    return buffer.getvalue()


def build_batch(count: int) -> bytes:
    return b"".join(
        encode("pricing:quote", seqid, complex_body(seqid % 97)) for seqid in range(1, count + 1)
    )


def percentile(values, percent: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((percent / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def time_batches(fn, batches, repeats) -> list[float]:
    fn(batches[0])  # warm up / exercise once
    samples = []
    for _ in range(repeats):
        for batch in batches:
            start = time.perf_counter()
            fn(batch)
            samples.append((time.perf_counter() - start) * 1000.0)
    return samples


def baseline_parse(stream: bytes) -> None:
    transport = TMemoryBuffer(stream)
    protocol = TBinaryProtocol(transport)
    while transport._pos < len(stream):  # pure TMemoryBuffer tracks _pos
        protocol.read_message_begin()
        binary_skip(transport, TType.STRUCT, 64)


def replay_wire(stream: bytes) -> None:
    classify_stream(stream, ACTIVE)


def replay_chunked(stream: bytes) -> None:
    classify_stream(stream, ACTIVE, chunk_size=7)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch-count", type=int, default=DEFAULT_BATCH_COUNT)
    parser.add_argument("--batches", type=int, default=24)
    parser.add_argument("--repeats", type=int, default=6)
    args = parser.parse_args()

    batch_count = args.batch_count
    batches = [build_batch(batch_count) for _ in range(args.batches)]
    total_bytes = len(batches[0])

    report = classify_stream(batches[0], ACTIVE)
    assert report.summary()["healthy"] == batch_count, report.summary()
    report_chunked = classify_stream(batches[0], ACTIVE, chunk_size=7)
    assert report_chunked.summary() == report.summary()

    baseline = time_batches(baseline_parse, batches, args.repeats)
    wire = time_batches(replay_wire, batches, args.repeats)
    chunked = time_batches(replay_chunked, batches, args.repeats)

    rows = [
        ("baseline real protocol+skip", baseline, True),
        ("replay wire report (cursor)", wire, True),
        ("replay chunk-emulation reader", chunked, False),
    ]
    base_p95 = percentile(baseline, 95)
    print(
        f"batch: {batch_count} healthy messages, "
        f"{total_bytes} bytes/batch; samples per mode: {len(baseline)}"
    )
    print(f"{'mode':34s} {'p50(ms)':>10s} {'p95(ms)':>10s} " f"{'p95 ratio':>10s}")
    ok = True
    for name, samples, gated in rows:
        p50 = statistics.median(samples)
        p95 = percentile(samples, 95)
        ratio = p95 / base_p95
        if name == rows[0][0]:
            flag = "baseline"
        elif gated:
            within = ratio <= 1.20
            ok = ok and within
            flag = "OK (<=20%)" if within else "OVER 20%"
        else:
            flag = "diagnostic (byte-read emulation)"
        print(f"{name:34s} {p50:10.3f} {p95:10.3f} {ratio:10.3f} {flag}")
    print("P95 budget (default replay vs baseline <= 1.20):", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
