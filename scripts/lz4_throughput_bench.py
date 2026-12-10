#!/usr/bin/env python3
"""Sequential read throughput bench for the LZ4 file interface.

Prints a single JSON object with throughput for a healthy multi-block file.
Used to compare the index-backed implementation against the pristine baseline.
"""
import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lz4.frame as lz4frame  # noqa: E402

MIB = 1024 * 1024
BLOCK_BYTES = 64 * 1024


def make_payload(kind, size):
    if kind == "random":
        return random.Random(20261209).randbytes(size)
    if kind == "pattern":
        unit = (b"preview-archive-block-%04d " % 0) * 64
        data = (unit * ((size // len(unit)) + 1))[:size]
        return data
    if kind == "text":
        words = (b"the quick brown fox jumps over the lazy dog; "
                 b"lz4 frame preview random access integrity check; ")
        return (words * ((size // len(words)) + 1))[:size]
    raise ValueError(kind)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--kind", choices=["random", "pattern", "text"], default="random")
    parser.add_argument("--size-mib", type=int, default=32)
    parser.add_argument("--chunk-kib", type=int, default=1024)
    parser.add_argument("--linked", type=int, default=1)
    parser.add_argument("--seek0", action="store_true")
    args = parser.parse_args()

    os.makedirs(args.workdir, exist_ok=True)
    size = args.size_mib * MIB
    payload = make_payload(args.kind, size)
    path = os.path.join(args.workdir, f"bench-{args.kind}-{args.size_mib}.lz4")
    with lz4frame.open(path, "wb", block_size=lz4frame.BLOCKSIZE_MAX64KB,
                       block_linked=bool(args.linked),
                       compression_level=lz4frame.COMPRESSIONLEVEL_MIN) as fp:
        for start in range(0, size, BLOCK_BYTES):
            fp.write(payload[start:start + BLOCK_BYTES])

    chunk = args.chunk_kib * 1024
    with lz4frame.open(path, "rb") as fp:
        if args.seek0:
            fp.seek(0)
        start = time.perf_counter()
        total = 0
        while True:
            data = fp.read(chunk)
            if not data:
                break
            total += len(data)
        elapsed = time.perf_counter() - start

    result = {
        "implementation": os.path.realpath(lz4frame.__file__),
        "kind": args.kind, "size_mib": args.size_mib,
        "chunk_kib": args.chunk_kib, "linked": bool(args.linked),
        "seek0": args.seek0, "bytes": total, "seconds": elapsed,
        "mib_per_second": total / elapsed / MIB,
    }
    print("BENCH_RESULT " + json.dumps(result))


if __name__ == "__main__":
    main()
