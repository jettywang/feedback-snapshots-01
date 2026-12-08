"""Subprocess probe for multi-decompression memory and throughput.

Runs a single batch decompression in a fresh interpreter so the resident set
size delta reflects only this operation. Prints a single line of key=value
pairs that the driving test parses. Intentionally has no test dependencies so
it can be launched directly with ``sys.executable``.
"""

import json
import resource
import sys
import time

import zstandard as zstd


def main():
    threads = int(sys.argv[1])
    target = 48 * 1024 * 1024  # 48 MiB total decompressed payload
    frame_len = 256 * 1024
    count = target // frame_len

    # Deterministic, moderately compressible content.
    cctx = zstd.ZstdCompressor(level=3)
    raws = []
    for i in range(count):
        x = 1234567 + i
        data = bytearray()
        while len(data) < frame_len:
            x = (1103515245 * x + 12345) & 0x7FFFFFFF
            data.append(65 + (x % 52) if (x & 7) else (x & 0xFF))
        raws.append(bytes(data[:frame_len]))

    frames = [cctx.compress(raw) for raw in raws]
    assert sum(map(len, raws)) == target

    dctx = zstd.ZstdDecompressor()

    def rss_mib():
        # On macOS ru_maxrss is in bytes; on Linux it is in kilobytes.
        raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "darwin":
            return raw / (1024 * 1024)
        return raw / 1024

    base = rss_mib()
    start = time.perf_counter()
    result = dctx.multi_decompress_to_buffer(frames, threads=threads)
    elapsed = time.perf_counter() - start
    peak = rss_mib()

    for i in range(count):
        if result[i].tobytes() != raws[i]:
            print(json.dumps({"ok": False, "reason": f"mismatch at {i}"}))
            return 1

    throughput = target / elapsed / (1024 * 1024)
    print(
        json.dumps(
            {
                "ok": True,
                "threads": threads,
                "extra_rss_mib": peak - base,
                "throughput_mib_s": throughput,
                "raw_mib": target / (1024 * 1024),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
