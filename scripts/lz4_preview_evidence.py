#!/usr/bin/env python3
"""End-to-end preview evidence for the LZ4 file interface.

This script exercises the offline-archive preview scenario from the task and
persists the observable terminal facts: the position returned after each
``seek``, the real bytes returned by each ``read`` (length, SHA-256 and a hex
prefix, plus full hex for small preview windows), and the exact error result
for damaged ranges.  It also measures the many-jump RSS budget and healthy
sequential throughput.

Usage:
    python scripts/lz4_preview_evidence.py --out evidence/preview-evidence.json
    python scripts/lz4_preview_evidence.py --rss-worker ARCHIVE MODE SIZE JUMPS
"""

import argparse
import hashlib
import io
import json
import os
import random
import resource
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lz4.frame as lz4frame  # noqa: E402

MIB = 1024 * 1024
BLOCK_BYTES = 64 * 1024
SEED = 20261209


class Recorder:
    def __init__(self):
        self.events = []
        self.lines = []

    def log(self, message):
        print(message)
        self.lines.append(message)

    def event(self, kind, **payload):
        payload["kind"] = kind
        self.events.append(payload)
        return payload


def digest(data):
    return {
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "hex_prefix": data[:32].hex(),
        "hex_full": data.hex() if len(data) <= 128 else None,
    }


def build_sample(path, size, linked=False, block_checksum=False):
    payload = random.Random(SEED).randbytes(size)
    with lz4frame.open(
        path, "wb",
        block_size=lz4frame.BLOCKSIZE_MAX64KB,
        block_linked=linked,
        block_checksum=block_checksum,
        compression_level=lz4frame.COMPRESSIONLEVEL_MIN,
    ) as fp:
        for start in range(0, size, BLOCK_BYTES):
            fp.write(payload[start:start + BLOCK_BYTES])
    return payload


def walk_blocks(blob):
    flg = blob[4]
    header_len = 7 + (8 if flg & 0x04 else 0) + (4 if flg & 0x01 else 0)
    pos = header_len
    blocks = []
    while True:
        field = int.from_bytes(blob[pos:pos + 4], "little")
        off = pos
        size = field & 0x7FFFFFFF
        pos += 4
        if size == 0:
            break
        data_off = pos
        pos += size + (4 if flg & 0x10 else 0)
        blocks.append((off, data_off, size))
    return blocks


def record_preview(rec, fp, label, offset, length, expected):
    entry = {"label": label, "requested_offset": offset, "length": length}
    try:
        returned_pos = fp.seek(offset, io.SEEK_SET)
        entry["seek_returned_position"] = returned_pos
        data = fp.read(length)
        entry["read"] = digest(data)
        entry["matches_reference"] = data == expected[offset:offset + length]
        entry["tell_after_read"] = fp.tell()
        rec.event("preview", **entry)
        rec.log(
            f"[preview] {label}: seek({offset}) -> {returned_pos}; "
            f"read {len(data)}B sha={entry['read']['sha256'][:16]} "
            f"match={entry['matches_reference']} tell={entry['tell_after_read']}"
        )
        return data
    except Exception as exc:  # noqa: BLE001 - recorded as evidence
        entry["error"] = {"type": type(exc).__name__, "message": str(exc)}
        rec.event("preview_error", **entry)
        rec.log(
            f"[preview] {label}: seek/read at {offset} RAISED "
            f"{type(exc).__name__}: {str(exc)[:200]}"
        )
        return None


def run_functional(rec, workdir):
    size = 16 * MIB
    path = os.path.join(workdir, "preview-sample.lz4")
    rec.log(f"building deterministic sample: {size} bytes payload, "
            f"64KiB blocks, block_linked=False")
    payload = build_sample(path, size, linked=False)
    blob = open(path, "rb").read()
    blocks = walk_blocks(blob)
    rec.event("sample", path=path, payload_size=size, frame_bytes=len(blob),
              block_count=len(blocks),
              lz4_version=lz4frame.lz4.library_version_string())

    intervals = [
        ("tail-first", size - 200_000 + 17, 4096),
        ("final-byte-window", size - BLOCK_BYTES - 7, 4096),
        ("return-to-head", 0, 8192),
        ("middle", 12_345_678, 12_000),
        ("same-tail-again", size - 200_000 + 17, 4096),
        ("head-again", 0, 8192),
        ("same-middle-again", 12_345_678, 12_000),
    ]
    with lz4frame.open(path, "rb") as fp:
        for label, offset, length in intervals:
            record_preview(rec, fp, label, offset, length, payload)
        fp.seek(0)
        sequential = fp.readall()
        rec.event("sequential_full_read", matches=sequential == payload,
                  length=len(sequential), sha256=hashlib.sha256(sequential).hexdigest())
        rec.log(f"[sequential] readall {len(sequential)}B matches={sequential == payload}")

    # Corruption 1: block checksum-protected frame, flip a byte in a middle block.
    csum_path = os.path.join(workdir, "preview-csum.lz4")
    build_sample(csum_path, size, linked=False, block_checksum=True)
    csum_blob = bytearray(open(csum_path, "rb").read())
    csum_blocks = walk_blocks(bytes(csum_blob))
    k = len(csum_blocks) // 2
    _hdr, data_off, _bsize = csum_blocks[k]
    csum_blob[data_off + 8] ^= 0xFF
    bad_csum = os.path.join(workdir, "preview-csum-corrupt.lz4")
    open(bad_csum, "wb").write(csum_blob)
    rec.log(f"corrupting checksum-protected block #{k} at payload offset {data_off + 8}")
    with lz4frame.open(bad_csum, "rb") as fp:
        record_preview(rec, fp, "corrupt-csum-pre-damage",
                       (k - 3) * BLOCK_BYTES + 17, 4096, payload)
        record_preview(rec, fp, "corrupt-csum-post-damage",
                       (k + 3) * BLOCK_BYTES + 29, 4096, payload)
        record_preview(rec, fp, "corrupt-csum-damaged-range",
                       k * BLOCK_BYTES, BLOCK_BYTES, payload)
        record_preview(rec, fp, "corrupt-csum-recovery-head", 0, 4096, payload)
        record_preview(rec, fp, "corrupt-csum-recovery-late",
                       (k + 5) * BLOCK_BYTES, 4096, payload)

    # Corruption 2: truncate inside a middle block.
    trunc_blob = blob[:blocks[k][1] + blocks[k][2] // 4]
    trunc_path = os.path.join(workdir, "preview-truncated.lz4")
    open(trunc_path, "wb").write(trunc_blob)
    rec.log(f"truncating frame inside block #{k} to {len(trunc_blob)} bytes")
    with lz4frame.open(trunc_path, "rb") as fp:
        record_preview(rec, fp, "trunc-pre-cut",
                       (k - 2) * BLOCK_BYTES + 100, 4096, payload)
        record_preview(rec, fp, "trunc-cut-block",
                       k * BLOCK_BYTES, BLOCK_BYTES, payload)
        record_preview(rec, fp, "trunc-adjacent-prior",
                       (k - 1) * BLOCK_BYTES, 4096, payload)

    # Corruption 3: bad magic.
    magic_path = os.path.join(workdir, "preview-bad-magic.lz4")
    open(magic_path, "wb").write(b"XXXX" + blob[4:])
    with lz4frame.open(magic_path, "rb") as fp:
        record_preview(rec, fp, "bad-magic-seek", 0, 16, payload)


def run_rss_budget(rec, workdir):
    size = 32 * MIB
    archive = os.path.join(workdir, "rss-sample.lz4")
    payload = build_sample(archive, size, linked=False)
    worker = os.path.abspath(__file__)

    def run(mode, jumps):
        proc = subprocess.run(
            [sys.executable, worker, "--rss-worker", archive, mode,
             str(size), str(jumps)],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            rec.log("RSS worker failed: " + proc.stderr[-500:])
            return None
        for line in proc.stdout.splitlines():
            if line.startswith("RSS_RESULT "):
                return json.loads(line[len("RSS_RESULT "):])["peak_rss_bytes"]
        return None

    baseline = run("control", 0)
    jumped = run("jumps", 200)
    extra_mib = (jumped - baseline) / MIB if baseline and jumped else None
    rec.event("rss_budget", baseline_peak_rss_bytes=baseline,
              jump_peak_rss_bytes=jumped, extra_rss_mib=extra_mib,
              limit_mib=10, jumps=200)
    rec.log(f"[rss] baseline_peak={baseline} jump_peak={jumped} "
            f"extra={extra_mib:.3f} MiB (limit 10)")


def rss_worker(archive, mode, size_text, jumps_text):
    size = int(size_text)
    jumps = int(jumps_text)
    fp = lz4frame.open(archive, "rb")
    if mode == "control":
        fp.seek(size // 2)
        fp.read(4096)
    else:
        rng = random.Random(99)
        offsets = [size - 200_000, 0, size - BLOCK_BYTES, 12_345]
        offsets.extend(rng.randrange(0, size - 8192) for _ in range(jumps))
        for index, offset in enumerate(offsets):
            fp.seek(offset)
            fp.read(4096)
            if index % 11 == 0:
                fp.seek(offset)
                fp.read(4096)
    fp.close()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    unit = 1 if sys.platform == "darwin" else 1024
    print("RSS_RESULT " + json.dumps({"peak_rss_bytes": usage.ru_maxrss * unit}))


def run_throughput(rec, workdir):
    size = 32 * MIB
    path = os.path.join(workdir, "throughput-sample.lz4")
    build_sample(path, size, linked=True)
    with lz4frame.open(path, "rb") as fp:
        start = time.perf_counter()
        total = 0
        while True:
            chunk = fp.read(MIB)
            if not chunk:
                break
            total += len(chunk)
        elapsed = time.perf_counter() - start
    mib_per_s = total / elapsed / MIB
    rec.event("sequential_throughput", bytes=total, seconds=elapsed,
              mib_per_second=mib_per_s, chunk_bytes=MIB)
    rec.log(f"[throughput] sequential read {total // MIB} MiB in "
            f"{elapsed:.3f}s = {mib_per_s:.1f} MiB/s")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("evidence", "preview-evidence.json"))
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--rss-worker", nargs=4, metavar=("ARCHIVE", "MODE", "SIZE", "JUMPS"))
    args = parser.parse_args(argv)

    if args.rss_worker:
        rss_worker(*args.rss_worker)
        return 0

    rec = Recorder()
    workdir = args.workdir or os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "evidence", "samples")
    os.makedirs(workdir, exist_ok=True)
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    rec.log(f"python={sys.version.split()[0]} lz4.frame={lz4frame.__file__}")
    run_functional(rec, workdir)
    run_rss_budget(rec, workdir)
    run_throughput(rec, workdir)

    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(rec.events, handle, ensure_ascii=False, indent=2)
    transcript_path = os.path.splitext(out_path)[0] + ".log"
    with open(transcript_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(rec.lines) + "\n")
    rec.log(f"evidence JSON saved to {out_path}")
    rec.log(f"transcript saved to {transcript_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
