#!/usr/bin/env python3
"""Terminal acceptance replay for MCAP time-window forward/reverse reads.

Builds a small multi-device MCAP whose summary ChunkIndex has an incomplete
interval (the reported "index range not fully covered" fixture), mutates the
index bytes in place exactly the way a corrupted summary would, and checks the
acceptance contract from the task:

  * the trusted message set of one window is identical forward and reverse;
  * two messages on different channels that share a timestamp are both kept;
  * the forward log-time order stays sorted even when an index bound lies;
  * the corrupted index's blast radius is reported by ``index-audit`` and the
    healthy chunk keeps its schema/channel attribution;
  * a narrow window reads no payload of chunks outside the window and resident
    memory does not grow with the number of out-of-window records;
  * healthy narrow-query P95 stays fast (and can be A/B compared with a base
    source tree via ``--base-src``).

Exit code is 0 only when every check passes. The script uses only the local
``mcap`` package next to this file, so it runs with any Python that has the
package's optional dependencies available (compression is uncompressed here).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE_ROOT = os.path.dirname(HERE)
sys.path.insert(0, PACKAGE_ROOT)

from mcap.reader import SeekingReader  # noqa: E402
from mcap.writer import CompressionType, IndexType, Writer  # noqa: E402

U64 = struct.Struct("<Q")
PREFIX = struct.Struct("<BQ")
OP_CHUNK_INDEX = 0x08
OP_FOOTER = 0x02

T = 1_000_000_000_000_000  # shared boundary timestamp (ns)


FAILURES: List[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(
        f"[{'PASS' if condition else 'FAIL'}] {name}"
        + (f" -- {detail}" if detail and not condition else "")
    )
    if not condition:
        FAILURES.append(f"{name}: {detail}")


# --------------------------------------------------------------------------- #
# Fixture construction and index corruption
# --------------------------------------------------------------------------- #


def payload(device: str, tag: str, seq: int) -> bytes:
    return json.dumps({"device": device, "tag": tag, "seq": seq}).encode()


def build_narrative_file(path: str) -> None:
    """Two flushed chunks with overlapping time coverage.

    Chunk 0 is the boundary/session chunk: it spans a wide time range and
    contains the key instant ``T`` where the main device and the adjacent
    device each publish a message at the same timestamp (different channels).
    Chunk 1 is a healthy overlapping chunk from the other devices near T, which
    makes the index intervals overlap (the merge must never key on time alone).
    """
    with open(path, "wb") as handle:
        writer = Writer(
            handle,
            index_types=IndexType.ALL,
            use_statistics=True,
            use_chunking=True,
            chunk_size=10**18,
            compression=CompressionType.NONE,
        )
        writer.start()
        schema = writer.register_schema(
            "device-state", "jsonschema", b'{"type":"object"}'
        )
        main = writer.register_channel("/device-main/state", "json", schema)
        adjacent = writer.register_channel("/device-adjacent/state", "json", schema)
        other = writer.register_channel("/device-other/state", "json", schema)

        seq = 0
        # Chunk 0: wide session chunk with records far below and above T.
        for i in range(120):
            log_time = T - 10**12 + i * 10**9
            writer.add_message(
                main, log_time, payload("main", "warm", seq), log_time, seq
            )
            seq += 1
        boundary = [
            (main, T - 10_000, payload("main", "before", 900), T - 10_000, 900),
            (other, T - 5_000, payload("other", "before", 901), T - 5_000, 901),
            # The two same-instant / different-channel messages of the report.
            (main, T, payload("main", "shared-boundary", 1000), T, 1000),
            (adjacent, T, payload("adjacent", "shared-boundary", 1001), T, 1001),
            (adjacent, T + 5_000, payload("adjacent", "after", 1002), T + 5_000, 1002),
            (main, T + 10_000, payload("main", "after", 1003), T + 10_000, 1003),
        ]
        for channel_id, log_time, data, publish_time, sequence in boundary:
            writer.add_message(channel_id, log_time, data, publish_time, sequence)
        for i in range(120):
            log_time = T + 10**12 + i * 10**9
            channel = adjacent if i % 2 else other
            writer.add_message(
                channel,
                log_time,
                payload("adjacent" if i % 2 else "other", "after", seq),
                log_time,
                seq,
            )
            seq += 1
        writer.flush()

        # Chunk 1: healthy overlapping chunk near (but not at) T from the
        # adjacent/other devices; its interval overlaps chunk 0's wide range.
        for i in range(40):
            log_time = T - 60_000 + i * 1_000  # [T-60000, T-21000]
            channel = adjacent if i % 2 == 0 else other
            writer.add_message(
                channel, log_time, payload("neighbor", "overlap", seq), log_time, seq
            )
            seq += 1
        writer.flush()
        writer.finish()


def scan_top_level_records(data: bytes) -> List[Tuple[int, int, int, int]]:
    records: List[Tuple[int, int, int, int]] = []
    pos = 8
    while pos + 9 <= len(data):
        opcode, length = PREFIX.unpack_from(data, pos)
        body = pos + 9
        records.append((pos, opcode, length, body))
        pos = body + length
        if opcode == OP_FOOTER:
            break
    return records


def patch_index_field(
    data: bytearray, index_number: int, field: str, value: int
) -> int:
    indexes = [r for r in scan_top_level_records(bytes(data)) if r[1] == OP_CHUNK_INDEX]
    _offset, _opcode, _length, body = indexes[index_number]
    field_offsets = {
        "message_start_time": 0,
        "message_end_time": 8,
        "chunk_start_offset": 16,
        "chunk_length": 24,
    }
    U64.pack_into(data, body + field_offsets[field], value)
    return U64.unpack_from(data, body + 16)[0]


def index_spans(path: str) -> List[Tuple[int, int, int]]:
    reader = SeekingReader(open(path, "rb"))
    return [
        (ci.chunk_start_offset, ci.message_start_time, ci.message_end_time)
        for ci in reader.get_summary().chunk_indexes
    ]


def corrupt_boundary_index(src: str, dst: str, severe: bool) -> Dict[str, int]:
    data = bytearray(open(src, "rb").read())
    spans = index_spans(src)
    target_offset, real_start, real_end = spans[0]  # chunk 0 is the wide boundary chunk
    new_start = T if severe else real_start + 20
    patched_offset = patch_index_field(data, 0, "message_start_time", new_start)
    with open(dst, "wb") as handle:
        handle.write(data)
    return {
        "index_number": 0,
        "offset": patched_offset,
        "real_start": real_start,
        "real_end": real_end,
        "declared_start": new_start,
    }


# --------------------------------------------------------------------------- #
# Query signatures
# --------------------------------------------------------------------------- #


def signature(reader: SeekingReader, **kwargs) -> List[Tuple]:
    rows = []
    for schema, channel, message in reader.iter_messages(**kwargs):
        rows.append(
            (
                channel.id,
                channel.topic,
                message.log_time,
                message.sequence,
                hashlib.md5(bytes(message.data)).digest(),
            )
        )
    return rows


def query_file(path: str, reverse: bool, **kwargs) -> List[Tuple]:
    return signature(SeekingReader(open(path, "rb")), reverse=reverse, **kwargs)


def identity_set(rows: Sequence[Tuple]) -> set:
    return {(row[0], row[2], row[3], row[4]) for row in rows}


def all_message_times(path: str) -> List[int]:
    return [m.log_time for _, _, m in SeekingReader(open(path, "rb")).iter_messages()]


def random_windows(
    times: Sequence[int], rng: random.Random, count: int
) -> List[Tuple[int, int]]:
    windows: List[Tuple[int, int]] = []
    for _ in range(count):
        a = rng.choice(times)
        b = rng.choice(times)
        if a > b:
            a, b = b, a
        windows.append((a, b + 1 if rng.random() < 0.7 else a + 1))
    windows.extend([(T, T + 1), (T - 10_000, T + 10_001), (T - 20_000, T + 20_001)])
    return windows


# --------------------------------------------------------------------------- #
# IO / memory / perf probes
# --------------------------------------------------------------------------- #


class CountingStream(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.reads: List[Tuple[int, int]] = []

    def read(self, size: Optional[int] = -1) -> bytes:  # type: ignore[override]
        start = self.tell()
        result = super().read(size)
        self.reads.append((start, len(result)))
        return result

    def bytes_between(self, start: int, end: int) -> int:
        return sum(
            max(0, min(position + length, end) - max(position, start))
            for position, length in self.reads
        )


def io_bounded_check(path: str, start: int, end: int) -> None:
    data = open(path, "rb").read()
    stream = CountingStream(data)
    reader = SeekingReader(stream)
    summary = reader.get_summary()
    list(reader.iter_messages(starting_at=start, ending_before=end))
    window_offsets = {
        ci.chunk_start_offset
        for ci in summary.chunk_indexes
        if not (ci.message_end_time < start or ci.message_start_time >= end)
    }
    outside_bytes = 0
    for ci in summary.chunk_indexes:
        if ci.chunk_start_offset in window_offsets:
            continue
        outside_bytes += stream.bytes_between(
            ci.chunk_start_offset + 9, ci.chunk_start_offset + ci.chunk_length
        )
    check(
        "narrow window reads no payload bytes of outside chunks",
        outside_bytes == 0,
        f"{outside_bytes} bytes from outside chunk region(s)",
    )


def build_scale_file(
    path: str, chunks: int, per_chunk: int, payload_size: int = 96
) -> None:
    rng = random.Random(11)
    with open(path, "wb") as handle:
        writer = Writer(
            handle,
            index_types=IndexType.ALL,
            use_statistics=True,
            use_chunking=True,
            chunk_size=10**18,
            compression=CompressionType.NONE,
        )
        writer.start()
        schema = writer.register_schema("s", "jsonschema", b"{}")
        channels = [
            writer.register_channel(f"/dev-{d}", "json", schema) for d in range(4)
        ]
        base = 2 * 10**15
        for chunk in range(chunks):
            for j in range(per_chunk):
                log_time = base + (chunk * per_chunk + j) * 1000
                payload = b'{"d":%d,"j":%d,"pad":"%s"}' % (
                    rng.randrange(4),
                    j,
                    b"p" * payload_size,
                )
                writer.add_message(
                    channels[rng.randrange(4)],
                    log_time,
                    payload,
                    log_time,
                    chunk * per_chunk + j,
                )
            writer.flush()
        writer.finish()


def rss_probe_child(path: str, start: int, end: int) -> float:
    code = (
        "import resource,sys; sys.path.insert(0,%r);"
        "from mcap.reader import SeekingReader;"
        "n=sum(1 for _ in SeekingReader(open(%r,'rb'))"
        ".iter_messages(starting_at=%d,ending_before=%d));"
        "assert n>0; "
        # macOS reports ru_maxrss in bytes; Linux in kilobytes.
        "unit = 1024*1024 if sys.platform=='darwin' else 1024;"
        "print('RSS_MIB=%%.1f' %% (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/unit))"
    ) % (PACKAGE_ROOT, path, start, end)
    output = subprocess.check_output(
        [sys.executable, "-c", code],
        text=True,
        env=dict(os.environ, PYTHONPATH=PACKAGE_ROOT),
    )
    return float(output.strip().split("RSS_MIB=")[-1])


def memory_scaling_check(tmp: str, quick: bool) -> None:
    small = os.path.join(tmp, "mem_small.mcap")
    large = os.path.join(tmp, "mem_large.mcap")
    if quick:
        build_scale_file(small, 10, 200)
        build_scale_file(large, 40, 1000)
        ratio = 20
    else:
        build_scale_file(small, 20, 500)
        build_scale_file(large, 200, 2000)
        ratio = 20
    small_spans = index_spans(small)
    large_spans = index_spans(large)
    s_off, s_start, s_end = small_spans[len(small_spans) // 2]
    l_off, l_start, l_end = large_spans[len(large_spans) // 2]
    rss_small = rss_probe_child(small, s_start, s_end + 1)
    rss_large = rss_probe_child(large, l_start, l_end + 1)
    growth = rss_large - rss_small
    check(
        f"resident memory does not scale with {ratio}x outside records",
        growth < 64,
        f"RSS small={rss_small:.1f} MiB large={rss_large:.1f} MiB delta={growth:.1f} MiB",
    )


def p95_subprocess(
    src: Optional[str], path: str, start: int, end: int, iterations: int
) -> float:
    code = (
        "import sys,time; sys.path.insert(0,%r);"
        "from mcap.reader import SeekingReader;"
        "p=%r;lo=%d;hi=%d;N=%d;ts=[]\n"
        "for _ in range(N):\n"
        " t=time.perf_counter();"
        " list(SeekingReader(open(p,'rb')).iter_messages(starting_at=lo,ending_before=hi));"
        " ts.append((time.perf_counter()-t)*1000)\n"
        "ts.sort(); print(round(ts[int(N*0.95)],3))"
    ) % (src or PACKAGE_ROOT, path, start, end, iterations)
    output = subprocess.check_output(
        [sys.executable, "-c", code],
        text=True,
        env=dict(os.environ, PYTHONPATH=PACKAGE_ROOT),
    )
    return float(output.strip().splitlines()[-1])


def perf_check(path: str, base_src: Optional[str], quick: bool) -> None:
    _off, start, end = index_spans(path)[len(index_spans(path)) // 2]
    iterations = 60 if quick else 200
    patched_p95 = p95_subprocess(PACKAGE_ROOT, path, start, end + 1, iterations)
    detail = (
        f"patched narrow-query P95={patched_p95:.3f} ms over {iterations} fresh readers"
    )
    if base_src and os.path.isdir(os.path.join(base_src, "mcap")):
        base_p95 = p95_subprocess(base_src, path, start, end + 1, iterations)
        ratio = patched_p95 / base_p95 if base_p95 else float("inf")
        detail += f"; base P95={base_p95:.3f} ms; ratio={ratio:.2f}"
        check("healthy query P95 slowdown <= 20%", ratio <= 1.20, detail)
    else:
        check("healthy query P95 is fast (< 100 ms)", patched_p95 < 100, detail)
    print("       " + detail)


def cli_audit_check(path: str, info: Dict[str, int]) -> None:
    env = dict(os.environ, PYTHONPATH=PACKAGE_ROOT)
    result = subprocess.run(
        [sys.executable, "-m", "mcap", "index-audit", path],
        capture_output=True,
        text=True,
        env=env,
    )
    check(
        "index-audit CLI exits non-zero on corrupted index",
        result.returncode == 2,
        f"exit={result.returncode} stderr={result.stderr[-300:]}",
    )
    report_text = result.stdout
    expected_declared = f"[{info['declared_start']}, {info['real_end']}]"
    check(
        "index-audit names the mismatch code, offset and declared range",
        "chunk_index_time_range_mismatch" in report_text
        and str(info["offset"]) in report_text
        and expected_declared in report_text,
        report_text[-600:],
    )
    json_result = subprocess.run(
        [sys.executable, "-m", "mcap", "index-audit", path, "--json"],
        capture_output=True,
        text=True,
        env=env,
    )
    try:
        payload = json.loads(json_result.stdout)
        codes = [f["code"] for f in payload["findings"]]
        check(
            "index-audit --json emits the finding",
            "chunk_index_time_range_mismatch" in codes,
            str(codes),
        )
    except json.JSONDecodeError as exc:
        check("index-audit --json emits parseable JSON", False, str(exc))
    report = SeekingReader(open(path, "rb")).audit_indexes()
    check(
        "SeekingReader.audit_indexes reports the corruption",
        "chunk_index_time_range_mismatch" in [f.code for f in report.findings],
    )


# --------------------------------------------------------------------------- #
# Main acceptance flow
# --------------------------------------------------------------------------- #


def run() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", help="directory for generated fixtures")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument(
        "--base-src",
        default=os.environ.get("MCAP_BASE_SRC"),
        help="directory containing the base mcap/ package for P95 A/B",
    )
    args = parser.parse_args()

    workdir = args.keep or tempfile.mkdtemp(
        prefix="mcap-index-verify-", dir=tempfile.gettempdir()
    )
    os.makedirs(workdir, exist_ok=True)
    clean_path = os.path.join(workdir, "narrative-clean.mcap")
    severe_path = os.path.join(workdir, "narrative-corrupt-severe.mcap")
    subtle_path = os.path.join(workdir, "narrative-corrupt-subtle.mcap")
    scale_path = os.path.join(workdir, "scale-healthy.mcap")

    print(f"workdir: {workdir}")
    build_narrative_file(clean_path)
    severe_info = corrupt_boundary_index(clean_path, severe_path, severe=True)
    corrupt_boundary_index(clean_path, subtle_path, severe=False)
    print(f"severe corruption: {severe_info}")

    truth_rows = query_file(clean_path, reverse=False)
    truth_times = [row[2] for row in truth_rows]

    # 1. The exact shared-timestamp cross-channel pair survives both directions.
    for label, path in (("severe", severe_path), ("subtle", subtle_path)):
        fwd = query_file(path, False, starting_at=T, ending_before=T + 1)
        rev = query_file(path, True, starting_at=T, ending_before=T + 1)
        fwd_ids = {(row[1], row[2], row[3]) for row in fwd}
        rev_ids = {(row[1], row[2], row[3]) for row in rev}
        expected_pair = {
            ("/device-main/state", T, 1000),
            ("/device-adjacent/state", T, 1001),
        }
        check(
            f"[{label}] shared-T pair present forward",
            expected_pair <= fwd_ids,
            f"got={sorted(fwd_ids)}",
        )
        check(
            f"[{label}] shared-T pair present reverse",
            expected_pair <= rev_ids,
            f"got={sorted(rev_ids)}",
        )
        check(
            f"[{label}] point-window sets match across directions",
            identity_set(fwd) == identity_set(rev),
            f"fwd={len(fwd)} rev={len(rev)}",
        )

    # 2. Random windows: universal direction contract + (severe) full truth repair.
    rng = random.Random(20261210)
    windows = random_windows(truth_times, rng, 60 if args.quick else 120)
    for label, path, compare_truth in (
        ("severe", severe_path, True),
        ("subtle", subtle_path, False),
    ):
        direction_mismatches = mirror_breaks = order_breaks = truth_mismatches = 0
        for start, end in windows:
            fwd = query_file(path, False, starting_at=start, ending_before=end)
            rev = query_file(path, True, starting_at=start, ending_before=end)
            if identity_set(fwd) != identity_set(rev):
                direction_mismatches += 1
            if [row[:4] for row in rev] != [row[:4] for row in reversed(fwd)]:
                mirror_breaks += 1
            times_fwd = [row[2] for row in fwd]
            if times_fwd != sorted(times_fwd):
                order_breaks += 1
            if compare_truth:
                expected = identity_set(
                    [row for row in truth_rows if start <= row[2] < end]
                )
                if identity_set(fwd) != expected:
                    truth_mismatches += 1
        check(
            f"[{label}] random windows: forward/reverse sets identical",
            direction_mismatches == 0,
            f"{direction_mismatches} mismatched windows",
        )
        check(
            f"[{label}] random windows: reverse mirrors forward order",
            mirror_breaks == 0,
            f"{mirror_breaks} mirror breaks",
        )
        check(
            f"[{label}] random windows: forward is log-time sorted",
            order_breaks == 0,
            f"{order_breaks} unsorted windows",
        )
        if compare_truth:
            check(
                f"[{label}] random windows: repaired set equals clean trusted set",
                truth_mismatches == 0,
                f"{truth_mismatches} windows differ from truth",
            )

    # 3. Attribution survives for the adjacent device's shared-T message.
    rows = query_file(severe_path, False, starting_at=T, ending_before=T + 1)
    adjacent = [row for row in rows if row[1] == "/device-adjacent/state"]
    check(
        "adjacent device message keeps topic/sequence/digest attribution",
        len(adjacent) == 1 and adjacent[0][2] == T and adjacent[0][3] == 1001,
        str(adjacent),
    )
    summary = SeekingReader(open(severe_path, "rb")).get_summary()
    topics = {channel.topic for channel in summary.channels.values()}
    check(
        "summary still carries every device channel",
        {"/device-main/state", "/device-adjacent/state", "/device-other/state"}
        <= topics,
        str(sorted(topics)),
    )

    # 4. Terminal review of the corruption blast radius.
    cli_audit_check(severe_path, severe_info)

    # 5. Narrow-window IO bounded on a healthy scaled file.
    build_scale_file(scale_path, 60 if args.quick else 120, 500 if args.quick else 1000)
    _off, win_start, win_end = index_spans(scale_path)[
        len(index_spans(scale_path)) // 2
    ]
    io_bounded_check(scale_path, win_start, win_end + 1)

    # 6. Memory scaling with out-of-window records.
    if not args.quick:
        memory_scaling_check(workdir, quick=False)
    else:
        print("[SKIP] memory scaling (--quick)")

    # 7. Healthy P95, optionally A/B against a base source tree.
    perf_check(scale_path, args.base_src, args.quick)

    print("")
    if FAILURES:
        print(f"ACCEPTANCE FAILED: {len(FAILURES)} check(s)")
        for failure in FAILURES:
            print(" -", failure)
        return 1
    print(
        "ACCEPTANCE PASSED: all index-window direction/repair/memory/perf checks green."
    )
    return 0


if __name__ == "__main__":
    sys.exit(run())
