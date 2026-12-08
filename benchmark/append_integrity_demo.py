"""Terminal use cases for safe appending to existing Avro files.

Run with::

    python benchmark/append_integrity_demo.py

The script exercises the append entry point against four on-disk states and
prints, for each one:

* the byte ranges actually read and written (via an instrumented file object),
* the file length and SHA-256 digest before and after the append attempt,
* whether old and new batches can both be read back afterwards, and
* the extra resident memory used while validating a 128 MiB compliant file.

Nothing here loads a whole file into memory. The integrity check seeks over
block payloads, so the 128 MiB case must stay within a small RSS budget.
"""

import hashlib
import os
import sys
import tempfile

from fastavro import reader, writer, parse_schema
from fastavro._write_common import _validate_appendable


SCHEMA = parse_schema(
    {
        "type": "record",
        "name": "Reading",
        "fields": [
            {"name": "id", "type": "long"},
            {"name": "station", "type": "string"},
            {"name": "value", "type": "double"},
        ],
    }
)

# Extra RSS allowed while validating the 128 MiB file.
RSS_BUDGET_BYTES = 16 * 1024 * 1024
LARGE_FILE_BYTES = 128 * 1024 * 1024


class RangedFile:
    """File wrapper that records every byte range read or written."""

    def __init__(self, raw):
        self._raw = raw
        self.read_ranges = []
        self.write_ranges = []
        self.bytes_read = 0
        self.bytes_written = 0

    def _record(self, ranges, start, data):
        size = len(data)
        if size:
            ranges.append((start, start + size))
        return size

    def read(self, size=-1):
        start = self._raw.tell()
        data = self._raw.read(size)
        self.bytes_read += self._record(self.read_ranges, start, data)
        return data

    def write(self, data):
        start = self._raw.tell()
        count = self._raw.write(data)
        written = data if count is None else data[:count]
        self.bytes_written += self._record(self.write_ranges, start, written)
        return count

    def seek(self, *args):
        return self._raw.seek(*args)

    def tell(self):
        return self._raw.tell()

    def truncate(self, size=None):
        return self._raw.truncate(size)

    def flush(self):
        return self._raw.flush()

    def close(self):
        return self._raw.close()

    def seekable(self):
        return self._raw.seekable()

    def readable(self):
        return self._raw.readable()

    def writable(self):
        return self._raw.writable()

    @property
    def name(self):
        return getattr(self._raw, "name", "<ranged>")


def digest(path):
    sha = hashlib.sha256()
    with open(path, "rb") as fo:
        for chunk in iter(lambda: fo.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _batch(start, count):
    return [
        {
            "id": start + offset,
            "station": f"station-{(start + offset) % 50}",
            "value": (start + offset) * 1.5,
        }
        for offset in range(count)
    ]


def make_file(path, target_bytes=None, records=200, codec="null"):
    """Write records; optionally grow the file to roughly target_bytes.

    Large files are built in sizeable batches so that reaching 128 MiB does
    not require opening a writer once per record.
    """
    with open(path, "wb") as fo:
        writer(fo, SCHEMA, _batch(0, records), codec=codec)

    if target_bytes:
        next_id = records
        batch_size = 200_000
        with open(path, "a+b") as fo:
            while os.path.getsize(path) < target_bytes:
                writer(fo, None, _batch(next_id, batch_size))
                next_id += batch_size


def _cached_large_file():
    """Build the 128 MiB fixture once and reuse it across demo runs."""
    cache_path = os.path.join(tempfile.gettempdir(), "fastavro-append-128MiB.avro")
    if not (os.path.exists(cache_path)
            and os.path.getsize(cache_path) >= LARGE_FILE_BYTES):
        make_file(cache_path, target_bytes=LARGE_FILE_BYTES, codec="deflate")
    return cache_path


def count_records(path):
    with open(path, "rb") as fo:
        return sum(1 for _ in reader(fo))


def summarize_ranges(ranges):
    if not ranges:
        return "none"
    # Merge adjacent/overlapping ranges for a compact report.
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    shown = ", ".join(f"{start}-{end}" for start, end in merged[:6])
    if len(merged) > 6:
        shown += f", ... ({len(merged)} spans total)"
    return shown


def attempt_append(path, new_records):
    """Open through RangedFile and try to append; return the instrumentation."""
    raw = open(path, "a+b")
    ranged = RangedFile(raw)
    error = None
    try:
        writer(ranged, None, new_records)
    except ValueError as exc:
        error = str(exc)
    finally:
        ranged.flush()
        raw.close()
    return ranged, error


def run_case(title, corrupt, workdir, codec="null"):
    print(f"\n=== {title} (codec={codec}) ===")
    path = os.path.join(workdir, title.replace(" ", "_") + ".avro")
    make_file(path, records=300, codec=codec)

    # Corrupt first, then snapshot: the contract is that a rejected append
    # must leave the already-damaged file exactly as it was when we opened it.
    corrupt(path)
    length_before = os.path.getsize(path)
    digest_before = digest(path)

    ranged, error = attempt_append(path, [{"id": 99999, "station": "new", "value": -1.0}])

    length_after = os.path.getsize(path)
    digest_after = digest(path)

    print(f"  read ranges   : {summarize_ranges(ranged.read_ranges)}")
    print(f"  bytes read    : {ranged.bytes_read}")
    print(f"  write ranges  : {summarize_ranges(ranged.write_ranges)}")
    print(f"  bytes written : {ranged.bytes_written}")
    print(f"  length        : {length_before} -> {length_after} "
          f"(unchanged={length_before == length_after})")
    print(f"  sha256 before : {digest_before}")
    print(f"  sha256 after  : {digest_after}")
    print(f"  digest stable : {digest_before == digest_after}")
    print(f"  append result : {'REJECTED -> ' + error if error else 'accepted'}")
    return path


def main():
    workdir = tempfile.mkdtemp(prefix="avro-append-")
    print(f"workdir: {workdir}")

    # 1. Complete final block followed by non-record bytes.
    run_case(
        "trailing non-record bytes",
        lambda path: open(path, "r+b").close()
        or _append_bytes(path, b"\x05not-a-real-block"),
        workdir,
    )

    # 2. Only half of the final 16-byte sync marker remains.
    def half_sync(path):
        with open(path, "r+b") as fo:
            fo.truncate(os.path.getsize(path) - 8)

    run_case("half sync marker", half_sync, workdir)

    # 3. Incomplete final compressed block.
    def truncated_block(path):
        with open(path, "r+b") as fo:
            fo.truncate(os.path.getsize(path) - 40)

    run_case("incomplete final block", truncated_block, workdir, codec="deflate")

    # 4. A fully valid file must append and read both batches back.
    print("\n=== valid file round trip (codec=deflate) ===")
    path = os.path.join(workdir, "valid_round_trip.avro")
    make_file(path, records=300, codec="deflate")
    before = count_records(path)
    length_before = os.path.getsize(path)
    ranged, error = attempt_append(
        path, [{"id": 99999, "station": "new", "value": -1.0}]
    )
    after = count_records(path)
    print(f"  read ranges   : {summarize_ranges(ranged.read_ranges)}")
    print(f"  write ranges  : {summarize_ranges(ranged.write_ranges)}")
    print(f"  append result : {'REJECTED -> ' + error if error else 'accepted'}")
    print(f"  records       : {before} -> {after} (grew by {after - before})")
    print(f"  length        : {length_before} -> {os.path.getsize(path)}")
    with open(path, "rb") as fo:
        records = list(reader(fo))
    print(f"  first record  : {records[0]}")
    print(f"  last record   : {records[-1]}")

    # 5. 128 MiB compliant file: extra RSS must stay within the budget. The
    # measurement runs in fresh subprocesses because ru_maxrss is a monotonic
    # high-water mark and cannot be reset inside one process.
    budget_mib = RSS_BUDGET_BYTES // 1024 // 1024
    print(f"\n=== 128 MiB compliant file RSS budget (<= {budget_mib} MiB) ===")
    large_path = _cached_large_file()
    size = os.path.getsize(large_path)

    baseline_rss = _measure_rss(None)
    validator_rss = _measure_rss(large_path)
    extra_rss = validator_rss - baseline_rss

    print(f"  file size       : {size} bytes ({size / 1024 / 1024:.1f} MiB)")
    print(f"  baseline RSS    : {baseline_rss} bytes")
    print(f"  validator RSS   : {validator_rss} bytes")
    print(f"  extra RSS       : {extra_rss} bytes "
          f"({extra_rss / 1024 / 1024:.2f} MiB)")
    print(f"  within budget   : {extra_rss <= RSS_BUDGET_BYTES}")
    if extra_rss > RSS_BUDGET_BYTES:
        sys.exit(1)


def _measure_rss(path):
    """Return peak RSS of a child process, validating ``path`` when given."""
    import json
    import subprocess

    code = (
        "import json, resource, sys\n"
        "from fastavro import reader\n"
        "from fastavro._write_common import _validate_appendable\n"
        "path = sys.argv[1]\n"
        "if path:\n"
        "    fo = open(path, 'rb')\n"
        "    _validate_appendable(reader(fo))\n"
        "    fo.close()\n"
        "print(json.dumps(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code, path or ""],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(completed.stdout.strip())


def _append_bytes(path, data):
    with open(path, "r+b") as fo:
        fo.seek(0, os.SEEK_END)
        fo.write(data)


if __name__ == "__main__":
    main()
