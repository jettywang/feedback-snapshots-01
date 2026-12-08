"""Single-case measurement worker (run in a fresh subprocess per matrix cell).

Prints exactly one JSON object on stdout with bytes-read, delivered records,
error type/message and memory high-water marks.  Running each cell in its own
process keeps ``ru_maxrss`` and tracemalloc peaks independent across cases.

Usage:
    python -m archive_budget_lab.worker --kind budgeted --backend c \
        --sample legal_large --chunk 4096 --batch-chunks 32
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
import tracemalloc
from pathlib import Path

from .policy import MiB, ArchiveLimits, select_backend
from .receiver import run_feed_schedule
from .samples import load_manifest, sample_path, sha256_hex
from .source import CountingSegmentFile


def _rss_peak_mib() -> float:
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports kilobytes.
    divisor = MiB if sys.platform == "darwin" else 1024
    return round(rss / divisor, 3)


def _error_dict(exc: BaseException) -> dict:
    info = {
        "error_type": f"{type(exc).__module__}.{type(exc).__name__}",
        "error_name": type(exc).__name__,
        "error_message": str(exc)[:500],
    }
    cause = exc.__cause__ or exc.__context__
    if cause is not None:
        info["caused_by_type"] = f"{type(cause).__module__}.{type(cause).__name__}"
        info["caused_by_message"] = str(cause)[:300]
    for attr in ("kind", "field", "declared", "limit", "pending_bytes",
                 "records_delivered", "declared_length"):
        if hasattr(exc, attr):
            value = getattr(exc, attr)
            if isinstance(value, (int, str, type(None))):
                info[attr] = value
    return info


def _sample_meta(manifest: dict, name: str) -> dict:
    for sample in manifest["samples"]:
        if sample["name"] == name:
            return sample
    raise KeyError(f"unknown sample {name!r}")


def run_unpackb(backend: str, path: Path) -> dict:
    module, backend_name = select_backend(backend)
    data = path.read_bytes()
    result = {
        "backend_impl": backend_name,
        "source_bytes_read": len(data),
        "read_calls": 1,
        "read_pattern": "whole-file read_bytes() then one-shot unpackb",
    }
    try:
        obj = module.unpackb(data)
        result["error"] = None
        result["delivered_count"] = 1
        result["delivered_seqs"] = [obj.get("seq")] if isinstance(obj, dict) else []
    except Exception as exc:  # noqa: BLE001 - measured boundary
        result.update(_error_dict(exc))
        unpacked = getattr(exc, "unpacked", None)
        if isinstance(unpacked, dict) and "seq" in unpacked:
            result["unpacked_before_error_seq"] = unpacked["seq"]
            result["delivered_count"] = 1
            result["delivered_seqs"] = [unpacked["seq"]]
        else:
            result["delivered_count"] = 0
            result["delivered_seqs"] = []
    return result


def run_unpacker(backend: str, path: Path, chunk: int) -> dict:
    module, backend_name = select_backend(backend)
    counting = CountingSegmentFile(path, chunk_size=chunk)
    unpacker = module.Unpacker(counting)  # stock defaults: 100 MiB buffer/value caps
    result = {
        "backend_impl": backend_name,
        "read_pattern": f"Unpacker(file_like=segmented read<= {chunk}B), default limits",
        "unpacker_read_size": getattr(unpacker, "read_size", None),
    }
    seqs: list[int] = []
    try:
        for record in unpacker:
            if isinstance(record, dict) and "seq" in record:
                seqs.append(record["seq"])
        result["iteration_ended"] = "exhausted"
    except Exception as exc:  # noqa: BLE001 - measured boundary
        result["iteration_ended"] = "exception"
        result.update(_error_dict(exc))
    else:
        result["error"] = None
    finally:
        result["source_bytes_read"] = counting.bytes_read
        result["read_calls"] = counting.read_calls
        result["source_eof"] = counting.eof
        counting.close()
    from .policy import pending_input_bytes

    result["delivered_count"] = len(seqs)
    result["delivered_seqs"] = seqs
    result["pending_at_end_bytes"] = pending_input_bytes(unpacker, backend_name)
    return result


def run_budgeted(
    backend: str, path: Path, chunk: int, batch_chunks: int, slow: bool, meta: dict
) -> dict:
    limits = ArchiveLimits.default()
    run = run_feed_schedule(
        path,
        backend=backend,
        limits=limits,
        chunk_size=chunk,
        batch_chunks=batch_chunks,
        slow_batch_seconds=0.002 if slow else 0.0,
    )
    seqs = [record.get("seq") for record in run.delivered if isinstance(record, dict)]
    result = {
        "backend_impl": run.backend,
        "read_pattern": (
            f"BudgetedArchiveReader feed pump, chunk={chunk}B, "
            f"batch_chunks={batch_chunks}" + (", slow batch callback" if slow else "")
        ),
        "source_bytes_read": run.bytes_fed,
        "read_calls": run.feed_calls,
        "feed_calls": run.feed_calls,
        "batch_count": run.batches,
        "delivered_count": run.delivered_count,
        "delivered_seqs": seqs,
        "bytes_fed": run.bytes_fed,
        "input_live_peak_bytes": run.input_live_peak_bytes,
        "input_live_peak_mib": round(run.input_live_peak_bytes / MiB, 3),
        "input_capacity_peak_bytes": run.input_capacity_peak_bytes,
        "input_capacity_peak_mib": round(run.input_capacity_peak_bytes / MiB, 3),
        "pending_at_end_bytes": run.pending_at_end_bytes,
        "slow_slept_seconds": run.slow_batches_slept_seconds,
    }
    big_seq = meta.get("big_seq")
    if big_seq is not None:
        for record in run.delivered:
            if isinstance(record, dict) and record.get("seq") == big_seq:
                payload = record.get("payload", b"")
                result["big_value"] = {
                    "seq": big_seq,
                    "payload_bytes": len(payload),
                    "sha256": sha256_hex(payload),
                    "matches_manifest": (
                        len(payload) == meta.get("big_bytes")
                        and sha256_hex(payload) == meta.get("big_sha256")
                    ),
                }
    if run.error is not None:
        result.update(_error_dict(run.error))
        result["error"] = run.error_kind
    else:
        result["error"] = None
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="archive budget lab measurement worker")
    parser.add_argument("--kind", required=True, choices=["unpackb", "unpacker", "budgeted"])
    parser.add_argument("--backend", required=True, choices=["c", "py", "auto"])
    parser.add_argument("--sample", required=True)
    parser.add_argument("--chunk", type=int, default=4096)
    parser.add_argument("--batch-chunks", type=int, default=32)
    parser.add_argument("--slow", action="store_true")
    args = parser.parse_args(argv)

    manifest = load_manifest()
    meta = _sample_meta(manifest, args.sample)
    path = sample_path(args.sample)

    tracemalloc.start(25)
    started = time.perf_counter()
    if args.kind == "unpackb":
        result = run_unpackb(args.backend, path)
    elif args.kind == "unpacker":
        result = run_unpacker(args.backend, path, args.chunk)
    else:
        result = run_budgeted(args.backend, path, args.chunk, args.batch_chunks, args.slow, meta)
    elapsed = time.perf_counter() - started
    _, tracemalloc_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    result.update(
        {
            "kind": args.kind,
            "requested_backend": args.backend,
            "sample": args.sample,
            "chunk_size": args.chunk,
            "elapsed_seconds": round(elapsed, 4),
            "tracemalloc_peak_mib": round(tracemalloc_peak / MiB, 3),
            "rss_peak_mib": _rss_peak_mib(),
            "python": sys.version.split()[0],
        }
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
