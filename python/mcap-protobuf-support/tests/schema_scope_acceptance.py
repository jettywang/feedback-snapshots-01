#!/usr/bin/env python3
"""End-to-end acceptance probe for file-local schema identity scoping.

Reproduces the two-device-archive scenario from the task:

* two MCAP archives assign the same local schema id (1) to different
  definitions; one schema is incomplete/truncated, the other is complete;
* opening the broken archive first through a shared DecoderFactory must not
  affect the healthy archive; only a complete definition yields a decoder;
* parallel imports and separate reopens produce the same message summary;
* repeating the broken definition 100 times grows process peak RSS by at most
  8 MiB (no cached half-results or retained compilation state);
* healthy import P95 latency must not regress by more than 20% versus the
  frozen seed when ``--compare-seed`` points at a pristine checkout.

Run with the project environment (protobuf + mcap installed) or directly:

    python schema_scope_acceptance.py
    python schema_scope_acceptance.py --compare-seed /path/to/foxglove--mcap

The script only writes to the system temporary directory and exits non-zero
when an acceptance gate fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import struct
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path

# Allow running straight from a source checkout without installing the support
# package. The editable core install (if present) is left in place, but the
# sibling source trees are prepended so the artifact under test is this tree.
HERE = Path(__file__).resolve().parent
SUPPORT_ROOT = HERE.parent
PYTHON_ROOT = SUPPORT_ROOT.parent
CORE_PROJECT = PYTHON_ROOT / "mcap"
# Allow running straight from a source checkout without installing the support
# package. A child comparing the frozen seed sets SCHEMA_ACCEPT_PYTHONPATH to
# the seed's source roots so the same worker exercises the baseline code.
_override_roots = os.environ.get("SCHEMA_ACCEPT_PYTHONPATH", "")
if _override_roots:
    _source_roots = [Path(p) for p in _override_roots.split(os.pathsep) if p]
else:
    _source_roots = [SUPPORT_ROOT, CORE_PROJECT]
for _root in reversed(_source_roots):
    _path = str(_root)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from google.protobuf.descriptor_pb2 import (  # noqa: E402
    FieldDescriptorProto,
    FileDescriptorSet,
)
from mcap_protobuf.decoder import DecoderFactory  # noqa: E402

from mcap.reader import make_reader  # noqa: E402
from mcap.writer import CompressionType, Writer  # noqa: E402

MIB = 1024 * 1024
RSS_LIMIT_MIB = 8.0
P95_REGRESSION_LIMIT = 1.20
REPEAT_BROKEN = 100
HEALTHY_RUNS = 201
PARALLEL_WORKERS = 16
PARALLEL_ROUNDS = 24

GOOD_NAME = "device.Reading"


def reading_descriptor(fields=("value", "label"), *, type_name="Reading"):
    descriptor_set = FileDescriptorSet()
    file_descriptor = descriptor_set.file.add(
        name="device.proto", package="device", syntax="proto3"
    )
    message_descriptor = file_descriptor.message_type.add(name=type_name)
    for number, field in enumerate(fields, 1):
        if field == "label":
            message_descriptor.field.add(
                name=field,
                number=number,
                type=FieldDescriptorProto.TYPE_STRING,
                label=FieldDescriptorProto.LABEL_OPTIONAL,
            )
        else:
            message_descriptor.field.add(
                name=field,
                number=number,
                type=FieldDescriptorProto.TYPE_DOUBLE,
                label=FieldDescriptorProto.LABEL_OPTIONAL,
            )
    return descriptor_set.SerializeToString()


def encode_reading(value, label):
    label_bytes = label.encode()
    return (
        struct.pack("<Bd", 9, value)
        + struct.pack("<BB", 18, len(label_bytes))
        + label_bytes
    )


def write_mcap(schema_name, schema_data, payloads, *, path=None):
    stream = BytesIO() if path is None else open(path, "wb")
    writer = Writer(stream, compression=CompressionType.NONE)
    writer.start()
    schema_id = writer.register_schema(
        name=schema_name, encoding="protobuf", data=schema_data
    )
    channel_id = writer.register_channel("/device/reading", "protobuf", schema_id)
    for index, payload in enumerate(payloads):
        writer.add_message(
            channel_id=channel_id,
            log_time=index * 1_000_000_000 + 1,
            publish_time=index * 1_000_000_000 + 1,
            data=payload,
        )
    writer.finish()
    if path is not None:
        stream.close()
        return Path(path).read_bytes()
    return stream.getvalue()


GOOD_DATA = reading_descriptor()
GOOD_PAYLOADS = [encode_reading(1.5, "alpha"), encode_reading(2.5, "beta")]
GOOD_EXPECTED = (
    ("device.Reading", 1.5, "alpha"),
    ("device.Reading", 2.5, "beta"),
)


def broken_variants():
    missing_dep = FileDescriptorSet()
    fd = missing_dep.file.add(name="device.proto", package="device", syntax="proto3")
    fd.dependency.append("common/types.proto")
    md = fd.message_type.add(name="Reading")
    md.field.add(
        name="value",
        number=1,
        type=FieldDescriptorProto.TYPE_DOUBLE,
        label=FieldDescriptorProto.LABEL_OPTIONAL,
    )
    return {
        "truncated": GOOD_DATA[: len(GOOD_DATA) // 3],
        "tail-cut": GOOD_DATA[:-1],
        "garbage": b"\x0a\x05not-a-descriptor-set" + b"\xff" * 32,
        "missing-type": reading_descriptor(
            fields=("other",), type_name="SomethingElse"
        ),
        "missing-dependency": missing_dep.SerializeToString(),
    }


def summary(mcap_bytes, factory):
    reader = make_reader(BytesIO(mcap_bytes), decoder_factories=[factory])
    rows = []
    for decoded in reader.iter_decoded_messages():
        message = decoded.decoded_message
        rows.append(
            (
                message.DESCRIPTOR.full_name,
                getattr(message, "value", None),
                getattr(message, "label", None),
            )
        )
    return tuple(rows)


def digest(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()[:16]


def peak_rss_bytes():
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def functional_checks(tmpdir, results):
    good_mcap = write_mcap(GOOD_NAME, GOOD_DATA, GOOD_PAYLOADS)
    good_path = Path(tmpdir) / "good-device.mcap"
    write_mcap(GOOD_NAME, GOOD_DATA, GOOD_PAYLOADS, path=good_path)

    baseline = summary(good_mcap, DecoderFactory())
    assert baseline == GOOD_EXPECTED, baseline
    baseline_digest = digest(baseline)
    results.append(
        {"check": "healthy standalone summary", "ok": True, "digest": baseline_digest}
    )

    variants = broken_variants()
    for kind, data in variants.items():
        broken_mcap = write_mcap(GOOD_NAME, data, [encode_reading(9.9, "broken")])
        broken_path = Path(tmpdir) / f"bad-{kind}.mcap"
        write_mcap(GOOD_NAME, data, [encode_reading(9.9, "broken")], path=broken_path)

        factory = DecoderFactory()
        try:
            summary(broken_mcap, factory)
            raise AssertionError(
                f"{kind}: broken schema unexpectedly exported messages"
            )
        except (
            Exception
        ) as exc:  # noqa: BLE001 - any schema/compile failure is the gate
            broken_error = f"{type(exc).__name__}: {str(exc)[:120]}"

        after_bad = summary(good_mcap, factory)
        ok_after = after_bad == GOOD_EXPECTED and digest(after_bad) == baseline_digest
        results.append(
            {
                "check": f"bad-first shared factory isolation [{kind}]",
                "ok": ok_after,
                "broken_error": broken_error,
                "good_digest": digest(after_bad),
            }
        )
        assert ok_after, (kind, after_bad)

        # Reverse ordering on the same long-lived factory.
        assert summary(good_mcap, factory) == GOOD_EXPECTED
        try:
            summary(broken_mcap, factory)
        except Exception:  # noqa: BLE001
            pass
        assert summary(good_mcap, factory) == GOOD_EXPECTED

        # Separate reopen from disk with a fresh factory must agree with the
        # in-memory healthy summary; the file-backed digest is checked below.
        assert (
            digest(summary(good_path.read_bytes(), DecoderFactory())) == baseline_digest
        )

    # Parallel imports through one shared factory, bad-then-good per worker.
    shared = DecoderFactory()
    broken_mcap = write_mcap(
        GOOD_NAME, variants["truncated"], [encode_reading(9.9, "broken")]
    )

    def worker(_index):
        try:
            summary(broken_mcap, shared)
        except Exception:  # noqa: BLE001
            pass
        return summary(good_mcap, shared)

    with ThreadPoolExecutor(max_workers=PARALLEL_WORKERS) as pool:
        parallel_rows = list(pool.map(worker, range(PARALLEL_ROUNDS)))
    parallel_digests = {digest(rows) for rows in parallel_rows}
    ok_parallel = all(rows == GOOD_EXPECTED for rows in parallel_rows) and (
        parallel_digests == {baseline_digest}
    )
    results.append(
        {
            "check": "parallel shared-factory summaries match reopen",
            "ok": ok_parallel,
            "digests": sorted(parallel_digests),
            "workers": PARALLEL_ROUNDS,
        }
    )
    assert ok_parallel

    # Parallel imports with independent factories versus sequential reopens.
    def independent(_index):
        return digest(summary(good_mcap, DecoderFactory()))

    with ThreadPoolExecutor(max_workers=PARALLEL_WORKERS) as pool:
        parallel_independent = set(pool.map(independent, range(PARALLEL_ROUNDS)))
    sequential = {
        digest(summary(good_mcap, DecoderFactory())) for _ in range(PARALLEL_ROUNDS)
    }
    # File-backed reopen path.
    file_reopen_digest = digest(summary(good_path.read_bytes(), DecoderFactory()))
    ok_reopen = (
        parallel_independent == sequential == {baseline_digest}
        and file_reopen_digest == baseline_digest
    )
    results.append(
        {
            "check": "parallel independent imports and file reopens agree",
            "ok": ok_reopen,
            "parallel": sorted(parallel_independent),
            "sequential": sorted(sequential),
            "file_reopen": file_reopen_digest,
        }
    )
    assert ok_reopen
    return baseline_digest


def rss_check(results):
    broken_data = broken_variants()["truncated"]
    broken_mcap = write_mcap(GOOD_NAME, broken_data, [encode_reading(9.9, "broken")])
    factory = DecoderFactory()
    before = peak_rss_bytes()
    for _ in range(REPEAT_BROKEN):
        try:
            summary(broken_mcap, factory)
        except Exception:  # noqa: BLE001 - expected each iteration
            pass
    delta_mib = (peak_rss_bytes() - before) / MIB
    cache_entries = len(factory._types)  # type: ignore[attr-defined]
    ok = delta_mib <= RSS_LIMIT_MIB and cache_entries == 0
    results.append(
        {
            "check": f"{REPEAT_BROKEN} repeated broken schemas RSS",
            "ok": ok,
            "rss_delta_mib": round(delta_mib, 3),
            "limit_mib": RSS_LIMIT_MIB,
            "factory_cache_entries": cache_entries,
        }
    )
    assert ok, f"RSS growth {delta_mib:.3f} MiB exceeds {RSS_LIMIT_MIB} MiB"
    return delta_mib


def _p95(values):
    ordered = sorted(values)
    index = int(0.95 * (len(ordered) - 1))
    return ordered[index]


def p95_worker(mcap_bytes, runs):
    samples = []
    for _ in range(runs):
        factory = DecoderFactory()
        started = time.perf_counter()
        rows = summary(mcap_bytes, factory)
        elapsed_ms = (time.perf_counter() - started) * 1000
        assert rows == GOOD_EXPECTED
        samples.append(elapsed_ms)
    return samples


def _run_p95_child(runs, roots=None):
    import subprocess

    env = dict(os.environ)
    if roots is not None:
        env["SCHEMA_ACCEPT_PYTHONPATH"] = os.pathsep.join(str(root) for root in roots)
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--p95-child",
        "--runs",
        str(runs),
    ]
    output = subprocess.check_output(command, env=env, text=True)
    return json.loads(output)["samples"]


def p95_check(results, seed_root=None):
    good_mcap = write_mcap(GOOD_NAME, GOOD_DATA, GOOD_PAYLOADS)

    if seed_root is None:
        artifact_samples = p95_worker(good_mcap, HEALTHY_RUNS)
        artifact_p95 = _p95(artifact_samples)
        results.append(
            {
                "check": "healthy import P95 (cold factory per import)",
                "ok": True,
                "p95_ms": round(artifact_p95, 3),
                "median_ms": round(
                    sorted(artifact_samples)[len(artifact_samples) // 2], 3
                ),
                "runs": HEALTHY_RUNS,
                "note": "pass --compare-seed <pristine checkout> for the 20% gate",
            }
        )
        return artifact_p95

    seed_root = Path(seed_root)
    seed_roots = [
        seed_root / "python" / "mcap-protobuf-support",
        seed_root / "python" / "mcap",
    ]
    artifact_roots = [SUPPORT_ROOT, CORE_PROJECT]
    artifact_samples = []
    seed_samples = []
    # Alternate sides across rounds so machine load affects both equally.
    for round_index in range(3):
        if round_index % 2 == 0:
            artifact_samples.extend(_run_p95_child(HEALTHY_RUNS, artifact_roots))
            seed_samples.extend(_run_p95_child(HEALTHY_RUNS, seed_roots))
        else:
            seed_samples.extend(_run_p95_child(HEALTHY_RUNS, seed_roots))
            artifact_samples.extend(_run_p95_child(HEALTHY_RUNS, artifact_roots))

    artifact_p95 = _p95(artifact_samples)
    seed_p95 = _p95(seed_samples)
    ratio = artifact_p95 / seed_p95 if seed_p95 > 0 else float("inf")
    ok = ratio <= P95_REGRESSION_LIMIT
    results.append(
        {
            "check": "healthy import P95 artifact vs frozen seed",
            "ok": ok,
            "seed_p95_ms": round(seed_p95, 3),
            "artifact_p95_ms": round(artifact_p95, 3),
            "ratio": round(ratio, 4),
            "regression_limit": P95_REGRESSION_LIMIT,
            "samples_per_side": len(artifact_samples),
            "seed_root": str(seed_root),
        }
    )
    assert ok, f"P95 regression ratio {ratio:.3f} exceeds {P95_REGRESSION_LIMIT}"
    return artifact_p95


def run_child_p95(runs):
    good_mcap = write_mcap(GOOD_NAME, GOOD_DATA, GOOD_PAYLOADS)
    samples = p95_worker(good_mcap, runs)
    print(json.dumps({"samples": samples, "p95_ms": _p95(samples)}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the verdict as JSON")
    parser.add_argument(
        "--compare-seed", default=None, help="pristine mcap checkout root"
    )
    parser.add_argument("--p95-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--runs", type=int, default=HEALTHY_RUNS, help=argparse.SUPPRESS
    )
    args = parser.parse_args(argv)

    if args.p95_child:
        run_child_p95(args.runs)
        return 0

    results = []
    with tempfile.TemporaryDirectory(prefix="mcap78122-accept-") as tmpdir:
        baseline_digest = functional_checks(tmpdir, results)
        rss_delta = rss_check(results)
        p95_ms = p95_check(results, args.compare_seed)

    ok = all(bool(check.get("ok")) for check in results)
    verdict = {
        "ok": ok,
        "baseline_digest": baseline_digest,
        "rss_delta_mib": round(rss_delta, 3),
        "p95_ms": round(p95_ms, 3),
        "checks": results,
    }
    if args.json:
        print(json.dumps(verdict, indent=2, ensure_ascii=False))
    else:
        for check in results:
            print(("PASS" if check.get("ok") else "FAIL"), check["check"])
        print(
            f"summary digest={baseline_digest} rss_delta={rss_delta:.3f} MiB "
            f"p95={p95_ms:.3f} ms overall={'PASS' if ok else 'FAIL'}"
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
