"""Deterministic synthetic telemetry-archive corpus.

Four required scenarios plus one extra adversarial header probe:

* ``legal_large`` -- many small records with one legal 8 MiB binary field
  (agreement allows up to 16 MiB, input budget 20 MiB).
* ``short_batches`` -- 5 batches x 800 small records (4000 total), replayed
  through several short-read / batch schedules by the comparator.
* ``anom_value_over_cap`` -- 4 delivered small records, then a record whose
  bin32 declares and carries a full 24 MiB body: above the 16 MiB per-value
  agreement (and above the 20 MiB input budget).  Two small records follow it.
* ``anom_buffer_truncated`` -- 3 delivered small records, then a bin32 that
  declares 12 MiB (inside the value agreement) but the file ends after a
  2 MiB body: definitive EOF with an incomplete declared value.
* ``anom_absurd_decl`` -- extra probe: bin32 declares 0xFFFFFFFF (4 GiB-1)
  with only a handful of body bytes.

The whole corpus is kept well under the 64 MiB test-file ceiling.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import time
from pathlib import Path

import msgpack

from .policy import LEGAL_LARGE_BYTES, MiB

LAB_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = LAB_DIR / "samples"
EVIDENCE_DIR = LAB_DIR / "evidence"
MANIFEST_PATH = SAMPLES_DIR / "MANIFEST.json"

SEED = 20261208

LEGAL_LARGE_NAME = "legal_large"
SHORT_BATCHES_NAME = "short_batches"
OVER_CAP_NAME = "anom_value_over_cap"
TRUNCATED_NAME = "anom_buffer_truncated"
ABSURD_NAME = "anom_absurd_decl"

#: Policy numbers shared with the receiver / verification criteria.
MAX_VALUE_BYTES = 16 * MiB
MAX_INPUT_BYTES = 20 * MiB
CORPUS_CEILING_BYTES = 64 * MiB

PREFIX_SMALL = 12
SUFFIX_SMALL = 12
SHORT_BATCH_COUNT = 5
SHORT_RECORDS_PER_BATCH = 800

OVER_CAP_DECLARED = 24 * MiB
TRUNC_DECLARED = 12 * MiB
TRUNC_ACTUAL_BODY = 2 * MiB
ABSURD_DECLARED = 0xFFFFFFFF


def deterministic_bytes(n: int, seed: int = SEED) -> bytes:
    """Return *n* deterministic bytes (chunked PRNG fill, fast for MiB)."""
    rng = random.Random(seed)
    chunks = []
    remaining = n
    while remaining > 0:
        size = min(remaining, 1 << 20)
        chunks.append(rng.randbytes(size))
        remaining -= size
    return b"".join(chunks)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def small_record(seq: int, batch: int = 0, payload_len: int | None = None) -> dict:
    if payload_len is None:
        payload_len = 128 + (seq * 37) % 160
    return {
        "seq": seq,
        "batch": batch,
        "ts": 1_733_600_000 + seq,
        "kind": "telemetry-small",
        "zone": "cn-north-1",
        "payload": deterministic_bytes(payload_len, seed=SEED + seq),
    }


def pack_record(record: dict) -> bytes:
    return msgpack.packb(record, use_bin_type=True)


def crafted_bin_map(*, seq: int, kind: str, declared_len: int, body: bytes) -> bytes:
    """Build a 3-key map ``{seq, kind, payload: bin32(declared)+body}``.

    The bin header length is taken from *declared_len* even when *body* is
    shorter (truncation samples) or, for the over-cap sample, equal to it.
    """
    out = bytearray()
    out.append(0x83)  # fixmap with 3 entries
    out += msgpack.packb("seq")
    out += msgpack.packb(seq)
    out += msgpack.packb("kind")
    out += msgpack.packb(kind)
    out += msgpack.packb("payload")
    out += struct.pack(">BI", 0xC6, declared_len)  # bin32 header
    out += body
    return bytes(out)


def _write_sample(name: str, payload: bytes) -> dict:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    path = SAMPLES_DIR / f"{name}.mp"
    path.write_bytes(payload)
    return {
        "name": name,
        "file": path.name,
        "path": str(path),
        "bytes": len(payload),
        "sha256": sha256_hex(payload),
    }


def build_legal_large() -> tuple[bytes, dict]:
    big_payload = deterministic_bytes(LEGAL_LARGE_BYTES, seed=SEED + 1)
    parts = [pack_record(small_record(seq, batch=0)) for seq in range(PREFIX_SMALL)]
    big_record = {
        "seq": 100,
        "batch": 0,
        "ts": 1_733_600_0100,
        "kind": "large-bin",
        "zone": "cn-north-1",
        "large": True,
        "payload": big_payload,
    }
    parts.append(pack_record(big_record))
    parts.extend(pack_record(small_record(seq, batch=0)) for seq in range(101, 101 + SUFFIX_SMALL))
    data = b"".join(parts)
    expected_seqs = list(range(PREFIX_SMALL)) + [100] + list(range(101, 101 + SUFFIX_SMALL))
    meta = {
        "role": "legal-large-value",
        "description": "12 small records, one legal 8 MiB bin record (seq=100), 12 small records",
        "record_count": len(expected_seqs),
        "expected_seqs": expected_seqs,
        "big_seq": 100,
        "big_bytes": LEGAL_LARGE_BYTES,
        "big_sha256": sha256_hex(big_payload),
        "expected_error": None,
    }
    return data, meta


def build_short_batches() -> tuple[bytes, dict]:
    parts = []
    total = SHORT_BATCH_COUNT * SHORT_RECORDS_PER_BATCH
    for batch in range(SHORT_BATCH_COUNT):
        base = batch * SHORT_RECORDS_PER_BATCH
        for offset in range(SHORT_RECORDS_PER_BATCH):
            seq = base + offset
            parts.append(pack_record(small_record(seq, batch=batch)))
    data = b"".join(parts)
    meta = {
        "role": "short-record-batches",
        "description": (
            f"{SHORT_BATCH_COUNT} batches x {SHORT_RECORDS_PER_BATCH} small records "
            f"({total} total); replayed with several chunk/batch schedules"
        ),
        "record_count": total,
        "expected_seqs": list(range(total)),
        "batches": SHORT_BATCH_COUNT,
        "expected_error": None,
    }
    return data, meta


def build_over_cap() -> tuple[bytes, dict]:
    body = deterministic_bytes(OVER_CAP_DECLARED, seed=SEED + 2)
    parts = [pack_record(small_record(seq, batch=0)) for seq in range(4)]
    parts.append(
        crafted_bin_map(seq=4, kind="length-over-cap", declared_len=OVER_CAP_DECLARED, body=body)
    )
    parts.extend(pack_record(small_record(seq, batch=0)) for seq in (5, 6))
    data = b"".join(parts)
    meta = {
        "role": "length-anomaly-value-budget",
        "description": (
            "4 delivered small records; then a full 24 MiB bin32 value that "
            "exceeds the 16 MiB per-value agreement; 2 trailing small records"
        ),
        "record_count_delivered_by_budgeted_reader": 4,
        "prefix_seqs": [0, 1, 2, 3],
        "bad_record_seq_in_map": 4,
        "bad_field": "bin",
        "bad_declared_bytes": OVER_CAP_DECLARED,
        "bad_body_bytes_present": OVER_CAP_DECLARED,
        "expected_error": "record_value_too_large",
    }
    return data, meta


def build_truncated() -> tuple[bytes, dict]:
    body = deterministic_bytes(TRUNC_ACTUAL_BODY, seed=SEED + 3)
    parts = [pack_record(small_record(seq, batch=0)) for seq in range(3)]
    parts.append(
        crafted_bin_map(
            seq=3,
            kind="declared-but-truncated",
            declared_len=TRUNC_DECLARED,
            body=body,
        )
    )
    data = b"".join(parts)
    meta = {
        "role": "length-anomaly-buffer-eof",
        "description": (
            "3 delivered small records; then a bin32 declaring 12 MiB (inside "
            "the 16 MiB agreement) with only 2 MiB body before definitive EOF"
        ),
        "record_count_delivered_by_budgeted_reader": 3,
        "prefix_seqs": [0, 1, 2],
        "bad_record_seq_in_map": 3,
        "bad_field": "bin",
        "bad_declared_bytes": TRUNC_DECLARED,
        "bad_body_bytes_present": TRUNC_ACTUAL_BODY,
        "expected_error": "archive_truncated",
    }
    return data, meta


def build_absurd() -> tuple[bytes, dict]:
    body = b"\x00" * 64
    parts = [pack_record(small_record(seq, batch=0)) for seq in range(3)]
    parts.append(
        crafted_bin_map(
            seq=3,
            kind="absurd-declaration",
            declared_len=ABSURD_DECLARED,
            body=body,
        )
    )
    data = b"".join(parts)
    meta = {
        "role": "length-anomaly-absurd-decl",
        "description": "bin32 declares 0xFFFFFFFF (4 GiB-1) with 64 body bytes",
        "record_count_delivered_by_budgeted_reader": 3,
        "prefix_seqs": [0, 1, 2],
        "bad_record_seq_in_map": 3,
        "bad_field": "bin",
        "bad_declared_bytes": ABSURD_DECLARED,
        "bad_body_bytes_present": len(body),
        "expected_error": "record_value_too_large",
    }
    return data, meta


_BUILDERS = [
    (LEGAL_LARGE_NAME, build_legal_large),
    (SHORT_BATCHES_NAME, build_short_batches),
    (OVER_CAP_NAME, build_over_cap),
    (TRUNCATED_NAME, build_truncated),
    (ABSURD_NAME, build_absurd),
]


def build_all() -> dict:
    """Generate (or regenerate) the corpus and write MANIFEST.json."""
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    entries = []
    total = 0
    for name, builder in _BUILDERS:
        data, meta = builder()
        file_meta = _write_sample(name, data)
        total += file_meta["bytes"]
        entries.append({**file_meta, **meta})
    manifest = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": SEED,
        "limits": {
            "max_value_bytes": MAX_VALUE_BYTES,
            "max_input_bytes": MAX_INPUT_BYTES,
            "corpus_ceiling_bytes": CORPUS_CEILING_BYTES,
            "legal_large_bytes": LEGAL_LARGE_BYTES,
        },
        "total_data_bytes": total,
        "total_data_mib": round(total / MiB, 3),
        "corpus_within_64_mib": total <= CORPUS_CEILING_BYTES,
        "samples": entries,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    return manifest


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text())


def sample_path(name: str) -> Path:
    return SAMPLES_DIR / f"{name}.mp"


if __name__ == "__main__":
    manifest = build_all()
    print(f"corpus written to {SAMPLES_DIR}")
    for sample in manifest["samples"]:
        print(
            f"  {sample['name']:28s} {sample['bytes'] / MiB:8.3f} MiB  "
            f"sha256={sample['sha256'][:16]}...  {sample['role']}"
        )
    print(
        f"  total={manifest['total_data_mib']} MiB "
        f"(ceiling {CORPUS_CEILING_BYTES // MiB} MiB, "
        f"within={manifest['corpus_within_64_mib']})"
    )
