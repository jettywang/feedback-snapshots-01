"""Tests for the archive_budget_lab two-budget receiver and its evidence.

These are fast, self-contained synthetic streams (the 35 MiB acceptance
corpus is exercised by ``archive_budget_lab.verify`` / ``run_check.sh``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import msgpack  # noqa: E402

from archive_budget_lab.policy import (  # noqa: E402
    MiB,
    ArchiveLimits,
    ArchiveTruncated,
    RecordValueTooLarge,
)
from archive_budget_lab.receiver import run_feed_schedule  # noqa: E402


def _record(seq: int, payload: bytes, **extra) -> dict:
    record = {"seq": seq, "kind": "telemetry", "payload": payload}
    record.update(extra)
    return record


def _write_stream(path: Path, chunks: list[bytes]) -> None:
    path.write_bytes(b"".join(chunks))


def test_alignment_invariant_rejects_value_bigger_than_input_budget() -> None:
    with pytest.raises(ValueError, match="max_value_bytes"):
        ArchiveLimits(max_value_bytes=20 * MiB, max_input_bytes=16 * MiB)


@pytest.mark.parametrize("backend", ["c", "py"])
def test_legal_large_value_survives_tiny_short_reads(tmp_path: Path, backend: str) -> None:
    big = bytes((i * 17 + 3) & 0xFF for i in range(300_000))  # ~293 KiB, many chunks
    parts = [msgpack.packb(_record(seq, b"small-" + str(seq).encode())) for seq in range(6)]
    parts.append(msgpack.packb(_record(100, big, large=True)))
    parts += [msgpack.packb(_record(101 + i, b"tail")) for i in range(4)]
    stream = b"".join(parts)
    sample = tmp_path / "legal.mp"
    _write_stream(sample, [stream])

    result = run_feed_schedule(
        sample,
        backend=backend,
        limits=ArchiveLimits(max_value_bytes=8 * MiB, max_input_bytes=16 * MiB),
        chunk_size=37,
        batch_chunks=8,
    )
    assert result.error is None
    assert result.delivered_count == 11
    assert [r["seq"] for r in result.delivered] == [0, 1, 2, 3, 4, 5, 100, 101, 102, 103, 104]
    big_record = next(r for r in result.delivered if r["seq"] == 100)
    assert big_record["payload"] == big
    assert result.bytes_fed == len(stream)
    assert result.input_live_peak_bytes <= 16 * MiB
    assert result.input_capacity_peak_bytes <= 16 * MiB


@pytest.mark.parametrize("backend", ["c", "py"])
def test_over_cap_declaration_rejected_at_header_and_prefix_kept(
    tmp_path: Path, backend: str
) -> None:
    # Three delivered small records, then a bin32 declaring 1 MiB while the
    # agreement allows only 4 KiB; the body is present but must never be
    # accumulated before the value budget fires.
    prefix = [msgpack.packb(_record(seq, b"x" * 32)) for seq in range(3)]
    bad_header = b"\x83" + msgpack.packb("seq") + msgpack.packb(3)
    bad_header += msgpack.packb("kind") + msgpack.packb("oversize")
    bad_header += msgpack.packb("payload") + b"\xc6\x00\x10\x00\x00"  # 1 MiB
    body = b"z" * (1 * MiB)
    suffix = msgpack.packb(_record(9, b"after"))
    sample = tmp_path / "overcap.mp"
    sample.write_bytes(b"".join(prefix) + bad_header + body + suffix)

    result = run_feed_schedule(
        sample,
        backend=backend,
        limits=ArchiveLimits(max_value_bytes=4 * 1024, max_input_bytes=64 * 1024),
        chunk_size=128,
        batch_chunks=4,
    )
    assert isinstance(result.error, RecordValueTooLarge)
    assert result.error.declared == 1 * MiB
    assert result.error.limit == 4 * 1024
    assert [r["seq"] for r in result.delivered] == [0, 1, 2]
    assert result.bytes_fed <= 128 * 4  # stopped inside the first batch
    assert result.input_capacity_peak_bytes <= 64 * 1024


@pytest.mark.parametrize("backend", ["c", "py"])
def test_truncated_declared_value_raises_explicit_error(
    tmp_path: Path, backend: str
) -> None:
    prefix = [msgpack.packb(_record(seq, b"y" * 16)) for seq in range(2)]
    bad = b"\x83" + msgpack.packb("seq") + msgpack.packb(2)
    bad += msgpack.packb("kind") + msgpack.packb("trunc")
    bad += msgpack.packb("payload") + b"\xc6\x00\x01\x00\x00"  # declares 64 KiB
    bad += b"q" * 1024  # only 1 KiB body, then EOF
    sample = tmp_path / "trunc.mp"
    sample.write_bytes(b"".join(prefix) + bad)

    result = run_feed_schedule(
        sample,
        backend=backend,
        limits=ArchiveLimits(max_value_bytes=1 * MiB, max_input_bytes=2 * MiB),
        chunk_size=256,
        batch_chunks=16,
    )
    assert isinstance(result.error, ArchiveTruncated)
    assert result.error.records_delivered == 2
    assert [r["seq"] for r in result.delivered] == [0, 1]
    assert result.pending_at_end_bytes > 0


def test_generated_evidence_criteria_pass() -> None:
    criteria_path = REPO_ROOT / "archive_budget_lab" / "evidence" / "criteria.json"
    if not criteria_path.exists():
        pytest.skip("run archive_budget_lab.verify to generate evidence")
    data = json.loads(criteria_path.read_text())
    assert data["overall_pass"] is True
    assert data["hard_failed"] == []


def test_committed_corpus_respects_64_mib_ceiling() -> None:
    manifest_path = REPO_ROOT / "archive_budget_lab" / "samples" / "MANIFEST.json"
    if not manifest_path.exists():
        pytest.skip("corpus not generated")
    manifest = json.loads(manifest_path.read_text())
    assert manifest["total_data_bytes"] <= 64 * MiB
    assert len(manifest["samples"]) == 5
