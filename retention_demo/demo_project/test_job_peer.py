"""Process B ("peer collector"): the other local collection process.

Its single marker-synchronized test creates an evidence workspace and a
sentinel, publishes ``b.active`` (session dir + checksum), then blocks until
process A has finished its session-exit pruning and published
``a.prune-done``.  It then verifies its evidence is byte-identical -- proving
A's concurrency-safe pruning skipped an active, lock-held directory -- and
publishes ``b.survived``.

Because every B test passes under policy ``failed``, B's own session directory
is reclaimed by B's session-exit finalization after the checkpoint.  The
orchestrator records the protected-skipped decision in A's prune report and in
``b.survived``.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("RETENTION_DEMO_ROLE") != "peer",
    reason="peer role runs only under run_demo.py with RETENTION_DEMO_ROLE=peer",
)


@pytest.mark.sync_point("peer_holds_active_directory")
def test_hold_peer_active_directory(evidence_dir: Path, sync) -> None:
    sentinel = evidence_dir / "peer-active-evidence.txt"
    sentinel.write_text(
        "I am the other active local collection process.\n"
        "My session.lock is flock-held for the whole run.\n",
        encoding="utf-8",
    )
    checksum_before = sync.sha256_file(sentinel)
    session_dir = evidence_dir.parents[1]

    sync.signal(
        "b.active",
        {
            "role": "peer-B",
            "pid": os.getpid(),
            "session_id": session_dir.name,
            "session_dir": str(session_dir),
            "case_dir": str(evidence_dir),
            "sentinel": str(sentinel),
            "sentinel_sha256": checksum_before,
        },
    )

    owner_finished = sync.wait_for("a.prune-done", timeout=120.0)

    checksum_after = sync.sha256_file(sentinel)
    assert checksum_after == checksum_before, (
        "peer evidence changed or was deleted while owner-A ran its prune"
    )
    assert sentinel.is_file(), "peer sentinel vanished during owner-A pruning"

    prune_report = owner_finished.get("prune", {})
    protected_ids = {item.get("session_id") for item in prune_report.get("protected", [])}
    assert session_dir.name in protected_ids, (
        f"peer session {session_dir.name} was not listed as protected in A's prune report: "
        f"{protected_ids}"
    )

    sync.signal(
        "b.survived",
        {
            "role": "peer-B",
            "session_id": session_dir.name,
            "session_dir": str(session_dir),
            "sentinel_sha256_before": checksum_before,
            "sentinel_sha256_after": checksum_after,
            "owner_prune_removed_count": prune_report.get("removed_count"),
            "owner_prune_cap": prune_report.get("cap"),
            "protected_session_ids": sorted(protected_ids),
        },
    )
