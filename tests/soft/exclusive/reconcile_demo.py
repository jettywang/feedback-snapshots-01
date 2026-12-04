# ruff: noqa: T201  # this standalone scenario script reports its ledger to stdout
"""Runnable two-clock-point acceptance demo for soft-lock reconciliation.

Run from the repository root with the project environment::

    .venv/bin/python tests/soft/exclusive/reconcile_demo.py

The script stages a temporary lock tree, parks an injectable job clock at the
two points from the task acceptance evidence, and prints the candidate ledger
plus the final reconciliation report. It exits non-zero if the safety
invariants do not hold:

* at T1 the old marker is past the reclaim age and its holder is gone;
* at T2 one path is legitimately re-acquired by a live new generation and
  another replacement is unconfirmable;
* the genuinely stale candidate is actually cleaned;
* the re-acquired and the continuously held normal locks survive untouched.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

from filelock import MarkerSoftFileLock
from filelock._identity import host_name, process_start_token
from filelock._soft._maintenance import (
    CandidateStatus,
    ReconcilePolicy,
    SoftLockReconciler,
    load_candidate_records,
)
from filelock._soft._records import OwnerRecord, encode_marker

DEAD_PID = 2**22 + 1


class FrozenClock:
    def __init__(self, start: float) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def set(self, value: float) -> None:
        self._now = value

    def advance(self, seconds: float) -> None:
        self._now += seconds


def stage_marker(path: Path, *, pid: int = DEAD_PID, live: bool = False, mtime: float) -> None:
    start = process_start_token(os.getpid()) if live else None
    record = OwnerRecord(
        pid=os.getpid() if live else pid,
        hostname=host_name(),
        mode="exclusive",
        start=start,
    )
    path.write_bytes(encode_marker(record))
    os.utime(path, (mtime, mtime))


def main() -> int:
    work_root = Path(tempfile.mkdtemp(prefix="filelock-reconcile-demo-"))
    root = work_root / "business-locks"
    root.mkdir()
    record_dir = work_root / "maintenance-ledger"

    clock = FrozenClock(time.time())
    t1 = clock()
    t2 = t1 + 120
    old_time = t1 - 3600

    cleaned_path = root / "finished-job.lock"
    raced_path = root / "reused-directory.lock"
    healthy_path = root / "always-on-job.lock"
    uncertain_path = root / "partial-write.lock"

    stage_marker(cleaned_path, mtime=old_time)
    stage_marker(raced_path, mtime=old_time)
    stage_marker(uncertain_path, mtime=old_time)

    healthy_lock = MarkerSoftFileLock(healthy_path)
    healthy_lock.acquire()
    try:
        tool = SoftLockReconciler(root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock)

        print(f"[T1] clock={t1:.0f} reconcile: old markers are reclaimable")
        reconcile_report = tool.reconcile()
        for candidate in reconcile_report.items:
            print(f"  candidate {candidate.lock_name:<24} decision={candidate.decision:<11} "
                  f"holder={candidate.holder.state if candidate.holder else '-'}")
        assert reconcile_report.counts["total"] == 4

        print(f"[T2] clock={t2:.0f} business reuses the raced directory with a new generation")
        clock.set(t2)
        replacement = root / ".new-generation.tmp"
        stage_marker(replacement, live=True, mtime=t2)
        replacement.replace(raced_path)
        os.utime(raced_path, (t2, t2))
        uncertain_path.write_bytes(b"filelock/2\npid=" + str(os.getpid()).encode() + b"\nmode=exclusive")
        os.utime(uncertain_path, (t2, t2))

        report = tool.reclaim()
        print("reclaim counts:", report.counts)
        for candidate in load_candidate_records(record_dir):
            print(f"  {candidate.lock_name:<24} {candidate.status:<13} {candidate.reason or ''}")

        assert not cleaned_path.exists(), "the verified stale marker must be cleaned"
        assert raced_path.exists(), "the legitimately re-acquired marker must survive"
        assert healthy_path.exists(), "the uninterrupted normal lock must survive"
        assert uncertain_path.exists(), "the unconfirmable item must be retained"
        assert healthy_lock.is_locked, "the held normal lock must still be held"

        statuses = [candidate.status for candidate in load_candidate_records(record_dir)]
        assert CandidateStatus.RECLAIMED in statuses
        assert CandidateStatus.SUPERSEDED in statuses
        assert statuses.count(CandidateStatus.KEPT_ACTIVE) == 2
        assert statuses.count(CandidateStatus.UNCONFIRMED) == 2

        print(f"DEMO OK — ledger: {record_dir}")
        print(f"  actual cleanup: {[item.lock_path for item in report.reclaimed]}")
        print(f"  uninterrupted normal locks: {[item.lock_path for item in report.active_locks]}")
        return 0
    except AssertionError as error:
        print(f"DEMO FAILED: {error}", file=sys.stderr)
        return 1
    finally:
        if healthy_lock.is_locked:
            healthy_lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
