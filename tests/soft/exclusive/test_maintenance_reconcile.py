"""Acceptance tests for the safe reconcile-then-reclaim maintenance entry.

The scenario freezes the job clock at the two points called out by the task:

* T1: an old marker has aged past the reclaim threshold and its holder is gone,
  so the reconcile pass writes explicit ``reclaimable`` candidate records;
* T2: before the reclaim pass runs, one path is legitimately re-acquired by a
  live holder publishing a new generation, and another candidate is replaced by
  an unreadable partial record.

The ledger under the temporary record directory must keep explicit candidate
records, report the one actual cleanup, and leave the re-acquired and the
continuously-held normal locks uninterrupted.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Final

import pytest

import filelock
from filelock import MarkerSoftFileLock, Timeout
from filelock._identity import host_name, process_start_token
from filelock._soft._maintenance import (
    CandidateDecision,
    CandidateStatus,
    ReconcilePolicy,
    SoftLockReconciler,
    load_candidate_records,
    load_latest_maintenance_report,
    main,
    reclaim_soft_locks,
    reconcile_soft_locks,
)
from filelock._soft._records import STRICT_SOFT_SENTINEL_RECORD, OwnerRecord, encode_marker

if TYPE_CHECKING:
    from collections.abc import Callable

#: A PID that is reliably dead on the test host (mirrors recovery_helpers).
DEAD_PID: Final[int] = 2**22 + 1

OLD_AGE_SECONDS: Final[float] = 3600.0
CLOCK_STEP_SECONDS: Final[float] = 120.0


class FrozenJobClock:
    """Controllable wall clock used to park the job at the two scenario points."""

    def __init__(self, start: float) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def set(self, value: float) -> None:
        self._now = value

    def advance(self, seconds: float) -> None:
        self._now += seconds


def write_marker(
    path: Path,
    *,
    pid: int = DEAD_PID,
    live: bool = False,
    mode: str = "exclusive",
    token: str | None = None,
    duration: float | None = None,
    mtime: float | None = None,
    replace: bool = False,
) -> Path:
    start = process_start_token(os.getpid()) if live else None
    record = OwnerRecord(
        pid=os.getpid() if live else pid,
        hostname=host_name(),
        mode=mode,  # type: ignore[arg-type]
        token=token,
        lease_duration=duration,
        start=start,
    )
    payload = encode_marker(record)
    if replace:
        temporary = path.parent / f".{path.name}.generation.tmp"
        temporary.write_bytes(payload)
        temporary.replace(path)
    else:
        path.write_bytes(payload)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def candidate_map(record_dir: Path) -> dict[str, object]:
    """Map ``(lock_path, candidate_id)`` is unnecessary; index records by id."""
    return {record.candidate_id: record for record in load_candidate_records(record_dir)}


def test_two_clock_points_ledger_cleanup_and_uninterrupted_locks(tmp_path: Path) -> None:
    clock = FrozenJobClock(time.time())
    t1 = clock()  # Clock point T1: the old marker is past the reclaim age.
    t2 = t1 + CLOCK_STEP_SECONDS  # Clock point T2: another holder has just changed generation.
    old_mtime = t1 - OLD_AGE_SECONDS

    root = tmp_path / "business-locks"
    root.mkdir()
    record_dir = tmp_path / "maintenance-ledger"

    cleaned_path = root / "finished-job.lock"
    raced_path = root / "reused-directory.lock"
    healthy_path = root / "always-on-job.lock"
    uncertain_path = root / "partial-write.lock"

    cleaned_ino = write_marker(cleaned_path, mtime=old_mtime).stat().st_ino
    write_marker(raced_path, mtime=old_mtime)
    write_marker(uncertain_path, mtime=old_mtime)

    # A genuine business lock held by a live process throughout the exercise.
    healthy_lock = MarkerSoftFileLock(healthy_path)
    healthy_lock.acquire()
    try:
        assert healthy_lock.is_locked
        healthy_bytes = healthy_path.read_bytes()
        healthy_ino = healthy_path.stat().st_ino

        tool = SoftLockReconciler(root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock)

        # ---- Point T1: reconcile proposes explicit candidates -----------------
        reconcile_report = tool.reconcile()
        assert reconcile_report.counts["total"] == 4
        by_path = {item.lock_path: item for item in reconcile_report.items}
        assert by_path[str(cleaned_path)].decision == CandidateDecision.RECLAIMABLE
        assert by_path[str(raced_path)].decision == CandidateDecision.RECLAIMABLE
        assert by_path[str(uncertain_path)].decision == CandidateDecision.RECLAIMABLE
        assert by_path[str(healthy_path)].decision == CandidateDecision.WATCH
        assert by_path[str(cleaned_path)].holder is not None
        assert by_path[str(cleaned_path)].holder.state == "stale"
        assert by_path[str(healthy_path)].holder is not None
        assert by_path[str(healthy_path)].holder.state == "live"

        candidate_files = sorted((record_dir / "candidates").glob("*.json"))
        assert len(candidate_files) == 4
        for candidate_file in candidate_files:
            payload = json.loads(candidate_file.read_text(encoding="utf-8"))
            assert payload["schema"] == "filelock-maintenance-candidate/v1"
            assert payload["status"] == CandidateStatus.PENDING
            assert payload["generation"]["content_sha256"]
        observed_ids = {item.candidate_id for item in reconcile_report.items}
        assert {path.stem for path in candidate_files} == observed_ids

        # ---- Point T2: the business reuses two paths during the scan window ---
        clock.set(t2)
        write_marker(raced_path, live=True, mtime=t2, replace=True)
        raced_new_bytes = raced_path.read_bytes()
        raced_new_ino = raced_path.stat().st_ino
        assert raced_new_ino != by_path[str(raced_path)].generation.ino

        # A replacement that cannot be parsed or attributed must fail closed.
        uncertain_path.write_bytes(b"filelock/2\npid=" + str(os.getpid()).encode("ascii") + b"\nmode=exclusive")
        os.utime(uncertain_path, (t2, t2))

        # ---- Reclaim re-verifies generation, holder and age ------------------
        reclaim_report = tool.reclaim()
        records = candidate_map(record_dir)
        latest = load_latest_maintenance_report(record_dir)
        assert latest is not None
        assert latest.run_id == reclaim_report.run_id
        assert latest.counts == reclaim_report.counts

        # The genuinely abandoned candidate was actually cleaned.
        assert not cleaned_path.exists()
        cleaned_candidate = records[by_path[str(cleaned_path)].candidate_id]
        assert cleaned_candidate.status == CandidateStatus.RECLAIMED
        assert cleaned_candidate.resolution is not None
        assert cleaned_candidate.resolution["removed_generation"]["ino"] == cleaned_ino
        assert [item.lock_path for item in reclaim_report.reclaimed] == [str(cleaned_path)]

        # The raced path keeps the NEW generation; the old item is preserved with
        # a clear superseded status and linked to the new candidate record.
        assert raced_path.exists()
        assert raced_path.read_bytes() == raced_new_bytes
        assert raced_path.stat().st_ino == raced_new_ino
        raced_old = records[by_path[str(raced_path)].candidate_id]
        assert raced_old.status == CandidateStatus.SUPERSEDED
        assert raced_old.replaced_by is not None
        raced_new = records[raced_old.replaced_by]
        assert raced_new.status == CandidateStatus.KEPT_ACTIVE
        assert raced_new.holder is not None and raced_new.holder.state == "live"
        assert raced_old.generation.ino == by_path[str(raced_path)].generation.ino
        assert "live holder" in (raced_old.reason or "")
        assert [item.lock_path for item in reclaim_report.active_locks].count(str(raced_path)) == 1

        # The unconfirmable replacement keeps the original candidate item and file.
        assert uncertain_path.exists()
        uncertain_old = records[by_path[str(uncertain_path)].candidate_id]
        assert uncertain_old.status == CandidateStatus.UNCONFIRMED
        assert uncertain_old.resolution is not None
        assert uncertain_old.resolution["change"] == "generation-changed-unconfirmed"
        uncertain_replacements = [
            record
            for record in load_candidate_records(record_dir)
            if record.lock_path == str(uncertain_path) and record.candidate_id != uncertain_old.candidate_id
        ]
        assert len(uncertain_replacements) == 1
        assert uncertain_replacements[0].status == CandidateStatus.UNCONFIRMED

        # The continuously held normal lock is untouched and still functional.
        assert healthy_path.exists()
        assert healthy_path.read_bytes() == healthy_bytes
        assert healthy_path.stat().st_ino == healthy_ino
        assert healthy_lock.is_locked
        healthy_record = records[by_path[str(healthy_path)].candidate_id]
        assert healthy_record.status == CandidateStatus.KEPT_ACTIVE
        contender = MarkerSoftFileLock(healthy_path, timeout=0)
        with pytest.raises(Timeout):
            contender.acquire()
        healthy_lock.release()
        assert not healthy_path.exists()

        # The audit trail records every observation and the real actions.
        events = [json.loads(line) for line in (record_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        event_names = [event["event"] for event in events]
        assert event_names.count("candidate-observed") == 4
        assert "reclaim-executed" in event_names
        assert "generation-superseded" in event_names
        assert "generation-change-unconfirmed" in event_names
        reclaimed_event = next(event for event in events if event["event"] == "reclaim-executed")
        assert reclaimed_event["lock_path"] == str(cleaned_path)

        # Report counts describe the full ledger the operator can query.
        assert reclaim_report.counts["reclaimed"] == 1
        assert reclaim_report.counts["superseded"] == 1
        assert reclaim_report.counts["kept-active"] == 2
        assert reclaim_report.counts["unconfirmed"] == 2
    finally:
        if healthy_lock.is_locked:
            healthy_lock.release()


def test_functional_entry_points_and_disk_query_api(tmp_path: Path) -> None:
    clock = FrozenJobClock(time.time())
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"
    stale = write_marker(root / "legacy.lock", pid=DEAD_PID, mtime=clock() - 100)
    # A legacy plain holder record (the classic SoftFileLock format).
    legacy = root / "classic.lock"
    legacy.write_text(f"{DEAD_PID}\n{host_name()}\n", encoding="utf-8")
    os.utime(legacy, (clock() - 100, clock() - 100))

    report = reconcile_soft_locks(root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock)
    assert report.counts["total"] == 2
    assert stale.stat().st_ino > 0

    # A second entry point resumes from the persisted ledger (new process shape).
    final_report = reclaim_soft_locks(record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock)
    assert final_report.counts["reclaimed"] == 2
    assert not (root / "legacy.lock").exists()
    assert not legacy.exists()

    records = load_candidate_records(record_dir)
    assert all(record.status == CandidateStatus.RECLAIMED for record in records)
    latest = load_latest_maintenance_report(record_dir)
    assert latest is not None and latest.phase == "reclaim"
    assert load_candidate_records(tmp_path / "missing-ledger") == ()
    assert load_latest_maintenance_report(tmp_path / "missing-ledger") is None


def test_dry_run_validates_without_removing(tmp_path: Path) -> None:
    clock = FrozenJobClock(time.time())
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"
    target = write_marker(root / "stale.lock", mtime=clock() - 3600)

    report = SoftLockReconciler(
        root,
        record_dir=record_dir,
        policy=ReconcilePolicy(grace_period=2.0, dry_run=True),
        clock=clock,
    ).run()

    assert target.exists()
    assert report.counts["planned"] == 1
    assert report.counts["reclaimed"] == 0
    candidate = load_candidate_records(record_dir)[0]
    assert candidate.status == CandidateStatus.PLANNED
    assert candidate.resolution is not None and candidate.resolution["dry_run"] is True
    events = (record_dir / "events.jsonl").read_text(encoding="utf-8")
    assert "reclaim-planned" in events

    # A follow-up real pass over the same ledger still performs the cleanup.
    real_report = reclaim_soft_locks(record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock)
    assert not target.exists()
    assert real_report.counts["reclaimed"] == 1


def test_lease_ttl_and_fresh_marker_timeliness(tmp_path: Path) -> None:
    clock = FrozenJobClock(time.time())
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"

    expired_lease = write_marker(
        root / "expired-lease.lock",
        live=True,
        mode="lease",
        token="a" * 32,
        duration=10.0,
        mtime=clock() - 100,
    )
    fresh_lease = write_marker(
        root / "fresh-lease.lock",
        live=True,
        mode="lease",
        token="b" * 32,
        duration=30.0,
        mtime=clock() - 1,
    )

    report = SoftLockReconciler(
        root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock
    ).run()
    by_path = {item.lock_path: item for item in report.items}
    assert by_path[str(expired_lease)].status == CandidateStatus.RECLAIMED
    assert not expired_lease.exists()
    assert by_path[str(fresh_lease)].status == CandidateStatus.KEPT_ACTIVE
    assert fresh_lease.exists()


def test_strict_sentinel_and_recovery_sidecars_are_not_candidates(tmp_path: Path) -> None:
    clock = FrozenJobClock(time.time())
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"

    sentinel = root / "strict-resource.lock"
    sentinel.write_text(STRICT_SOFT_SENTINEL_RECORD, encoding="utf-8")
    sidecar = root / f"strict-resource.lock.break.{DEAD_PID}.{'0' * 32}"
    sidecar.write_text(f"filelock/break\n{DEAD_PID}\n", encoding="utf-8")
    claims_dir = root / "strict-resource.lock.filelock" / "claims"
    claims_dir.mkdir(parents=True)
    (claims_dir / f"held-v1-{'c' * 32}.claim").write_bytes(b"x")
    abandoned = write_marker(root / "plain-stale.lock", mtime=clock() - 3600)

    report = SoftLockReconciler(
        root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock
    ).reconcile()
    candidate_paths = {item.lock_path for item in report.items}
    assert str(sentinel) not in candidate_paths
    assert str(sidecar) not in candidate_paths
    assert str(abandoned) in candidate_paths
    assert any(skipped["path"] == str(sentinel) and "strict" in skipped["reason"] for skipped in report.skipped)

    reclaim_report = SoftLockReconciler(
        root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock
    ).reclaim()
    assert reclaim_report.counts["reclaimed"] == 1
    assert sentinel.exists() and sidecar.exists()
    assert not abandoned.exists()


def test_module_clock_seam_can_be_frozen_by_patch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"
    target = write_marker(root / "clock-seam.lock", mtime=1_000_000.0)
    frozen_wall = 1_000_000.0 + 3600
    monkeypatch.setattr(
        "filelock._soft._maintenance.time",
        SimpleNamespace(time=lambda: frozen_wall),
    )
    report = SoftLockReconciler(root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0)).run()
    assert report.counts["reclaimed"] == 1
    assert not target.exists()


def test_cli_main_reports_cleanup(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"
    target = write_marker(root / "cli-job.lock", mtime=time.time() - 3600)

    exit_code = main([str(root), "--record-dir", str(record_dir), "--grace-period", "2"])
    output = capsys.readouterr().out
    summary = json.loads(output)
    assert exit_code == 0
    assert summary["counts"]["reclaimed"] == 1
    assert summary["reclaimed"] == [str(target)]
    assert not target.exists()
    latest = load_latest_maintenance_report(record_dir)
    assert latest is not None and latest.counts["reclaimed"] == 1

    # --reconcile-only leaves the marker in place and writes candidates.
    other = write_marker(root / "cli-observe.lock", mtime=time.time() - 3600)
    exit_code = main(
        [str(root), "--record-dir", str(record_dir / "observe"), "--grace-period", "2", "--reconcile-only"]
    )
    assert exit_code == 0
    assert other.exists()
    assert (record_dir / "observe" / "candidates").is_dir()


def test_public_api_is_exported_from_filelock_package() -> None:
    import filelock._soft as soft_package  # exercise the package lazy export

    assert filelock.SoftLockReconciler is SoftLockReconciler
    assert filelock.ReconcilePolicy is ReconcilePolicy
    assert filelock.CandidateStatus is CandidateStatus
    assert filelock.reconcile_and_reclaim_soft_locks is not None
    assert soft_package.CandidateRecord is not None
    assert soft_package.MaintenanceReport is not None
    assert soft_package.load_candidate_records is load_candidate_records
    assert soft_package.reconcile_soft_locks is reconcile_soft_locks


@pytest.mark.parametrize(
    ("build", "expected_status"),
    [
        pytest.param(
            lambda p: p.write_bytes(b"not a lock at all\n"),
            CandidateStatus.UNCONFIRMED,
            id="unparseable-lock-suffix",
        ),
    ],
)
def test_unparseable_lock_suffix_is_retained_with_clear_status(
    tmp_path: Path, build: Callable[[Path], None], expected_status: str
) -> None:
    clock = FrozenJobClock(time.time())
    root = tmp_path / "locks"
    root.mkdir()
    record_dir = tmp_path / "ledger"
    target = root / "mystery.lock"
    build(target)
    os.utime(target, (clock() - 3600, clock() - 3600))

    report = SoftLockReconciler(
        root, record_dir=record_dir, policy=ReconcilePolicy(grace_period=2.0), clock=clock
    ).run()
    assert target.exists()
    assert report.counts[expected_status] >= 1
    candidate = next(record for record in report.items if record.lock_path == str(target))
    assert candidate.status == expected_status
    assert candidate.decision == CandidateDecision.UNCONFIRMED
