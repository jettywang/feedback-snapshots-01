from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from filelock import Timeout
from filelock._handoff import (
    HandoffCoordinator,
    HandoffFileLock,
    HandoffJournal,
    HandoffLayout,
    HandoffState,
)

@pytest.fixture
def ledger(tmp_path: Path) -> Path:
    return tmp_path / "demo.ledger"


@pytest.fixture
def coordinator(ledger: Path) -> HandoffCoordinator:
    return HandoffCoordinator(ledger)


def acquire_in_thread(lock: HandoffFileLock, acquired: threading.Event, errors: list[BaseException]) -> threading.Thread:
    def run() -> None:
        try:
            with lock.acquire(timeout=15):
                acquired.set()
                time.sleep(0.05)
        except BaseException as error:  # noqa: BLE001  # surfaced by the join assertion
            errors.append(error)

    thread = threading.Thread(target=run)
    thread.start()
    return thread


def test_precheck_failure_records_basis_and_recovers(coordinator: HandoffCoordinator, ledger: Path) -> None:
    # The SQLite database path is blocked by a directory, so the default probe cannot open it.
    coordinator.layout.sqlite_db.mkdir()

    assert coordinator.run_precheck() is False
    assert coordinator.state is HandoffState.PRECHECK_FAILED
    basis = coordinator.basis
    assert basis is not None
    assert basis["error"] and basis["detail"]
    assert basis["precheck_seq"] == coordinator.journal.last_precheck()["seq"]

    # A failed precheck leaves the legacy backend in charge of granting.
    with HandoffFileLock(ledger) as lock:
        assert lock.held_backends == ["legacy"]

    # A fresh coordinator over the same ledger resumes the recorded failure.
    resumed = HandoffCoordinator(ledger)
    assert resumed.state is HandoffState.PRECHECK_FAILED
    assert resumed.basis == basis

    # Once the blockage is gone the precheck re-arms the handoff.
    coordinator.layout.sqlite_db.rmdir()
    assert resumed.run_precheck() is True
    assert resumed.state is HandoffState.LEGACY


def test_switch_with_paused_legacy_holder(coordinator: HandoffCoordinator, ledger: Path) -> None:
    old_holder = HandoffFileLock(ledger)
    old_holder.acquire()
    assert old_holder.held_backends == ["legacy"]

    assert coordinator.run_precheck() is True
    coordinator.propose()
    assert coordinator.state is HandoffState.CANDIDATE
    assert coordinator.basis["precheck_seq"] == coordinator.journal.last_precheck()["seq"]

    # A new request waits out the candidate phase instead of taking either backend.
    new_holder = HandoffFileLock(ledger)
    acquired: threading.Event = threading.Event()
    errors: list[BaseException] = []
    waiter = acquire_in_thread(new_holder, acquired, errors)
    time.sleep(0.5)
    assert waiter.is_alive()
    assert not acquired.is_set()
    assert not new_holder.is_locked

    # The paused legacy holder keeps the switch from being approved.
    with pytest.raises(Timeout):
        coordinator.approve(timeout=0.3)
    assert coordinator.state is HandoffState.CANDIDATE

    # The old holder finishes the old way; only then can the switch be approved.
    old_holder.release()
    coordinator.approve(timeout=5)
    assert coordinator.state is HandoffState.SWITCHED
    assert coordinator.basis["drained_through_seq"] >= 1

    assert acquired.wait(timeout=5)
    waiter.join(timeout=5)
    assert not errors
    assert new_holder.held_backends == []  # the context in the thread already released

    # The journal holds the actual acquire and release records of both paths.
    grants = coordinator.journal.grants()
    assert {grant.backend for grant in grants} == {"legacy", "sqlite"}
    assert all(grant.release_seq is not None for grant in grants)
    legacy_grant = next(grant for grant in grants if grant.backend == "legacy")
    sqlite_grant = next(grant for grant in grants if grant.backend == "sqlite")
    assert legacy_grant.release_seq < sqlite_grant.acquire_seq

    # Neither the candidate phase nor the final phase saw overlapping grants.
    assert coordinator.journal.overlaps() == []

    # A holder that already completed keeps exiting normally after the switch.
    old_holder.close()
    with pytest.raises(RuntimeError, match="not held"):
        old_holder.release()


def test_candidate_wait_accepts_rollback(coordinator: HandoffCoordinator, ledger: Path) -> None:
    assert coordinator.run_precheck() is True
    coordinator.propose()

    waiter_lock = HandoffFileLock(ledger)
    acquired: threading.Event = threading.Event()
    errors: list[BaseException] = []
    waiter = acquire_in_thread(waiter_lock, acquired, errors)
    time.sleep(0.5)
    assert waiter.is_alive()

    coordinator.rollback("deploy aborted")
    assert coordinator.state is HandoffState.LEGACY
    assert coordinator.basis["reason"] == "deploy aborted"
    assert coordinator.basis["rolled_back_from"] == HandoffState.CANDIDATE.value

    # The waiting request accepts the rollback and takes the legacy backend.
    assert acquired.wait(timeout=5)
    waiter.join(timeout=5)
    assert not errors
    assert {grant.backend for grant in coordinator.journal.grants()} == {"legacy"}
    assert coordinator.journal.overlaps() == []

    # The handoff can be proposed again after a rollback.
    coordinator.propose()
    assert coordinator.state is HandoffState.CANDIDATE
    coordinator.approve(timeout=5)
    assert coordinator.state is HandoffState.SWITCHED


def test_candidate_wait_timeout_and_nonblocking(coordinator: HandoffCoordinator, ledger: Path) -> None:
    assert coordinator.run_precheck() is True
    coordinator.propose()

    with pytest.raises(Timeout):
        HandoffFileLock(ledger).acquire(timeout=0.3)
    with pytest.raises(Timeout):
        HandoffFileLock(ledger).acquire(blocking=False)

    # Nothing was granted while the handoff stayed undecided.
    assert coordinator.journal.grants() == []

    coordinator.rollback("settle")
    with HandoffFileLock(ledger).acquire(blocking=False):
        pass


def test_invalid_transitions_need_their_own_grounds(coordinator: HandoffCoordinator) -> None:
    with pytest.raises(RuntimeError, match="before a precheck passes"):
        coordinator.propose()
    with pytest.raises(RuntimeError, match="cannot approve"):
        coordinator.approve(timeout=0.1)
    with pytest.raises(RuntimeError, match="cannot roll back"):
        coordinator.rollback("too early")

    def failing_check(layout: HandoffLayout) -> None:
        raise OSError("database read-only")

    assert coordinator.run_precheck(check=failing_check) is False
    assert coordinator.state is HandoffState.PRECHECK_FAILED
    assert coordinator.basis["detail"] == "database read-only"
    with pytest.raises(RuntimeError, match="cannot propose"):
        coordinator.propose()

    assert coordinator.run_precheck() is True
    coordinator.propose()
    with pytest.raises(RuntimeError, match="cannot propose"):
        coordinator.propose()
    with pytest.raises(RuntimeError, match="cannot run a precheck"):
        coordinator.run_precheck()
    coordinator.approve(timeout=5)
    with pytest.raises(RuntimeError, match="cannot roll back"):
        coordinator.rollback("too late")


def test_completed_holder_exits_after_switch(coordinator: HandoffCoordinator, ledger: Path) -> None:
    # A job that completed on the legacy backend before the migration even started.
    completed = HandoffFileLock(ledger)
    with completed:
        assert completed.held_backends == ["legacy"]

    assert coordinator.run_precheck() is True
    coordinator.propose()
    coordinator.approve(timeout=5)
    assert coordinator.state is HandoffState.SWITCHED

    # Its exit path still works, and new work takes the SQLite backend.
    completed.close()
    with HandoffFileLock(ledger) as current:
        assert current.held_backends == ["sqlite"]

    grants = coordinator.journal.grants()
    assert {grant.backend for grant in grants} == {"legacy", "sqlite"}
    assert coordinator.journal.overlaps() == []


def test_state_file_records_each_basis(coordinator: HandoffCoordinator, ledger: Path) -> None:
    layout = HandoffLayout(ledger)
    layout.sqlite_db.mkdir()
    assert coordinator.run_precheck() is False
    payload = json.loads(layout.state_file.read_text(encoding="utf-8"))
    assert payload["state"] == HandoffState.PRECHECK_FAILED.value
    assert payload["basis"]["error"] and payload["basis"]["detail"]

    layout.sqlite_db.rmdir()
    assert coordinator.run_precheck() is True
    coordinator.propose()
    payload = json.loads(layout.state_file.read_text(encoding="utf-8"))
    assert payload["state"] == HandoffState.CANDIDATE.value
    assert payload["basis"]["precheck_seq"] >= 1

    coordinator.approve(timeout=5)
    payload = json.loads(layout.state_file.read_text(encoding="utf-8"))
    assert payload["state"] == HandoffState.SWITCHED.value
    assert payload["basis"]["drained_through_seq"] >= 1

    # The journal mirrors every transition with the same basis.
    transitions = [record for record in coordinator.journal.records() if record["kind"] == "transition"]
    assert [record["state"] for record in transitions] == [
        HandoffState.CANDIDATE.value,
        HandoffState.SWITCHED.value,
    ]
    assert all(record["basis"] for record in transitions)
