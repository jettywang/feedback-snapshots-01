"""Process A ("owner job"): the regression job whose evidence must survive.

It exercises all three retention decision phases:

* ``test_setup_phase_failure_is_retained``   -> setup-phase failure keeps dir
* ``test_call_phase_failure_is_retained``    -> call-phase failure keeps dir
* ``test_teardown_phase_failure_is_retained`` -> teardown failure keeps dir
* ``test_normal_completed_dir_is_reclaimed``  -> passing workspace is removed

The last, marker-synchronized test waits for process B to publish its active
session, verifies B's ``session.lock`` is held, and records an observation.
Process A's session-exit pruning therefore runs while B is still active.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("RETENTION_DEMO_ROLE") != "owner",
    reason="owner role runs only under run_demo.py with RETENTION_DEMO_ROLE=owner",
)


@pytest.fixture
def setup_phase_boom(evidence_dir: Path) -> Path:
    (evidence_dir / "setup-evidence.txt").write_text(
        "evidence written while entering the setup phase\n", encoding="utf-8"
    )
    raise RuntimeError("injected setup-phase failure for retention demo")


def test_setup_phase_failure_is_retained(setup_phase_boom: Path) -> None:
    pytest.fail("call phase must not run after a setup failure")


def test_call_phase_failure_is_retained(evidence_dir: Path) -> None:
    call_evidence = evidence_dir / "call-evidence"
    call_evidence.mkdir(parents=True, exist_ok=True)
    (call_evidence / "payload.log").write_text(
        "call-phase evidence line 1\ncall-phase evidence line 2\n", encoding="utf-8"
    )
    raise AssertionError("injected call-phase failure for retention demo")


@pytest.fixture
def teardown_phase_boom(evidence_dir: Path):
    (evidence_dir / "teardown-evidence.txt").write_text(
        "teardown evidence: the workspace finalizer is about to fail\n",
        encoding="utf-8",
    )
    yield evidence_dir
    # This write happens inside the failing teardown finalizer.
    (evidence_dir / "teardown-finalizer-ran.txt").write_text(
        "written by the failing teardown finalizer\n", encoding="utf-8"
    )
    raise RuntimeError("injected teardown-phase failure for retention demo")


def test_teardown_phase_failure_is_retained(teardown_phase_boom: Path) -> None:
    (teardown_phase_boom / "call-marker.txt").write_text(
        "call body completed before the failing teardown\n", encoding="utf-8"
    )


def test_normal_completed_dir_is_reclaimed(evidence_dir: Path) -> None:
    (evidence_dir / "normal-output.bin").write_bytes(
        b"retention-demo-normal-payload\n" * 4
    )
    assert evidence_dir.is_dir()


@pytest.mark.sync_point("owner_observes_peer_active")
def test_sync_observe_peer_active(evidence_dir: Path, sync) -> None:
    peer = sync.wait_for("b.active", timeout=120.0)

    peer_session = Path(peer["session_dir"])
    peer_case = Path(peer["case_dir"])
    sentinel = peer_case / "peer-active-evidence.txt"

    assert peer_session.is_dir(), f"peer session dir missing: {peer_session}"
    assert peer_case.is_dir(), f"peer case dir missing: {peer_case}"
    assert sentinel.is_file(), f"peer sentinel missing: {sentinel}"

    # The peer process must still hold its session flock (active owner).
    lock_handle = (peer_session / "session.lock").open("a+")
    try:
        with pytest.raises(OSError) as exc_info:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert exc_info.value.errno in (11, 35), exc_info.value
    finally:
        lock_handle.close()

    sync.signal(
        "a.observed",
        {
            "role": "owner-A",
            "our_sync_case_dir": str(evidence_dir),
            "peer_session_dir": str(peer_session),
            "peer_case_dir": str(peer_case),
            "peer_sentinel_sha256": sync.sha256_file(sentinel),
            "peer_pid": peer.get("pid"),
        },
    )
