from __future__ import annotations

import errno
import hashlib
import json
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

from filelock import SoftReadWriteLock, compare_diagnostics, diagnose_read_write_lock
from filelock._soft._read_write import _diagnostics as diagnostics_mod
from filelock._soft._read_write._diagnostics import LockDiagnosticReport
from filelock._soft._read_write._generations import GenerationLog, Snapshot
from filelock._soft._read_write._participant import Participant
from filelock._soft._read_write._storage import HOLDERS_DIRECTORY, OsFiles, encode_holder, new_token
from filelock._soft._read_write._sweep import Ledger

from .conftest import FIRST, SECOND
from .lock_helpers import generations, holders, make_lock, read_state

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

pytestmark = pytest.mark.usefixtures("flushes")

# Fixed wall-clock basis for the scripted observations; the participant clocks share a
# scripted monotonic timeline so the two time bases advance together.
WALL_START: Final[float] = 1_700_000_000.0
LEASE_SECONDS: Final[float] = 1000.0


class ScriptedTimeline:
    """A pause-able clock pair: logical monotonic time and the mtime wall basis."""

    def __init__(self) -> None:
        self.mono = 0.0
        self.wall = WALL_START

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.wall += seconds

    def clock(self) -> float:
        return self.mono

    @property
    def now(self) -> float:
        return self.wall


def set_mtime(path: Path, wall_seconds: float) -> None:
    nanoseconds = int(wall_seconds * 1e9)
    os.utime(path, ns=(nanoseconds, nanoseconds), follow_symlinks=False)


def file_manifest(root: Path) -> dict[str, tuple[str, int, int]]:
    manifest: dict[str, tuple[str, int, int]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            stat_result = path.stat()
            manifest[str(path.relative_to(root))] = (
                hashlib.sha256(path.read_bytes()).hexdigest(),
                stat_result.st_mtime_ns,
                stat_result.st_size,
            )
    return manifest


def path_set(root: Path) -> set[str]:
    return {str(path.relative_to(root)) for path in root.rglob("*")}


def make_scripted_reader(
    files: OsFiles, lock_file: str, root: str, timeline: ScriptedTimeline, ledger: Ledger | None = None
) -> Participant:
    return Participant(
        files,
        root,
        "read",
        stale_threshold=LEASE_SECONDS,
        clock=timeline.clock,
        lease_clock=timeline.clock,
        ledger=ledger if ledger is not None else Ledger(timeline.clock),
        log=GenerationLog(files, lock_file, root),
    )


def assert_report_is_read_only(
    root: Path,
    before_files: dict[str, tuple[str, int, int]],
    before_paths: set[str],
) -> None:
    assert path_set(root) == before_paths
    assert file_manifest(root) == before_files


def _emit(line: str = "") -> None:
    """Emit a walkthrough line; run the scenario test with ``pytest -s`` to read the reports."""
    print(line)  # ruff:ignore[print]  # intentional scenario walkthrough output


def test_diagnose_unused_lock_creates_nothing_and_reports_empty_scope(tmp_path: Path) -> None:
    lock_path = tmp_path / "unused.lock"
    report = diagnose_read_write_lock(str(lock_path), now=0.0, clock=lambda: 0.0)

    assert report.scope == "complete"
    assert report.complete is True
    assert report.generation.observed_generation == 0
    assert report.participants == ()
    assert (report.confirmed_members, report.leftover_markers, report.pending_review) == ((), (), ())
    assert "Complete observation" in report.coverage
    # A diagnostic must not materialize the protocol directory the way acquisition does.
    assert not (tmp_path / "unused.lock.rw").exists()
    assert json.loads(report.to_json())["scope"] == "complete"


@pytest.mark.requires_hard_links
def test_diagnose_reports_writer_and_readers_with_roles_and_heartbeat_basis(lock_file: str) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    reader_without_marker = new_token()
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=1, writer=FIRST, readers=frozenset({SECOND, reader_without_marker})))
    marker_path = Path(root, "holders", SECOND)
    files.create(str(marker_path), encode_holder(SECOND, new_token(), 30.0))
    set_mtime(marker_path, 1_000.0)

    report = diagnose_read_write_lock(lock_file, now=1_005.0)

    assert report.complete is True
    assert report.generation.observed_generation == 1
    by_token = report.by_token()
    writer = by_token[FIRST]
    assert writer.role == "writer"
    assert writer.classification == "confirmed-member"
    assert writer.observed_generation == 1
    assert writer.heartbeat is None
    assert any("no holder marker" in reason for reason in writer.reasons)

    marked_reader = by_token[SECOND]
    assert marked_reader.role == "reader"
    assert marked_reader.classification == "confirmed-member"
    assert marked_reader.heartbeat is not None
    assert marked_reader.heartbeat.state == "fresh"
    assert marked_reader.heartbeat.declared_lease_seconds == pytest.approx(30.0)
    assert marked_reader.heartbeat.mtime_age_seconds == pytest.approx(5.0)
    assert marked_reader.heartbeat.header_token_matches is True
    assert marked_reader.heartbeat.digest_sha256 == hashlib.sha256(marker_path.read_bytes()).hexdigest()

    unmarked_reader = by_token[reader_without_marker]
    assert unmarked_reader.role == "reader"
    assert unmarked_reader.heartbeat is None
    assert set(report.confirmed_members) == {FIRST, SECOND, reader_without_marker}
    assert report.leftover_markers == ()
    assert report.pending_review == ()
    rendered = report.render()
    assert "Scope: COMPLETE" in rendered
    assert "role=writer" in rendered
    assert "role=reader" in rendered
    assert "heartbeat: state=fresh" in rendered
    assert "Coverage:" in rendered


def test_heartbeat_evidence_flags_stale_mtime_against_declared_lease(tmp_path: Path) -> None:
    lock_path = tmp_path / "heartbeat.lock"
    holders = tmp_path / "heartbeat.lock.rw" / "holders"
    holders.mkdir(parents=True)
    marker = holders / FIRST
    record = encode_holder(FIRST, SECOND, 10.0)
    marker.write_bytes(record)

    set_mtime(marker, 1_000.0)
    fresh = diagnose_read_write_lock(str(lock_path), now=1_005.0)
    heartbeat = fresh.by_token()[FIRST].heartbeat
    assert heartbeat is not None
    assert heartbeat.state == "fresh"
    assert heartbeat.mtime_age_seconds == pytest.approx(5.0)
    assert heartbeat.declared_lease_seconds == pytest.approx(10.0)
    assert heartbeat.nonce == SECOND
    assert heartbeat.pid == os.getpid()
    assert heartbeat.host
    assert heartbeat.digest_sha256 == hashlib.sha256(record).hexdigest()

    set_mtime(marker, 900.0)
    stale = diagnose_read_write_lock(str(lock_path), now=1_005.0)
    stale_heartbeat = stale.by_token()[FIRST].heartbeat
    assert stale_heartbeat is not None
    assert stale_heartbeat.state == "stale"
    assert stale_heartbeat.mtime_age_seconds == pytest.approx(105.0)
    assert "heartbeat-state-stale" in stale_heartbeat.basis


@pytest.mark.requires_hard_links
def test_diagnostic_scenario_two_observations_partial_read_and_recovery(  # ruff:ignore[too-many-statements, too-many-locals]  # scripted four-observation walkthrough
    lock_file: str,
) -> None:
    """End-to-end walkthrough fixed by the task brief.

    Observation 1: reader A is a confirmed member with a fresh heartbeat; marker B is an old
    heartbeat whose token left the latest generation. Between observations A refreshes its
    heartbeat on the scripted clock while B stays untouched. Observation 3 makes the generation
    listing unreadable: marker file evidence is still shown but every attribution is pending.
    After restoring the listing, observation 4 confirms the pending entries and the comparison
    explains which ones are now settled. Every report call is proven not to mutate the tree.
    """
    root = Path(f"{lock_file}.rw")
    files = OsFiles(lock_file)
    files.prepare(str(root))
    timeline = ScriptedTimeline()

    reader_a = make_scripted_reader(files, lock_file, str(root), timeline)
    reader_a.publish()
    assert reader_a.advance() is True
    token_a = reader_a.token
    set_mtime(root / HOLDERS_DIRECTORY / token_a, timeline.now)

    old_reader_b = make_scripted_reader(files, lock_file, str(root), timeline)
    old_reader_b.publish()
    assert old_reader_b.advance() is True
    token_b = old_reader_b.token

    # B's work ends but its holder marker is not withdrawn (crash/abandonment window): a
    # successor generation drops B while the marker file survives on disk.
    log = GenerationLog(files, lock_file, str(root))
    generation_two = log.latest()
    assert generation_two.generation == 2
    assert {token_a, token_b} <= generation_two.readers
    assert log.commit(Snapshot(generation=generation_two.generation + 1, writer=None, readers=frozenset({token_a})))
    # B's marker carries an old heartbeat far beyond its declared lease.
    set_mtime(root / HOLDERS_DIRECTORY / token_b, timeline.now - 2_000.0)

    def diagnose() -> LockDiagnosticReport:
        return diagnose_read_write_lock(
            lock_file, root=str(root), now=timeline.now, clock=timeline.clock, stale_threshold=LEASE_SECONDS
        )

    # --- Observation 1 at scripted t=10: complete ledger -----------------------
    timeline.advance(10)
    before_one = (file_manifest(root), path_set(root))
    report_one = diagnose()
    assert_report_is_read_only(root, *before_one)

    assert report_one.scope == "complete"
    assert report_one.generation.observed_generation == 3
    first = report_one.by_token()
    diagnosis_a_one = first[token_a]
    diagnosis_b_one = first[token_b]
    assert diagnosis_a_one.classification == "confirmed-member"
    assert diagnosis_a_one.role == "reader"
    assert diagnosis_a_one.observed_generation == 3
    assert diagnosis_a_one.heartbeat is not None
    assert diagnosis_a_one.heartbeat.state == "fresh"
    assert diagnosis_a_one.heartbeat.mtime_age_seconds == pytest.approx(10.0, abs=0.01)
    assert diagnosis_b_one.classification == "leftover-marker"
    assert diagnosis_b_one.membership == "absent-marker"
    assert diagnosis_b_one.role == "reader"
    assert diagnosis_b_one.observed_generation is None
    assert diagnosis_b_one.last_member_generation == 2
    assert diagnosis_b_one.heartbeat is not None
    assert diagnosis_b_one.heartbeat.state == "stale"
    assert diagnosis_b_one.heartbeat.mtime_age_seconds == pytest.approx(2010.0, abs=0.1)
    assert report_one.confirmed_members == (token_a,)
    assert report_one.leftover_markers == (token_b,)
    assert report_one.pending_review == ()
    _emit("\n===== OBSERVATION 1 (complete, t=10) =====")
    _emit(report_one.render())

    # The report must agree with the actual directory and holder state.
    oracle = read_state(lock_file)
    assert oracle.generation == 3
    assert oracle.readers == frozenset({token_a})
    assert holders(lock_file) == sorted([token_a, token_b])
    assert generations(lock_file) == [f"{number:020d}" for number in (1, 2, 3)]

    # --- Between observations: A updates its heartbeat at scripted t=60 --------
    timeline.advance(50)
    assert reader_a.heartbeat() == ("ok", None)
    set_mtime(root / HOLDERS_DIRECTORY / token_a, WALL_START + 60.0)
    a_digest_after_refresh = (root / HOLDERS_DIRECTORY / token_a).read_bytes()
    assert hashlib.sha256(a_digest_after_refresh).hexdigest() != diagnosis_a_one.heartbeat.digest_sha256

    # --- Observation 2 at scripted t=70: A still member with a new heartbeat ----
    timeline.advance(10)
    before_two = (file_manifest(root), path_set(root))
    report_two = diagnose()
    assert_report_is_read_only(root, *before_two)

    assert report_two.scope == "complete"
    assert report_two.generation.observed_generation == 3
    second = report_two.by_token()
    diagnosis_a_two = second[token_a]
    diagnosis_b_two = second[token_b]
    assert diagnosis_a_two.classification == "confirmed-member"
    assert diagnosis_a_two.heartbeat is not None
    assert diagnosis_a_two.heartbeat.state == "fresh"
    assert diagnosis_a_two.heartbeat.mtime_age_seconds == pytest.approx(10.0, abs=0.01)
    assert diagnosis_a_two.heartbeat.digest_sha256 != diagnosis_a_one.heartbeat.digest_sha256
    assert diagnosis_a_two.heartbeat.nonce != diagnosis_a_one.heartbeat.nonce
    assert diagnosis_b_two.classification == "leftover-marker"
    assert diagnosis_b_two.heartbeat is not None
    assert diagnosis_b_two.heartbeat.digest_sha256 == diagnosis_b_one.heartbeat.digest_sha256
    _emit("\n===== OBSERVATION 2 (complete, t=70, A heartbeat refreshed) =====")
    _emit(report_two.render())

    between = compare_diagnostics(report_one, report_two)
    transitions_two = {transition.token: transition for transition in between.transitions}
    assert transitions_two[token_a].resolution == "heartbeat-refreshed"
    assert transitions_two[token_a].heartbeat_digest_changed is True
    assert transitions_two[token_b].resolution == "unchanged"
    assert transitions_two[token_b].heartbeat_digest_changed is False
    assert between.resolved_pending == ()
    _emit("\n===== COMPARISON 1 -> 2 =====")
    _emit(between.summary)
    for transition in between.transitions:
        _emit(f"  {transition.token[:12]}… {transition.resolution}: {transition.explanation}")

    # --- Observation 3 at t=80: the generation listing cannot be read completely -
    timeline.advance(10)
    generation_directory = root / "gen"
    real_listdir = OsFiles.listdir

    def faulty_listdir(self: OsFiles, path: str) -> list[str]:
        if Path(path) == generation_directory:
            raise OSError(errno.EIO, "simulated unreadable generation directory")
        return real_listdir(self, path)

    with pytest.MonkeyPatch.context() as monkey:
        monkey.setattr(OsFiles, "listdir", faulty_listdir)
        before_three = (file_manifest(root), path_set(root))
        report_three = diagnose()
        assert_report_is_read_only(root, *before_three)

    assert report_three.scope == "partial"
    assert report_three.complete is False
    assert report_three.generation.observed_generation is None
    assert any(issue.code == "generation-listing-error" for issue in report_three.generation.issues)
    assert "generation-listing-error" in report_three.generation.warning_codes
    third = report_three.by_token()
    assert set(third) == {token_a, token_b}
    for token in (token_a, token_b):
        pending = third[token]
        assert pending.classification == "pending-review"
        assert pending.membership == "unconfirmed"
        assert pending.role == "unknown"
        assert pending.observed_generation is None
        # Already-read holder file information is still exposed.
        assert pending.heartbeat is not None
        assert pending.heartbeat.digest_sha256 is not None
    assert set(report_three.pending_review) == {token_a, token_b}
    assert report_three.confirmed_members == ()
    assert report_three.leftover_markers == ()
    assert "Partial observation" in report_three.coverage
    _emit("\n===== OBSERVATION 3 (partial, t=80, generation listing unreadable) =====")
    _emit(report_three.render())

    # The fault was injected only for the report; the real directory is untouched.
    assert generations(lock_file) == [f"{number:020d}" for number in (1, 2, 3)]
    assert holders(lock_file) == sorted([token_a, token_b])

    # --- Observation 4 at t=90: the complete generation is readable again --------
    timeline.advance(10)
    before_four = (file_manifest(root), path_set(root))
    report_four = diagnose()
    assert_report_is_read_only(root, *before_four)

    assert report_four.scope == "complete"
    assert report_four.generation.observed_generation == 3
    recovered = report_four.by_token()
    assert recovered[token_a].classification == "confirmed-member"
    assert recovered[token_a].role == "reader"
    assert recovered[token_a].observed_generation == 3
    assert recovered[token_b].classification == "leftover-marker"
    assert recovered[token_b].last_member_generation == 2
    _emit("\n===== OBSERVATION 4 (complete again, t=90) =====")
    _emit(report_four.render())

    recovery = compare_diagnostics(report_three, report_four)
    assert set(recovery.resolved_pending) == {token_a, token_b}
    assert recovery.still_pending == ()
    recovered_transitions = {transition.token: transition for transition in recovery.transitions}
    assert recovered_transitions[token_a].resolution == "resolved-member"
    assert recovered_transitions[token_a].current_classification == "confirmed-member"
    assert recovered_transitions[token_b].resolution == "resolved-leftover"
    assert recovered_transitions[token_b].current_classification == "leftover-marker"
    _emit("\n===== COMPARISON 3 (partial) -> 4 (recovered) =====")
    _emit(recovery.summary)
    for transition in recovery.transitions:
        _emit(f"  {transition.token[:12]}… {transition.resolution}: {transition.explanation}")

    # Final cross-check against the actual lock directory and holder state: the
    # diagnostic never swept B or touched A's marker.
    final_state = read_state(lock_file)
    assert final_state.generation == 3
    assert final_state.readers == frozenset({token_a})
    assert (root / HOLDERS_DIRECTORY / token_a).is_file()
    assert (root / HOLDERS_DIRECTORY / token_b).is_file()
    assert holders(lock_file) == sorted([token_a, token_b])


@pytest.mark.requires_hard_links
def test_partial_report_on_listing_overflow_keeps_marker_evidence(lock_file: str, mocker: MockerFixture) -> None:
    from filelock._soft._read_write import _storage as storage_mod

    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=log.latest().generation + 1, writer=None, readers=frozenset({FIRST})))
    files.create(str(Path(root, HOLDERS_DIRECTORY, FIRST)), encode_holder(FIRST, SECOND, 30.0))

    mocker.patch.object(diagnostics_mod, "MAX_LISTED_NAMES", 1)
    mocker.patch.object(storage_mod, "MAX_LISTED_NAMES", 1)

    report = diagnose_read_write_lock(lock_file)
    assert report.scope == "partial"
    assert any(issue.code == "generation-listing-overflow" for issue in report.generation.issues)
    assert report.pending_review == (FIRST,)
    diagnosis = report.by_token()[FIRST]
    assert diagnosis.classification == "pending-review"
    assert diagnosis.heartbeat is not None
    assert diagnosis.heartbeat.nonce == SECOND


def test_partial_report_on_malformed_generation_record(tmp_path: Path) -> None:
    lock_path = tmp_path / "malformed.lock"
    generation_directory = tmp_path / "malformed.lock.rw" / "gen"
    generation_directory.mkdir(parents=True)
    (generation_directory / f"{2:020d}").write_bytes(b"filelock-rw/1\ngeneration=2\nwriter=not-a-token\n")

    report = diagnose_read_write_lock(str(lock_path))
    assert report.scope == "partial"
    assert any(issue.code == "malformed-generation-record" for issue in report.generation.issues)
    assert report.generation.observed_generation is None
    assert report.pending_review == ()


def test_partial_report_when_protocol_tree_is_replaced(lock_file: str, mocker: MockerFixture) -> None:
    from filelock._soft._read_write._storage import TreeReplacedError

    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=log.latest().generation + 1, writer=None, readers=frozenset({FIRST})))
    files.create(str(Path(root, HOLDERS_DIRECTORY, FIRST)), encode_holder(FIRST, SECOND, 30.0))

    generation_directory = Path(root, "gen")
    real_listdir = OsFiles.listdir

    def faulty_listdir(self: OsFiles, path: str) -> list[str]:
        if Path(path) == generation_directory:
            raise TreeReplacedError(f"{path} is not a directory or is a symlink; refusing to use it")
        return real_listdir(self, path)

    mocker.patch.object(OsFiles, "listdir", autospec=True, side_effect=faulty_listdir)
    report = diagnose_read_write_lock(lock_file)

    assert report.scope == "partial"
    assert report.complete is False
    assert any(issue.code == "generation-listing-error" and "TreeReplacedError" in issue.detail
               for issue in report.generation.issues)
    assert report.pending_review == (FIRST,)
    assert report.by_token()[FIRST].classification == "pending-review"
    assert report.by_token()[FIRST].heartbeat is not None
    assert "Partial observation" in report.coverage


@pytest.mark.requires_hard_links
def test_diagnose_never_calls_mutating_storage_methods(lock_file: str, mocker: MockerFixture) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=1, writer=None, readers=frozenset({FIRST})))
    files.create(str(Path(root, HOLDERS_DIRECTORY, FIRST)), encode_holder(FIRST, SECOND, 30.0))

    spies = {
        name: mocker.spy(OsFiles, name) for name in ("create", "link", "write_head", "overwrite", "unlink", "prepare")
    }
    report = diagnose_read_write_lock(lock_file)

    assert report.complete is True
    assert report.by_token()[FIRST].classification == "confirmed-member"
    for name, spy in spies.items():
        assert spy.call_count == 0, f"diagnostic invoked mutating OsFiles.{name}"


def test_lock_diagnose_method_annotates_the_local_hold(lock_file: str) -> None:
    lock = make_lock(lock_file, heartbeat_interval=0.1, stale_threshold=5.0, poll_interval=0.02)
    assert isinstance(lock, SoftReadWriteLock)
    try:
        with lock.read_lock(blocking=False):
            report = lock.diagnose(now=time.time())
            assert isinstance(report, LockDiagnosticReport)
            assert report.complete is True
            assert report.local_hold is not None
            assert report.local_hold.mode == "read"
            assert report.local_hold.token == lock._hold.participant.token  # white-box identity
            assert report.local_hold.generation == lock.generation
            assert report.local_hold.heartbeat_thread_alive is True
            assert report.local_hold.token in report.confirmed_members

        # Forensics stay available after release/close; the local annotation disappears.
        lock.close()
        after_close = lock.diagnose()
        assert after_close.local_hold is None
        assert after_close.scope in {"complete", "partial"}
    finally:
        lock.close()


def test_compare_diagnostics_reports_new_and_vanished_tokens(tmp_path: Path) -> None:
    path = str(tmp_path / "compare.lock")
    first = diagnose_read_write_lock(path, now=1.0, clock=lambda: 1.0)
    root = Path(f"{path}.rw")
    holders = root / HOLDERS_DIRECTORY
    holders.mkdir(parents=True)
    (holders / FIRST).write_bytes(encode_holder(FIRST, SECOND, 30.0))
    second = diagnose_read_write_lock(path, now=2.0, clock=lambda: 2.0)

    comparison = compare_diagnostics(first, second)
    resolutions = {transition.token: transition.resolution for transition in comparison.transitions}
    assert resolutions == {FIRST: "new-participant"}
    assert comparison.transitions[0].explanation


@pytest.mark.requires_hard_links
def test_diagnose_treats_a_mismatched_head_as_hint_only(lock_file: str) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=log.latest().generation + 1, writer=None, readers=frozenset({FIRST})))
    head_path = Path(root, "gen", "HEAD")
    head_bytes = head_path.read_bytes()
    _epoch_line, newline, record = head_bytes.partition(b"\n")
    assert newline
    assert record
    # A delayed HEAD from another incarnation carries a different epoch prefix.
    head_path.write_bytes(b"0" * 32 + b"\n" + record)

    report = diagnose_read_write_lock(lock_file)

    assert report.complete is True
    assert report.generation.observed_generation == 1
    assert report.generation.head_generation == 1
    assert report.generation.head_epoch_matches is False
    assert "head-epoch-mismatch" in report.generation.warning_codes
    assert report.by_token()[FIRST].classification == "confirmed-member"


def test_diagnose_reports_a_corrupt_holder_marker_without_guessing(lock_file: str) -> None:
    root = Path(f"{lock_file}.rw")
    holders = root / HOLDERS_DIRECTORY
    holders.mkdir(parents=True)
    marker = holders / FIRST
    marker.write_bytes(b"\xff\xfe not an ascii holder record\n")

    report = diagnose_read_write_lock(lock_file, now=1_000.0)

    assert report.scope == "complete"  # empty generation zero is readable
    diagnosis = report.by_token()[FIRST]
    assert diagnosis.classification == "leftover-marker"
    assert diagnosis.heartbeat is not None
    assert diagnosis.heartbeat.state == "unknown"
    assert diagnosis.heartbeat.declared_lease_seconds is None
    assert diagnosis.heartbeat.digest_sha256 is not None
    assert "record-not-ascii" in diagnosis.heartbeat.basis


@pytest.mark.requires_hard_links
def test_diagnose_holders_listing_error_keeps_generation_members(lock_file: str, mocker: MockerFixture) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=log.latest().generation + 1, writer=None, readers=frozenset({FIRST})))
    real_listdir = OsFiles.listdir

    def faulty_holders_listdir(self: OsFiles, path: str) -> list[str]:
        if Path(path).name == HOLDERS_DIRECTORY:
            raise OSError(errno.EIO, "holders directory unreadable")
        return real_listdir(self, path)

    mocker.patch.object(OsFiles, "listdir", autospec=True, side_effect=faulty_holders_listdir)
    report = diagnose_read_write_lock(lock_file)

    assert report.complete is True
    assert "holders-listing-error" in report.warnings
    member = report.by_token()[FIRST]
    assert member.classification == "confirmed-member"
    assert member.heartbeat is None


@pytest.mark.requires_hard_links
def test_compare_two_partial_reports_keeps_entries_pending(lock_file: str, mocker: MockerFixture) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    files.create(str(Path(root, HOLDERS_DIRECTORY, FIRST)), encode_holder(FIRST, SECOND, 30.0))
    generation_directory = Path(root, "gen")
    real_listdir = OsFiles.listdir

    def faulty_gen_listdir(self: OsFiles, path: str) -> list[str]:
        if Path(path) == generation_directory:
            raise OSError(errno.EIO, "generation directory unreadable")
        return real_listdir(self, path)

    mocker.patch.object(OsFiles, "listdir", autospec=True, side_effect=faulty_gen_listdir)
    first = diagnose_read_write_lock(lock_file, now=1.0, clock=lambda: 1.0)
    second = diagnose_read_write_lock(lock_file, now=2.0, clock=lambda: 2.0)
    comparison = compare_diagnostics(first, second)

    assert first.scope == second.scope == "partial"
    assert comparison.still_pending == (FIRST,)
    assert comparison.resolved_pending == ()
    transition = comparison.transitions[0]
    assert transition.resolution == "still-pending"
    assert "remains deferred" in transition.explanation


def test_report_to_dict_normalizes_frozenset_members(lock_file: str) -> None:
    files = OsFiles(lock_file)
    root = f"{lock_file}.rw"
    files.prepare(root)
    log = GenerationLog(files, lock_file, root)
    assert log.commit(Snapshot(generation=log.latest().generation + 1, writer=SECOND, readers=frozenset({FIRST})))
    report = diagnose_read_write_lock(lock_file)
    data = report.to_dict()
    assert data["generation"]["latest_snapshot"]["readers"] == [FIRST]
    assert data["generation"]["latest_snapshot"]["writer"] == SECOND
    assert json.loads(report.to_json())["participants"] == data["participants"]
