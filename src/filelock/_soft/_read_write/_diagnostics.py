"""
Read-only diagnostics for the soft reader/writer generation log.

The diagnostic is an observer only. It lists and reads protocol files and stats holder
markers, but never creates, links, overwrites or unlinks records, never publishes a
generation, never runs the sweep and never refreshes a heartbeat. The report separates
the three questions an on-call review has to answer:

* which tokens a complete latest generation lists as readers or writers;
* which holder markers remain on disk for tokens the latest generation no longer lists;
* when the generation listing cannot be read completely, which marker and file evidence
  is already visible and which membership attributions stay pending.

Holder records carry no timestamp of their own. Heartbeat evidence is therefore the record
content (``nonce`` and a SHA-256 digest so two observations can prove a refresh), the
holder file's modification time and the lease interval the holder declared. A standalone
observer has no in-memory observation ledger, so an age measured from ``mtime`` is
reported with its basis; it is never treated as proof that a member may be evicted.
"""

from __future__ import annotations

__lazy_modules__ = [
    "hashlib",
    "json",
    "os",
    "stat",
    "time",
    "dataclasses",
    "pathlib",
    f"{__spec__.parent}._generations",
    f"{__spec__.parent}._storage",
]

import hashlib
import json
import os
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from filelock._core import canonical

from ._generations import Snapshot, parse_snapshot
from ._storage import (
    GENERATIONS_DIRECTORY,
    HOLDERS_DIRECTORY,
    MAX_LISTED_NAMES,
    PROTOCOL,
    TEMPORARY_PREFIX,
    OsFiles,
    TreeReplacedError,
    holder_lease,
    is_token,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_GENERATION_DIGITS: Final[int] = 20
# The generation log retains the newest 64 snapshots; scanning that window explains where a
# marker absent from the latest generation was last seen.
_HISTORY_SCAN_LIMIT: Final[int] = 64
# Read this many generations ahead of a candidate while probing for a published successor.
_PROBE_PATIENCE: Final[int] = 64
_BLOCKER_CODES: Final[frozenset[str]] = frozenset({
    "generation-listing-error",
    "generation-listing-overflow",
    "malformed-generation-record",
    "generation-read-error",
    "no-readable-snapshot",
})

Scope = Literal["complete", "partial"]
Role = Literal["reader", "writer", "unknown"]
Membership = Literal["confirmed-member", "absent-marker", "unconfirmed"]
HeartbeatState = Literal["fresh", "stale", "unknown"]
Classification = Literal["confirmed-member", "leftover-marker", "pending-review"]
LocalMode = Literal["read", "write"]

_Code = str


@dataclass(frozen=True, slots=True, kw_only=True)
class HeartbeatEvidence:
    """
    The observable basis for one holder marker's latest heartbeat write.

    :param token: marker token, which must match the record's ``token`` header
    :param path: holder record path
    :param regular_file: whether the marker is a regular file
    :param size: record size in bytes when stat succeeds
    :param mtime_ns: marker modification time in nanoseconds on the wall clock
    :param mtime_age_seconds: ``wall_now - mtime`` used as the age basis
    :param declared_lease_seconds: lease interval the holder wrote into its record
    :param pid: process id recorded by the holder
    :param host: host name recorded by the holder
    :param nonce: per-refresh nonce; a changed nonce proves a heartbeat rewrite
    :param record_protocol: protocol line parsed from the record
    :param header_token_matches: whether the record header names the file's token
    :param digest_sha256: SHA-256 of the raw record bytes for cross-observation comparison
    :param state: freshness verdict from the mtime age against the effective lease cutoff
    :param basis: stable evidence codes behind ``state``
    :param error: read/stat failure detail, if any
    """

    token: str
    path: str
    regular_file: bool
    size: int | None
    mtime_ns: int | None
    mtime_age_seconds: float | None
    declared_lease_seconds: float | None
    pid: int | None
    host: str | None
    nonce: str | None
    record_protocol: str | None
    header_token_matches: bool | None
    digest_sha256: str | None
    state: HeartbeatState
    basis: tuple[_Code, ...]
    error: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ParticipantDiagnosis:
    """
    One participant known from the generation log and/or a holder marker.

    The three ``classification`` values are the on-call buckets: a member listed by a
    complete generation, a marker left behind after leaving the latest generation, or an
    entry whose membership cannot be attributed while the ledger read is incomplete.
    """

    token: str
    role: Role
    membership: Membership
    classification: Classification
    observed_generation: int | None
    last_member_generation: int | None
    last_role: Role
    heartbeat: HeartbeatEvidence | None
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class GenerationReadIssue:
    """A single generation-log read anomaly carried as evidence rather than raised."""

    name: str
    code: _Code
    detail: str


@dataclass(frozen=True, slots=True, kw_only=True)
class GenerationEvidence:
    """What the diagnostic observed inside the ``gen`` directory and how completely."""

    directory: str
    exists: bool
    listed_names: tuple[str, ...]
    generation_names: tuple[int, ...]
    temporary_names: tuple[str, ...]
    epoch_present: bool
    head_present: bool
    head_generation: int | None
    head_epoch_matches: bool | None
    observed_generation: int | None
    latest_snapshot: Snapshot | None
    scanned_generations: tuple[int, ...]
    issues: tuple[GenerationReadIssue, ...]
    complete: bool
    warning_codes: tuple[_Code, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class LocalHoldEvidence:
    """The in-process hold behind the lock instance that produced the report, if any."""

    token: str
    mode: LocalMode
    generation: int | None
    heartbeat_thread_alive: bool
    last_refresh_age_seconds: float | None


@dataclass(frozen=True, slots=True, kw_only=True)
class LockDiagnosticReport:
    """
    Read-only diagnosis of one ``<lock_file>.rw`` protocol directory.

    :param scope: ``complete`` when a trustworthy latest generation was read, else ``partial``
    :param observed_at: reading of the injected observation clock
    :param observation_wall_time: wall clock at the start of the observation
    :param wall_now: wall-clock basis used for mtime ages (injectable for fixed-clock runs)
    :param generation: generation-log evidence and completeness warnings
    :param participants: one entry per token seen in a snapshot or a holder directory
    :param holder_names: every entry name found in the ``holders`` directory
    :param confirmed_members: tokens classified as current members of the observed generation
    :param leftover_markers: marker tokens absent from the observed latest generation
    :param pending_review: tokens whose membership awaits a complete observation
    :param coverage: human-readable statement of what the conclusions cover
    :param local_hold: the calling lock instance's own hold, when :meth:`SoftReadWriteLock.diagnose`
        produced the report
    """

    lock_file: str
    protocol_root: str
    observed_at: float
    observation_wall_time: float
    wall_now: float
    scope: Scope
    complete: bool
    generation: GenerationEvidence
    participants: tuple[ParticipantDiagnosis, ...]
    holder_names: tuple[str, ...]
    confirmed_members: tuple[str, ...]
    leftover_markers: tuple[str, ...]
    pending_review: tuple[str, ...]
    warnings: tuple[str, ...]
    coverage: str
    local_hold: LocalHoldEvidence | None = None

    def by_token(self) -> dict[str, ParticipantDiagnosis]:
        """Return participant diagnoses keyed by token."""
        return {participant.token: participant for participant in self.participants}

    def to_dict(self) -> dict[str, object]:
        """Serialize the report to plain JSON-compatible data."""
        return _jsonable(asdict(self))

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the report as JSON text."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def render(self) -> str:
        """Render a compact human-readable report for the on-call review."""
        return render_report(self)


@dataclass(frozen=True, slots=True, kw_only=True)
class ParticipantTransition:
    """How one token's diagnosis changed between two observations."""

    token: str
    previous_classification: Classification | None
    current_classification: Classification | None
    previous_role: Role | None
    current_role: Role | None
    previous_generation: int | None
    current_generation: int | None
    heartbeat_digest_changed: bool | None
    resolution: _Code
    explanation: str


@dataclass(frozen=True, slots=True, kw_only=True)
class DiagnosticComparison:
    """Cross-observation explanation, including which pending entries became confirmable."""

    previous_scope: Scope
    current_scope: Scope
    previous_observed_generation: int | None
    current_observed_generation: int | None
    transitions: tuple[ParticipantTransition, ...]
    resolved_pending: tuple[str, ...]
    still_pending: tuple[str, ...]
    summary: str


def diagnose_read_write_lock(  # ruff:ignore[too-many-locals]  # read-only scan, assembly and report construction
    lock_file: str | os.PathLike[str],
    *,
    root: str | os.PathLike[str] | None = None,
    now: float | None = None,
    clock: Callable[[], float] | None = None,
    stale_threshold: float | None = None,
) -> LockDiagnosticReport:
    """
    Read the protocol directory of a :class:`~filelock.SoftReadWriteLock` without changing it.

    The scan only reads directory entries and records and stats holder markers. It does not
    acquire the lock, run a sweep, publish generations or refresh heartbeats, so it is safe
    to run from a scheduled inventory or against a lock whose owners are stalled.

    :param lock_file: lock path; the protocol directory is ``<lock_file>.rw``
    :param root: override the protocol root (the lock instance passes its canonical root)
    :param now: wall-clock seconds used as the mtime age basis; defaults to :func:`time.time`
    :param clock: logical observation clock reported as ``observed_at``; defaults to
        :func:`time.monotonic`. Pass a fixed clock in controlled scenarios
    :param stale_threshold: observer cutoff in seconds for heartbeat age; the effective cutoff
        is the maximum of this value and each holder record's declared lease. Defaults to the
        holder's declared lease alone
    :returns: the diagnostic report, with ``scope="partial"`` whenever the complete member
        list could not be read
    """
    read_clock = time.monotonic if clock is None else clock
    observed_at = read_clock()
    wall_now = time.time() if now is None else float(now)
    lock_path = os.fspath(lock_file)
    protocol_root = os.fspath(root) if root is not None else f"{canonical(lock_path)}.rw"

    files = OsFiles(lock_path)
    generation_directory = str(Path(protocol_root, GENERATIONS_DIRECTORY))
    holders_directory = str(Path(protocol_root, HOLDERS_DIRECTORY))

    generation_inspection = _inspect_generation_log(files, generation_directory)
    generation_evidence = generation_inspection.evidence
    history = generation_inspection.history
    holder_scan = _scan_holders(files, holders_directory, wall_now, stale_threshold)
    participants, confirmed, leftover, pending = _assemble_participants(generation_evidence, history, holder_scan)

    warnings = tuple(generation_evidence.warning_codes) + holder_scan.warning_codes
    coverage = _coverage_statement(generation_evidence, holder_scan, confirmed, leftover, pending)
    scope: Scope = "complete" if generation_evidence.complete else "partial"

    return LockDiagnosticReport(
        lock_file=lock_path,
        protocol_root=protocol_root,
        observed_at=observed_at,
        observation_wall_time=wall_now,
        wall_now=wall_now,
        scope=scope,
        complete=generation_evidence.complete,
        generation=generation_evidence,
        participants=tuple(participants),
        holder_names=holder_scan.names,
        confirmed_members=tuple(confirmed),
        leftover_markers=tuple(leftover),
        pending_review=tuple(pending),
        warnings=warnings,
        coverage=coverage,
    )


def compare_diagnostics(previous: LockDiagnosticReport, current: LockDiagnosticReport) -> DiagnosticComparison:
    """
    Explain what changed between two read-only observations.

    Entries that were ``pending-review`` in *previous* and receive a definitive
    classification in *current* are reported in ``resolved_pending``; entries still lacking
    a complete ledger read stay in ``still_pending``. Heartbeat digest changes prove a
    heartbeat rewrite between the observations.
    """
    previous_by_token = previous.by_token()
    current_by_token = current.by_token()
    tokens = sorted(set(previous_by_token) | set(current_by_token))
    transitions: list[ParticipantTransition] = []
    resolved_pending: list[str] = []
    still_pending: list[str] = []

    for token in tokens:
        before = previous_by_token.get(token)
        after = current_by_token.get(token)
        previous_classification = before.classification if before is not None else None
        current_classification = after.classification if after is not None else None
        digest_changed = _heartbeat_digest_changed(before, after)
        resolution, explanation = _transition_resolution(before, after, digest_changed=digest_changed)
        if before is not None and before.classification == "pending-review":
            if after is not None and after.classification != "pending-review":
                resolved_pending.append(token)
            elif after is not None:
                still_pending.append(token)
        transitions.append(
            ParticipantTransition(
                token=token,
                previous_classification=previous_classification,
                current_classification=current_classification,
                previous_role=before.role if before is not None else None,
                current_role=after.role if after is not None else None,
                previous_generation=before.observed_generation if before is not None else None,
                current_generation=after.observed_generation if after is not None else None,
                heartbeat_digest_changed=digest_changed,
                resolution=resolution,
                explanation=explanation,
            )
        )

    summary = _comparison_summary(previous, current, resolved_pending, still_pending, transitions)
    return DiagnosticComparison(
        previous_scope=previous.scope,
        current_scope=current.scope,
        previous_observed_generation=previous.generation.observed_generation,
        current_observed_generation=current.generation.observed_generation,
        transitions=tuple(transitions),
        resolved_pending=tuple(resolved_pending),
        still_pending=tuple(still_pending),
        summary=summary,
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class _HolderScan:
    names: tuple[str, ...]
    markers: dict[str, HeartbeatEvidence]
    warning_codes: tuple[_Code, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class _GenerationInspection:
    evidence: GenerationEvidence
    history: dict[int, Snapshot]


def _is_generation_name(name: str) -> bool:
    return len(name) == _GENERATION_DIGITS and name.isascii() and name.isdigit()


def _quiet_read(files: OsFiles, path: str, issues: list[GenerationReadIssue], code_name: str) -> bytes | None:
    try:
        return files.read(path)
    except (OSError, TreeReplacedError) as error:
        issues.append(
            GenerationReadIssue(name=code_name, code="record-read-error", detail=f"{type(error).__name__}: {error}")
        )
        return None


def _parse_head(head_data: bytes | None, epoch_data: bytes | None) -> tuple[int | None, bool | None]:
    if head_data is None:
        return None, None
    epoch_line, newline, record = head_data.partition(b"\n")
    if not newline or not record:
        return None, None
    snapshot = parse_snapshot(record)
    head_generation = snapshot.generation if snapshot is not None else None
    if epoch_data is None:
        return head_generation, None
    return head_generation, epoch_line + newline == epoch_data


def _read_generation_file(
    files: OsFiles, directory: str, generation: int, issues: list[GenerationReadIssue]
) -> Snapshot | None:
    name = f"{generation:0{_GENERATION_DIGITS}d}"
    path = str(Path(directory) / name)
    try:
        data = files.read(path)
    except (OSError, TreeReplacedError) as error:
        issues.append(
            GenerationReadIssue(name=name, code="generation-read-error", detail=f"{type(error).__name__}: {error}")
        )
        return None
    if data is None:
        return None
    snapshot = parse_snapshot(data)
    if snapshot is None or snapshot.generation != generation:
        issues.append(
            GenerationReadIssue(
                name=name, code="malformed-generation-record", detail="record is not a valid generation snapshot"
            )
        )
        return None
    return snapshot


def _probe_forward(files: OsFiles, directory: str, start: Snapshot, issues: list[GenerationReadIssue]) -> Snapshot:
    # Mirror GenerationLog._probe with read-only access: tolerate gaps left by compaction.
    latest = start
    generation = start.generation
    limit = generation + 2 * _PROBE_PATIENCE
    gap = 0
    while gap < _PROBE_PATIENCE and generation < limit:
        generation += 1
        snapshot = _read_generation_file(files, directory, generation, issues)
        if snapshot is None:
            gap += 1
            continue
        latest = snapshot
        gap = 0
    return latest


def _classify_generation_names(names: list[str]) -> tuple[tuple[int, ...], tuple[str, ...], bool]:
    overflow = len(names) > MAX_LISTED_NAMES
    generation_names = tuple(sorted({int(name) for name in names if _is_generation_name(name)}))
    temporary_names = tuple(sorted(name for name in names if name.startswith(TEMPORARY_PREFIX)))
    return generation_names, temporary_names, overflow


def _reconcile_warnings(issues: list[GenerationReadIssue], warning_codes: list[_Code]) -> tuple[_Code, ...]:
    codes = list(warning_codes)
    for issue in issues:
        if issue.code in _BLOCKER_CODES and issue.code not in codes:
            codes.append(issue.code)
    return tuple(dict.fromkeys(codes))


def _inspect_generation_log(  # ruff:ignore[too-many-locals]  # listing, hints, history scan and evidence assembly
    files: OsFiles, directory: str
) -> _GenerationInspection:
    issues: list[GenerationReadIssue] = []
    warning_codes: list[_Code] = []
    try:
        names = files.listdir(directory)
    except (OSError, TreeReplacedError) as error:
        issues.append(
            GenerationReadIssue(
                name=GENERATIONS_DIRECTORY,
                code="generation-listing-error",
                detail=f"{type(error).__name__}: {error}",
            )
        )
        warning_codes.append("generation-listing-error")
        evidence = GenerationEvidence(
            directory=directory,
            exists=Path(directory).is_dir(),
            listed_names=(),
            generation_names=(),
            temporary_names=(),
            epoch_present=False,
            head_present=False,
            head_generation=None,
            head_epoch_matches=None,
            observed_generation=None,
            latest_snapshot=None,
            scanned_generations=(),
            issues=tuple(issues),
            complete=False,
            warning_codes=tuple(warning_codes),
        )
        return _GenerationInspection(evidence=evidence, history={})

    listed_names = tuple(sorted(names))
    generation_names, temporary_names, overflow = _classify_generation_names(names)
    if overflow:
        issues.append(
            GenerationReadIssue(
                name=GENERATIONS_DIRECTORY,
                code="generation-listing-overflow",
                detail=(
                    f"{len(names)} entries exceed the {MAX_LISTED_NAMES} name limit; the member list may be incomplete"
                ),
            )
        )
        warning_codes.append("generation-listing-overflow")

    epoch_data = _quiet_read(files, str(Path(directory, "epoch")), issues, "epoch")
    epoch_present = epoch_data is not None
    head_data = _quiet_read(files, str(Path(directory, "HEAD")), issues, "HEAD")
    head_present = head_data is not None
    head_generation, head_epoch_matches = _parse_head(head_data, epoch_data)
    if any(issue.code == "record-read-error" and issue.name in {"epoch", "HEAD"} for issue in issues):
        warning_codes.append("generation-hint-read-error")
    if head_epoch_matches is False:
        warning_codes.append("head-epoch-mismatch")

    history: dict[int, Snapshot] = {}
    latest: Snapshot | None = None
    if not overflow:
        for generation in reversed(generation_names[-_HISTORY_SCAN_LIMIT:]):
            snapshot = _read_generation_file(files, directory, generation, issues)
            if snapshot is not None:
                history[generation] = snapshot
        hint_generation = head_generation if head_epoch_matches is not False else None
        candidate_generations = sorted(
            set(generation_names) | ({hint_generation} if hint_generation is not None else set()),
            reverse=True,
        )
        latest = _resolve_latest(files, directory, candidate_generations, history, issues)
        if latest is not None:
            history[latest.generation] = latest

    complete = latest is not None and not any(issue.code in _BLOCKER_CODES for issue in issues)
    final_warning_codes = _reconcile_warnings(issues, warning_codes)

    evidence = GenerationEvidence(
        directory=directory,
        exists=Path(directory).is_dir(),
        listed_names=listed_names,
        generation_names=generation_names,
        temporary_names=temporary_names,
        epoch_present=epoch_present,
        head_present=head_present,
        head_generation=head_generation,
        head_epoch_matches=head_epoch_matches,
        observed_generation=latest.generation if complete else None,
        latest_snapshot=latest,
        scanned_generations=tuple(sorted(history)),
        issues=tuple(issues),
        complete=complete,
        warning_codes=final_warning_codes,
    )
    return _GenerationInspection(evidence=evidence, history=history)


def _resolve_latest(
    files: OsFiles,
    directory: str,
    candidates: list[int],
    history: dict[int, Snapshot],
    issues: list[GenerationReadIssue],
) -> Snapshot | None:
    start: Snapshot | None = None
    for candidate in candidates:
        if candidate in history:
            start = history[candidate]
            break
        start = _read_generation_file(files, directory, candidate, issues)
        if start is not None:
            break
    if start is None:
        if not candidates:
            # A prepared log with no committed snapshot is the implicit generation zero.
            return Snapshot(generation=0, writer=None, readers=frozenset())
        issues.append(
            GenerationReadIssue(
                name=GENERATIONS_DIRECTORY,
                code="no-readable-snapshot",
                detail="generation names are present but no snapshot could be read",
            )
        )
        return None
    return _probe_forward(files, directory, start, issues)


def _scan_holders(
    files: OsFiles, holders_directory: str, wall_now: float, stale_threshold: float | None
) -> _HolderScan:
    try:
        names = files.listdir(holders_directory)
    except (OSError, TreeReplacedError):
        return _HolderScan(
            names=(),
            markers={},
            warning_codes=("holders-listing-error",),
        )
    sorted_names = tuple(sorted(names))
    markers: dict[str, HeartbeatEvidence] = {}
    for name in sorted_names:
        if not is_token(name):
            continue
        markers[name] = _read_heartbeat(files, str(Path(holders_directory) / name), name, wall_now, stale_threshold)
    return _HolderScan(names=sorted_names, markers=markers, warning_codes=())


@dataclass(frozen=True, slots=True, kw_only=True)
class _ParsedHolderRecord:
    """Fields extracted from one ``filelock-rw/1`` holder record."""

    pid: int | None
    host: str | None
    nonce: str | None
    protocol: str | None
    header_token_matches: bool | None
    basis: tuple[_Code, ...]


def _parse_holder_record(data: bytes, token: str) -> _ParsedHolderRecord:
    basis: list[_Code] = []
    pid: int | None = None
    host: str | None = None
    nonce: str | None = None
    protocol: str | None = None
    header_matches: bool | None = None
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        basis.append("record-not-ascii")
        return _ParsedHolderRecord(
            pid=None, host=None, nonce=None, protocol=None, header_token_matches=None, basis=tuple(basis)
        )

    lines = text.split("\n")
    if lines and lines[0] == PROTOCOL:
        protocol = PROTOCOL
        basis.append("record-protocol-ok")
    else:
        basis.append("record-protocol-mismatch")
    if lines and not lines[-1]:
        fields: dict[str, str] = {}
        for line in lines[1:-1]:
            key, separator, value = line.partition("=")
            if separator:
                fields[key] = value
        header_matches = fields.get("token") == token
        basis.append("token-header-matches" if header_matches else "token-header-mismatch")
        pid_text = fields.get("pid")
        if pid_text and pid_text.isascii() and pid_text.isdigit():
            pid = int(pid_text)
        host_value = fields.get("host")
        if host_value:
            host = host_value
        nonce_value = fields.get("nonce")
        if nonce_value and is_token(nonce_value):
            nonce = nonce_value
            basis.append("heartbeat-nonce-present")
    else:
        basis.append("record-truncated")
    return _ParsedHolderRecord(
        pid=pid,
        host=host,
        nonce=nonce,
        protocol=protocol,
        header_token_matches=header_matches,
        basis=tuple(basis),
    )


def _heartbeat_state(
    *, regular: bool, age: float | None, lease: float | None, stale_threshold: float | None, basis: list[_Code]
) -> HeartbeatState:
    cutoff = max(stale_threshold if stale_threshold is not None else 0.0, lease if lease is not None else 0.0)
    if age is None or cutoff <= 0.0 or not regular:
        basis.append("heartbeat-state-unknown")
        return "unknown"
    if age >= cutoff:
        basis.append("heartbeat-state-stale")
        return "stale"
    basis.append("heartbeat-state-fresh")
    return "fresh"


def _read_heartbeat(
    files: OsFiles, path: str, token: str, wall_now: float, stale_threshold: float | None
) -> HeartbeatEvidence:
    basis: list[_Code] = ["marker-file-listed"]
    try:
        stat_result = os.lstat(path)
    except OSError as error:
        return HeartbeatEvidence(
            token=token,
            path=path,
            regular_file=False,
            size=None,
            mtime_ns=None,
            mtime_age_seconds=None,
            declared_lease_seconds=None,
            pid=None,
            host=None,
            nonce=None,
            record_protocol=None,
            header_token_matches=None,
            digest_sha256=None,
            state="unknown",
            basis=("marker-stat-error",),
            error=f"{type(error).__name__}: {error}",
        )

    regular = stat.S_ISREG(stat_result.st_mode)
    basis.append("marker-regular-file" if regular else "marker-not-regular")

    data: bytes | None = None
    read_error: str | None = None
    try:
        data = files.read(path)
    except (OSError, TreeReplacedError) as error:
        read_error = f"{type(error).__name__}: {error}"
        basis.append("marker-read-error")

    lease = holder_lease(data) if data else None
    digest = hashlib.sha256(data).hexdigest() if data else None
    parsed = _parse_holder_record(data, token) if data else None
    if parsed is not None:
        basis.extend(parsed.basis)
    if lease is not None:
        basis.append("lease-declared")

    age: float | None = wall_now - stat_result.st_mtime if regular else None
    if age is not None:
        basis.append("mtime-age-available")
    state = _heartbeat_state(regular=regular, age=age, lease=lease, stale_threshold=stale_threshold, basis=basis)

    return HeartbeatEvidence(
        token=token,
        path=path,
        regular_file=regular,
        size=stat_result.st_size,
        mtime_ns=stat_result.st_mtime_ns,
        mtime_age_seconds=age,
        declared_lease_seconds=lease,
        pid=parsed.pid if parsed is not None else None,
        host=parsed.host if parsed is not None else None,
        nonce=parsed.nonce if parsed is not None else None,
        record_protocol=parsed.protocol if parsed is not None else None,
        header_token_matches=parsed.header_token_matches if parsed is not None else None,
        digest_sha256=digest,
        state=state,
        basis=tuple(basis),
        error=read_error,
    )


def _roles_in(snapshot: Snapshot) -> dict[str, Role]:
    roles: dict[str, Role] = {}
    if snapshot.writer is not None:
        roles[snapshot.writer] = "writer"
    for reader in snapshot.readers:
        roles[reader] = "reader"
    return roles


def _last_sightings(history: dict[int, Snapshot]) -> dict[str, tuple[int, Role]]:
    last_sighting: dict[str, tuple[int, Role]] = {}
    for generation_number in sorted(history):
        snapshot = history[generation_number]
        if snapshot.writer is not None:
            last_sighting[snapshot.writer] = (generation_number, "writer")
        for reader in snapshot.readers:
            last_sighting[reader] = (generation_number, "reader")
    return last_sighting


def _pending_diagnosis(
    token: str,
    heartbeat: HeartbeatEvidence | None,
    generation: GenerationEvidence,
    last_generation: int | None,
    last_role: Role,
) -> ParticipantDiagnosis:
    return ParticipantDiagnosis(
        token=token,
        role="unknown",
        membership="unconfirmed",
        classification="pending-review",
        observed_generation=None,
        last_member_generation=last_generation,
        last_role=last_role,
        heartbeat=heartbeat,
        reasons=_pending_reasons(generation, last_generation, last_role),
    )


def _member_diagnosis(
    token: str, role: Role, latest: Snapshot, heartbeat: HeartbeatEvidence | None
) -> ParticipantDiagnosis:
    reasons = [f"listed by generation {latest.generation} as {role}"]
    if heartbeat is None:
        reasons.append("no holder marker file is present")
    else:
        reasons.extend(_heartbeat_reasons(heartbeat))
    return ParticipantDiagnosis(
        token=token,
        role=role,
        membership="confirmed-member",
        classification="confirmed-member",
        observed_generation=latest.generation,
        last_member_generation=latest.generation,
        last_role=role,
        heartbeat=heartbeat,
        reasons=tuple(reasons),
    )


def _leftover_diagnosis(
    token: str,
    latest_generation: int,
    last_generation: int | None,
    last_role: Role,
    heartbeat: HeartbeatEvidence | None,
) -> ParticipantDiagnosis:
    reasons = [f"absent from the latest observed generation {latest_generation}"]
    if last_generation is not None:
        reasons.append(f"last listed in generation {last_generation} as {last_role}")
    else:
        reasons.append("no readable older generation lists this token")
    if heartbeat is not None:
        reasons.append("holder marker file remains in the holders directory")
        reasons.extend(_heartbeat_reasons(heartbeat))
    else:
        reasons.append("no holder marker file is present")
    return ParticipantDiagnosis(
        token=token,
        role=last_role,
        membership="absent-marker",
        classification="leftover-marker",
        observed_generation=None,
        last_member_generation=last_generation,
        last_role=last_role,
        heartbeat=heartbeat,
        reasons=tuple(reasons),
    )


def _assemble_participants(
    generation: GenerationEvidence, history: dict[int, Snapshot], holder_scan: _HolderScan
) -> tuple[list[ParticipantDiagnosis], list[str], list[str], list[str]]:
    complete = generation.complete and generation.latest_snapshot is not None
    latest = generation.latest_snapshot if complete else None
    roles = _roles_in(latest) if latest is not None else {}
    last_sighting = _last_sightings(history)

    tokens = sorted(set(roles) | set(holder_scan.markers))
    participants: list[ParticipantDiagnosis] = []
    confirmed: list[str] = []
    leftover: list[str] = []
    pending: list[str] = []

    for token in tokens:
        heartbeat = holder_scan.markers.get(token)
        last_generation, last_role = last_sighting.get(token, (None, "unknown"))
        if not complete or latest is None:
            participants.append(_pending_diagnosis(token, heartbeat, generation, last_generation, last_role))
            pending.append(token)
        elif token in roles:
            participants.append(_member_diagnosis(token, roles[token], latest, heartbeat))
            confirmed.append(token)
        else:
            participants.append(_leftover_diagnosis(token, latest.generation, last_generation, last_role, heartbeat))
            leftover.append(token)

    return participants, confirmed, leftover, pending


def _pending_reasons(generation: GenerationEvidence, last_generation: int | None, last_role: Role) -> tuple[str, ...]:
    reasons = ["complete member list unavailable; membership attribution deferred"]
    reasons.extend(f"ledger evidence: {code}" for code in generation.warning_codes)
    if last_generation is not None:
        reasons.append(
            f"read-only history sighting in generation {last_generation} as {last_role}; not a current attribution"
        )
    return tuple(reasons)


def _heartbeat_reasons(heartbeat: HeartbeatEvidence) -> tuple[str, ...]:
    reasons: list[str] = []
    if heartbeat.error is not None:
        reasons.append(f"holder record read failed: {heartbeat.error}")
    if heartbeat.state == "fresh":
        age = "n/a" if heartbeat.mtime_age_seconds is None else f"{heartbeat.mtime_age_seconds:.3f}s"
        lease = "unknown" if heartbeat.declared_lease_seconds is None else f"{heartbeat.declared_lease_seconds:g}s"
        reasons.append(f"heartbeat basis: mtime age {age} is within the {lease} lease cutoff -> fresh")
    elif heartbeat.state == "stale":
        age = "n/a" if heartbeat.mtime_age_seconds is None else f"{heartbeat.mtime_age_seconds:.3f}s"
        lease = "unknown" if heartbeat.declared_lease_seconds is None else f"{heartbeat.declared_lease_seconds:g}s"
        reasons.append(f"heartbeat basis: mtime age {age} reaches/exceeds the {lease} lease cutoff -> stale")
    else:
        reasons.append("heartbeat basis: insufficient record or mtime evidence to judge freshness")
    if heartbeat.nonce is not None:
        reasons.append(f"last heartbeat nonce {heartbeat.nonce}")
    return tuple(reasons)


def _plural(count: int, singular: str) -> str:
    return f"{count} {singular}" if count == 1 else f"{count} {singular}s"


def _coverage_statement(
    generation: GenerationEvidence,
    holder_scan: _HolderScan,
    confirmed: list[str],
    leftover: list[str],
    pending: list[str],
) -> str:
    marker_count = len(holder_scan.markers)
    if generation.complete and generation.latest_snapshot is not None:
        snapshot = generation.latest_snapshot
        writer = snapshot.writer or "no writer"
        return (
            f"Complete observation covering generation {snapshot.generation} "
            f"({_plural(len(snapshot.readers), 'reader')}, writer={writer}) under "
            f"{Path(generation.directory).parent}. Conclusions cover all {len(confirmed)} confirmed "
            f"member(s), {len(leftover)} leftover marker(s) and {len(pending)} pending entry/entries "
            f"across {_plural(marker_count, 'token-named holder marker')}."
        )
    blockers = ", ".join(generation.warning_codes) or "unknown ledger read failure"
    return (
        f"Partial observation: the complete generation member list could not be read ({blockers}). "
        f"The report still shows {marker_count} holder marker(s) and "
        f"{len(generation.listed_names)} generation-directory name(s) already read; every token's "
        "current membership is pending review until a complete generation is observed."
    )


def _heartbeat_digest_changed(before: ParticipantDiagnosis | None, after: ParticipantDiagnosis | None) -> bool | None:
    if before is None or after is None or before.heartbeat is None or after.heartbeat is None:
        return None
    previous_digest = before.heartbeat.digest_sha256
    current_digest = after.heartbeat.digest_sha256
    if previous_digest is None or current_digest is None:
        return None
    return previous_digest != current_digest


def _transition_resolution(  # ruff:ignore[too-many-return-statements]  # classification decision table
    before: ParticipantDiagnosis | None,
    after: ParticipantDiagnosis | None,
    *,
    digest_changed: bool | None,
) -> tuple[_Code, str]:
    if before is None and after is not None:
        return "new-participant", f"token {after.token} appears in the later observation as {after.classification}."
    if after is None and before is not None:
        return "no-longer-visible", f"token {before.token} is absent from the later observation's files and generation."
    if before is None or after is None:
        return "unchanged", "No diagnosis is available on one of the observations."
    if before.classification == "pending-review" and after.classification == "confirmed-member":
        heartbeat_note = " and its heartbeat evidence changed" if digest_changed else ""
        return (
            "resolved-member",
            (
                f"Previously pending membership is confirmed by generation {after.observed_generation} as {after.role}"
                f"{heartbeat_note}; heartbeat state={after.heartbeat.state if after.heartbeat else 'unknown'}."
            ),
        )
    if before.classification == "pending-review" and after.classification == "leftover-marker":
        heartbeat_state = after.heartbeat.state if after.heartbeat else "unknown"
        return (
            "resolved-leftover",
            (
                f"Previously pending marker is confirmed as a leftover marker: absent from the latest "
                f"observed generation and last seen in generation {after.last_member_generation}; "
                f"heartbeat state={heartbeat_state}; the marker file itself was not removed by the diagnostic."
            ),
        )
    if before.classification == "pending-review" and after.classification == "pending-review":
        return (
            "still-pending",
            "The later observation still lacks a complete generation read; attribution remains deferred.",
        )
    if before.classification != after.classification:
        return (
            "classification-changed",
            (
                f"Classification changed from {before.classification} (generation {before.observed_generation}) to "
                f"{after.classification} (generation {after.observed_generation})."
            ),
        )
    if digest_changed:
        return (
            "heartbeat-refreshed",
            (
                f"Membership stays {after.classification} as {after.role} at generation {after.observed_generation}; "
                "the holder record digest changed, proving a heartbeat rewrite between observations."
            ),
        )
    return (
        "unchanged",
        (
            f"Stays {after.classification} as {after.role} at generation {after.observed_generation}; "
            "no heartbeat content change observed."
        ),
    )


def _comparison_summary(
    previous: LockDiagnosticReport,
    current: LockDiagnosticReport,
    resolved_pending: list[str],
    still_pending: list[str],
    transitions: list[ParticipantTransition],
) -> str:
    refreshed = [transition.token for transition in transitions if transition.resolution == "heartbeat-refreshed"]
    parts = [
        (
            f"Scope {previous.scope} -> {current.scope}; observed generation "
            f"{previous.generation.observed_generation} -> {current.generation.observed_generation}."
        )
    ]
    if resolved_pending:
        parts.append(f"Resolved pending entries: {', '.join(resolved_pending)}.")
    if still_pending:
        parts.append(f"Still pending: {', '.join(still_pending)}.")
    if refreshed:
        parts.append(f"Heartbeats refreshed between observations: {', '.join(refreshed)}.")
    return " ".join(parts)


def _jsonable(value: object) -> object:
    """Recursively convert dataclass-derived containers and frozensets to JSON data."""
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (frozenset, set)):
        return sorted(_jsonable(item) for item in value)
    return value


def render_report(report: LockDiagnosticReport) -> str:
    """Render *report* as indented plain text."""
    lines = [
        f"SoftReadWrite lock diagnostic: {report.lock_file}",
        f"Protocol root: {report.protocol_root}",
        f"Scope: {report.scope.upper()} (observed_at={report.observed_at:g}, wall_now={report.wall_now:.0f})",
        (
            "Generation: "
            f"observed={report.generation.observed_generation} head={report.generation.head_generation} "
            f"head-epoch-match={report.generation.head_epoch_matches} "
            f"generation-files={list(report.generation.generation_names)}"
        ),
    ]
    if report.generation.issues:
        lines.append("Generation issues:")
        lines.extend(f"  - [{issue.code}] {issue.name}: {issue.detail}" for issue in report.generation.issues)
    lines.append(f"Holder entries ({len(report.holder_names)}): {', '.join(report.holder_names) or '-'}")
    if report.local_hold is not None:
        local = report.local_hold
        refresh_age = None if local.last_refresh_age_seconds is None else round(local.last_refresh_age_seconds, 3)
        lines.append(
            f"Local hold: token={local.token} mode={local.mode} generation={local.generation} "
            f"heartbeat-thread-alive={local.heartbeat_thread_alive} last-refresh-age={refresh_age}s"
        )
    lines.append(f"Participants ({len(report.participants)}):")
    for participant in report.participants:
        lines.append(
            f"  - [{participant.classification}] role={participant.role} token={participant.token} "
            f"observed-generation={participant.observed_generation} "
            f"last-member-generation={participant.last_member_generation} (last role={participant.last_role})"
        )
        if participant.heartbeat is not None:
            heartbeat = participant.heartbeat
            age = "n/a" if heartbeat.mtime_age_seconds is None else f"{heartbeat.mtime_age_seconds:.3f}s"
            lines.append(
                f"      heartbeat: state={heartbeat.state} age={age} lease={heartbeat.declared_lease_seconds} "
                f"pid={heartbeat.pid} host={heartbeat.host} nonce={heartbeat.nonce} "
                f"sha256={heartbeat.digest_sha256} basis=[{', '.join(heartbeat.basis)}]"
            )
        lines.extend(f"      reason: {reason}" for reason in participant.reasons)
    lines.extend((
        (
            f"Buckets: confirmed={list(report.confirmed_members)} leftover={list(report.leftover_markers)} "
            f"pending={list(report.pending_review)}"
        ),
        f"Coverage: {report.coverage}",
    ))
    if report.warnings:
        lines.append(f"Warnings: {', '.join(report.warnings)}")
    return "\n".join(lines)


__all__ = [
    "DiagnosticComparison",
    "GenerationEvidence",
    "GenerationReadIssue",
    "HeartbeatEvidence",
    "LocalHoldEvidence",
    "LockDiagnosticReport",
    "ParticipantDiagnosis",
    "ParticipantTransition",
    "compare_diagnostics",
    "diagnose_read_write_lock",
]
