"""Safe reconcile-then-reclaim entry point for leftover marker soft locks.

The duty machine scans directories for marker soft locks left by finished or
crashed jobs. A scan only proposes candidates: between the observation and the
removal a business may reuse the same path and publish a new generation.
:class:`SoftLockReconciler` keeps an explicit candidate ledger in a record
directory and re-verifies, at reclaim time, all safety conditions against the
live directory entry:

* the expected generation (device/inode and record fingerprint captured at
  reconcile time);
* the recorded holder (a same-host PID/start token proven stale, or a lease
  whose agreed duration has elapsed);
* timeliness (the marker has aged past the grace/TTL threshold).

A candidate whose generation changed is never removed by path. A confirmed
legitimate re-acquisition is recorded as ``superseded`` and the new lock stays
untouched; anything that cannot be confirmed keeps its original candidate item
with an explicit status.

The clock is injectable (``clock``) and the module also reads ``time.time`` so a
frozen test clock can patch ``filelock._soft._maintenance.time``.
"""

from __future__ import annotations

__lazy_modules__ = [
    "argparse",
    "dataclasses",
    "hashlib",
    "json",
    "os",
    "re",
    "secrets",
    "tempfile",
    "time",
    "pathlib",
    "typing",
    "filelock._filesystem",
    "filelock._identity",
    "filelock._soft._records",
]

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from filelock._filesystem import break_lock_file, pin_inode
from filelock._identity import host_name, owner_is_stale
from filelock._soft._records import (
    STRICT_SOFT_SENTINEL_RECORD,
    parse_lock_holder,
    parse_marker,
    read_lock_file,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

#: On-disk schema versions let operators and reviewers tell ledger generations apart.
CANDIDATE_SCHEMA: Final[str] = "filelock-maintenance-candidate/v1"
REPORT_SCHEMA: Final[str] = "filelock-maintenance-report/v1"
CANDIDATES_DIR: Final[str] = "candidates"
RUNS_DIR: Final[str] = "runs"
EVENTS_FILE: Final[str] = "events.jsonl"
LATEST_REPORT_FILE: Final[str] = "latest-report.json"
DEFAULT_RECORD_DIRNAME: Final[str] = ".filelock-maintenance"

#: Recovery protocol artifacts (`<lock>.break.<pid>.<token>`) are managed by the
#: lock recovery exchange and must never be reclaimed by the batch tool.
_RECOVERY_SIDECAR_NAME: Final[re.Pattern[str]] = re.compile(r"\.(?:break|restore)\.[0-9]+\.[0-9a-f]{32}$")


class CandidateStatus:
    """Final/ledger statuses for one candidate record."""

    PENDING: Final[str] = "pending"
    """Observed and ledgered; not yet processed by a reclaim pass."""

    PLANNED: Final[str] = "planned"
    """All verifications passed under ``dry_run``; nothing was removed."""

    RECLAIMED: Final[str] = "reclaimed"
    """Expected generation, holder and age were verified and the marker was removed."""

    KEPT_ACTIVE: Final[str] = "kept-active"
    """The live marker is a valid, held or fresh normal lock; it was left untouched."""

    SUPERSEDED: Final[str] = "superseded"
    """The reconciled generation was replaced by a confirmed legitimate new holder."""

    UNCONFIRMED: Final[str] = "unconfirmed"
    """Generation/holder/record could not be verified; the original item is retained."""

    ALREADY_GONE: Final[str] = "already-gone"
    """The candidate marker vanished before the reclaim decision."""

    RECLAIM_FAILED: Final[str] = "reclaim-failed"
    """Verification passed but removal failed (permissions or filesystem error)."""

    SKIPPED: Final[str] = "skipped"
    """The node belongs to another protocol (for example a strict-lock sentinel)."""


class CandidateDecision:
    """Reconcile-time assessment of a candidate."""

    RECLAIMABLE: Final[str] = "reclaimable"
    WATCH: Final[str] = "watch"
    UNCONFIRMED: Final[str] = "unconfirmed"


class HolderState:
    STALE: Final[str] = "stale"
    LIVE: Final[str] = "live"
    UNKNOWN: Final[str] = "unknown"


@dataclass(frozen=True, slots=True)
class ReconcilePolicy:
    """
    Safety thresholds for a reconcile/reclaim run.

    :param grace_period: minimum age in seconds a marker must have before any
        reclaim is attempted, so a marker still being written is not touched
    :param age_threshold: optional explicit age threshold for every marker;
        defaults to the marker's own lease duration for ``mode=lease`` records
    :param lease_ttl_override: override the per-marker lease duration when
        deciding whether an aged lease may be reclaimed
    :param dry_run: validate and record what would be removed without unlinking
    """

    grace_period: float = 2.0
    age_threshold: float | None = None
    lease_ttl_override: float | None = None
    dry_run: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.grace_period, (int, float)) or self.grace_period < 0:
            msg = f"grace_period must be non-negative, got {self.grace_period!r}"
            raise ValueError(msg)
        if self.age_threshold is not None and self.age_threshold < 0:
            msg = f"age_threshold must be non-negative, got {self.age_threshold!r}"
            raise ValueError(msg)
        if self.lease_ttl_override is not None and self.lease_ttl_override <= 0:
            msg = f"lease_ttl_override must be positive, got {self.lease_ttl_override!r}"
            raise ValueError(msg)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Generation:
    """
    Identity of one observed marker generation.

    The comparison key is the file identity plus the record fingerprint. A
    heartbeat that only updates the marker mtime keeps the same generation; a
    re-acquisition that publishes new bytes or a new inode changes it.
    """

    dev: int
    ino: int
    mtime_ns: int
    ctime_ns: int
    mtime: float
    content_sha256: str

    @classmethod
    def from_stat(cls, stat_result: os.stat_result, content: str) -> Generation:
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return cls(
            dev=stat_result.st_dev,
            ino=stat_result.st_ino,
            mtime_ns=stat_result.st_mtime_ns,
            ctime_ns=stat_result.st_ctime_ns,
            mtime=stat_result.st_mtime,
            content_sha256=digest,
        )

    def matches(self, other: Generation) -> bool:
        return (self.dev, self.ino, self.content_sha256) == (other.dev, other.ino, other.content_sha256)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Generation:
        return cls(
            dev=data["dev"],
            ino=data["ino"],
            mtime_ns=data["mtime_ns"],
            ctime_ns=data["ctime_ns"],
            mtime=data["mtime"],
            content_sha256=data["content_sha256"],
        )


@dataclass(frozen=True, slots=True)
class HolderAssessment:
    pid: int | None
    hostname: str | None
    start: int | None
    state: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HolderAssessment:
        return cls(
            pid=data.get("pid"),
            hostname=data.get("hostname"),
            start=data.get("start"),
            state=data["state"],
            reason=data["reason"],
        )


@dataclass(frozen=True, slots=True)
class TimelinessAssessment:
    age_seconds: float
    threshold_seconds: float
    ok: bool
    basis: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TimelinessAssessment:
        return cls(
            age_seconds=data["age_seconds"],
            threshold_seconds=data["threshold_seconds"],
            ok=data["ok"],
            basis=data["basis"],
        )


@dataclass(slots=True)
class CandidateRecord:
    """
    One explicit candidate record persisted in the maintenance ledger.

    The ``generation`` and ``marker`` fields preserve the original observation
    even after the candidate reaches a terminal status, so an operator can audit
    what was reconciled against what was actually on disk.
    """

    candidate_id: str
    lock_path: str
    lock_name: str
    kind: str
    observed_at: float
    generation: Generation
    marker: dict[str, Any] | None
    holder: HolderAssessment | None
    timeliness: TimelinessAssessment | None
    decision: str
    status: str
    reason: str | None = None
    resolution: dict[str, Any] | None = None
    replaced_by: str | None = None
    replaces: str | None = None
    schema: str = CANDIDATE_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CandidateRecord:
        return cls(
            candidate_id=data["candidate_id"],
            lock_path=data["lock_path"],
            lock_name=data["lock_name"],
            kind=data["kind"],
            observed_at=data["observed_at"],
            generation=Generation.from_dict(data["generation"]),
            marker=data.get("marker"),
            holder=HolderAssessment.from_dict(data["holder"]) if data.get("holder") else None,
            timeliness=TimelinessAssessment.from_dict(data["timeliness"]) if data.get("timeliness") else None,
            decision=data["decision"],
            status=data["status"],
            reason=data.get("reason"),
            resolution=data.get("resolution"),
            replaced_by=data.get("replaced_by"),
            replaces=data.get("replaces"),
            schema=data.get("schema", CANDIDATE_SCHEMA),
        )


@dataclass(slots=True)
class MaintenanceReport:
    """Result of a reconcile or reclaim pass and the queryable ledger snapshot."""

    run_id: str
    phase: str
    roots: list[str]
    record_dir: str
    policy: dict[str, Any]
    started_at: float
    finished_at: float | None
    items: list[CandidateRecord]
    skipped: list[dict[str, Any]]
    ignored_files: int = 0
    schema: str = REPORT_SCHEMA

    @property
    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.items)}
        for status in (
            CandidateStatus.PENDING,
            CandidateStatus.PLANNED,
            CandidateStatus.RECLAIMED,
            CandidateStatus.KEPT_ACTIVE,
            CandidateStatus.SUPERSEDED,
            CandidateStatus.UNCONFIRMED,
            CandidateStatus.ALREADY_GONE,
            CandidateStatus.RECLAIM_FAILED,
            CandidateStatus.SKIPPED,
        ):
            counts[status] = sum(item.status == status for item in self.items)
        counts["skipped_nodes"] = len(self.skipped)
        counts["ignored_files"] = self.ignored_files
        return counts

    @property
    def reclaimed(self) -> list[CandidateRecord]:
        """Candidates whose marker was actually removed in this ledger state."""
        return [item for item in self.items if item.status == CandidateStatus.RECLAIMED]

    @property
    def active_locks(self) -> list[CandidateRecord]:
        """Valid normal locks that were observed and left uninterrupted."""
        return [item for item in self.items if item.status == CandidateStatus.KEPT_ACTIVE]

    @property
    def superseded(self) -> list[CandidateRecord]:
        """Original candidates whose generation was legitimately replaced."""
        return [item for item in self.items if item.status == CandidateStatus.SUPERSEDED]

    @property
    def unconfirmed(self) -> list[CandidateRecord]:
        """Candidates retained because the safety checks could not be completed."""
        return [item for item in self.items if item.status == CandidateStatus.UNCONFIRMED]

    def by_status(self, status: str) -> list[CandidateRecord]:
        return [item for item in self.items if item.status == status]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MaintenanceReport:
        return cls(
            run_id=data["run_id"],
            phase=data["phase"],
            roots=list(data.get("roots", [])),
            record_dir=data["record_dir"],
            policy=dict(data.get("policy", {})),
            started_at=data["started_at"],
            finished_at=data.get("finished_at"),
            items=[CandidateRecord.from_dict(item) for item in data.get("items", [])],
            skipped=list(data.get("skipped", [])),
            ignored_files=int(data.get("ignored_files", 0)),
            schema=data.get("schema", REPORT_SCHEMA),
        )


class _GenerationChangedError(Exception):
    """Raised internally when the path's generation moved during guarded removal."""


class SoftLockReconciler:
    """
    Reconcile marker locks under ``roots`` and reclaim only verified candidates.

    :param roots: lock file paths or directories containing lock markers. Directories
        are scanned one level deep for regular marker files; coordination directories
        (``<lock>.filelock``, ``<lock>.rw``) are directories and are not descended
        into.
    :param record_dir: directory for explicit candidate records, run reports and the
        JSONL audit trail. Defaults to ``<single-root>/.filelock-maintenance`` when
        the roots name one directory or file parent, otherwise a fresh temp directory.
    :param policy: thresholds and dry-run switch
    :param clock: zero-argument callable returning wall-clock seconds. Inject a
        controllable clock for deterministic two-point scenarios; defaults to
        :func:`time.time`.
    """

    def __init__(
        self,
        roots: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
        *,
        record_dir: str | os.PathLike[str] | None = None,
        policy: ReconcilePolicy | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(roots, (str, os.PathLike)):
            root_values: list[str | os.PathLike[str]] = [roots]
        else:
            root_values = list(roots)
        self.roots = tuple(Path(value) for value in root_values)
        self.policy = policy if policy is not None else ReconcilePolicy()
        self._clock = clock
        self.record_dir = Path(record_dir) if record_dir is not None else self._default_record_dir()

    def now(self) -> float:
        """The job clock; tests inject a frozen/scripted clock here."""
        return self._clock() if self._clock is not None else time.time()

    def _default_record_dir(self) -> Path:
        if len(self.roots) == 1:
            root = self.roots[0]
            try:
                if root.is_dir():
                    return root / DEFAULT_RECORD_DIRNAME
                if root.is_file():
                    return root.parent / DEFAULT_RECORD_DIRNAME
            except OSError:
                pass
        return Path(tempfile.mkdtemp(prefix="filelock-maintenance-"))

    # -- public phases -------------------------------------------------------

    def reconcile(self) -> MaintenanceReport:
        """
        Scan the roots, assess every marker and write explicit candidate records.

        No marker is removed by this phase. Candidate files live under
        ``record_dir/candidates/<candidate_id>.json`` and every observation is
        appended to ``record_dir/events.jsonl``.
        """
        self._ensure_layout()
        run_id = f"observe-{secrets.token_hex(8)}"
        started_at = self.now()
        items: list[CandidateRecord] = []
        skipped: list[dict[str, Any]] = []
        ignored_files = 0
        for path, explicit in self._iter_marker_paths():
            observed = self._observe(path, explicit=explicit)
            if observed is None:
                ignored_files += 1
                continue
            if isinstance(observed, dict):
                skipped.append(observed)
                self._append_event("scan-skipped", candidate_id=None, lock_path=str(path), reason=observed["reason"])
                continue
            candidate = observed
            self._assess(candidate, self.now())
            candidate.status = CandidateStatus.PENDING
            self._write_candidate(candidate)
            self._append_event(
                "candidate-observed",
                candidate_id=candidate.candidate_id,
                lock_path=candidate.lock_path,
                decision=candidate.decision,
                kind=candidate.kind,
            )
            items.append(candidate)
        report = MaintenanceReport(
            run_id=run_id,
            phase="reconcile",
            roots=[str(root) for root in self.roots],
            record_dir=str(self.record_dir),
            policy=self.policy.to_dict(),
            started_at=started_at,
            finished_at=self.now(),
            items=items,
            skipped=skipped,
            ignored_files=ignored_files,
        )
        self._write_report(report)
        return report

    def reclaim(self) -> MaintenanceReport:
        """
        Re-verify every pending candidate in the ledger and reclaim safe ones.

        Each candidate is checked against the live path for generation, holder
        and age. The ledger is updated in place; replacement generations get
        their own candidate records. Returns the full ledger snapshot report.
        """
        self._ensure_layout()
        run_id = f"reclaim-{secrets.token_hex(8)}"
        started_at = self.now()
        # A ``planned`` candidate passed every check under a dry run; a later real
        # reclaim pass may execute the same verified plan.
        processable = {CandidateStatus.PENDING, CandidateStatus.PLANNED}
        for candidate in self._load_candidates():
            if candidate.status not in processable:
                continue
            self._reclaim_one(candidate)
            self._write_candidate(candidate)
        report = MaintenanceReport(
            run_id=run_id,
            phase="reclaim",
            roots=[str(root) for root in self.roots],
            record_dir=str(self.record_dir),
            policy=self.policy.to_dict(),
            started_at=started_at,
            finished_at=self.now(),
            items=self._load_candidates(),
            skipped=[],
        )
        self._write_report(report)
        return report

    def run(self) -> MaintenanceReport:
        """Reconcile then reclaim in one entry point; the reclaim report is returned."""
        self.reconcile()
        return self.reclaim()

    # -- scanning and observation --------------------------------------------

    def _iter_marker_paths(self) -> Iterable[tuple[Path, bool]]:
        for root in self.roots:
            try:
                if root.is_file():
                    yield root, True
                    continue
                if not root.is_dir():
                    continue
                with os.scandir(root) as entries:
                    for entry in sorted(entries, key=lambda item: item.name):
                        name = entry.name
                        if name.startswith(".") or name == self.record_dir.name:
                            continue
                        if _RECOVERY_SIDECAR_NAME.search(name):
                            continue
                        try:
                            is_file = entry.is_file(follow_symlinks=False)
                        except OSError:
                            is_file = False
                        if is_file:
                            yield Path(entry.path), False
            except FileNotFoundError:
                continue

    def _observe(self, path: Path, *, explicit: bool) -> CandidateRecord | dict[str, Any] | None:
        try:
            stat_result = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as error:
            return {"path": str(path), "reason": f"cannot stat: {error.strerror or type(error).__name__}"}
        if not stat.S_ISREG(stat_result.st_mode):
            return {
                "path": str(path),
                "reason": f"not a regular marker node ({stat.S_IFMT(stat_result.st_mode)})",
            }
        try:
            content, _opened_stat = read_lock_file(os.fspath(path))
        except OSError as error:
            content = None
            read_error = f"cannot read marker: {error.strerror or type(error).__name__}"
        else:
            read_error = None
        if content == STRICT_SOFT_SENTINEL_RECORD:
            return {"path": str(path), "reason": "strict soft-lock sentinel is managed by StrictSoftFileLock"}
        looks_like_marker = explicit or path.name.endswith(".lock") or (content or "").startswith("filelock/")
        if content is None and read_error is not None:
            # An unreadable explicit/lock-suffixed marker is a candidate we cannot verify.
            if not looks_like_marker:
                return None
            return self._build_candidate(path, stat_result, "", read_error=read_error)
        if content is None:
            if not looks_like_marker:
                return None
            return self._build_candidate(path, stat_result, "")
        if parse_marker(content) is None and parse_lock_holder(content) is None and not looks_like_marker:
            return None
        return self._build_candidate(path, stat_result, content)

    def _build_candidate(
        self,
        path: Path,
        stat_result: os.stat_result,
        content: str,
        *,
        read_error: str | None = None,
    ) -> CandidateRecord:
        generation = Generation.from_stat(stat_result, content)
        marker_info, kind = self._parse_marker_info(content)
        return CandidateRecord(
            candidate_id=self._candidate_id(path, generation),
            lock_path=os.fspath(path),
            lock_name=path.name,
            kind=kind,
            observed_at=self.now(),
            generation=generation,
            marker=marker_info,
            holder=None,
            timeliness=None,
            decision=CandidateDecision.UNCONFIRMED if kind == "malformed" else CandidateDecision.WATCH,
            status=CandidateStatus.PENDING,
            reason=read_error,
        )

    @staticmethod
    def _parse_marker_info(content: str) -> tuple[dict[str, Any] | None, str]:
        if (owner := parse_marker(content)) is not None:
            return (
                {
                    "protocol": "filelock/2",
                    "mode": owner.mode,
                    "pid": owner.pid,
                    "hostname": owner.hostname,
                    "start": owner.start,
                    "token": owner.token,
                    "lease_duration": owner.lease_duration,
                },
                "protocol",
            )
        if (holder := parse_lock_holder(content)) is not None:
            return (
                {
                    "protocol": "legacy",
                    "mode": None,
                    "pid": holder.pid,
                    "hostname": holder.hostname,
                    "start": holder.start_token,
                    "token": None,
                    "lease_duration": None,
                },
                "legacy",
            )
        return None, "malformed"

    @staticmethod
    def _candidate_id(path: Path, generation: Generation) -> str:
        identity = (
            f"{path.resolve()}\n{generation.dev}:{generation.ino}:"
            f"{generation.mtime_ns}:{generation.ctime_ns}:{generation.content_sha256}"
        )
        return "cand-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]

    # -- assessment ----------------------------------------------------------

    def _assess(self, candidate: CandidateRecord, now: float) -> None:
        age = max(0.0, now - candidate.generation.mtime)
        threshold, basis = self._age_threshold(candidate)
        candidate.timeliness = TimelinessAssessment(
            age_seconds=age,
            threshold_seconds=threshold,
            ok=age + 1e-9 >= threshold,
            basis=basis,
        )
        candidate.holder = self._assess_holder(candidate.marker)
        candidate.decision = self._decision(candidate)

    def _age_threshold(self, candidate: CandidateRecord) -> tuple[float, str]:
        threshold = float(self.policy.grace_period)
        if self.policy.age_threshold is not None:
            return max(threshold, float(self.policy.age_threshold)), "policy-age-threshold"
        marker = candidate.marker or {}
        if marker.get("mode") == "lease":
            ttl = self.policy.lease_ttl_override
            if ttl is None:
                ttl = marker.get("lease_duration")
            if ttl is not None:
                return max(threshold, float(ttl)), "lease-duration"
        return threshold, "grace"

    def _assess_holder(self, marker: dict[str, Any] | None) -> HolderAssessment:
        if not marker or marker.get("pid") is None:
            return HolderAssessment(None, None, None, HolderState.UNKNOWN, "the record has no parseable holder")
        pid = marker["pid"]
        hostname = marker.get("hostname")
        start = marker.get("start")
        if not isinstance(pid, int) or isinstance(pid, bool):
            return HolderAssessment(None, hostname, start, HolderState.UNKNOWN, f"unparsable pid {pid!r}")
        if not isinstance(hostname, str) or not hostname:
            return HolderAssessment(pid, hostname, start, HolderState.UNKNOWN, "the record has no hostname")
        if hostname != host_name():
            return HolderAssessment(
                pid,
                hostname,
                start if isinstance(start, int) else None,
                HolderState.UNKNOWN,
                f"holder is on host {hostname!r}; its liveness cannot be verified from this machine",
            )
        try:
            stale = owner_is_stale(pid, hostname, start if isinstance(start, int) else None)
        except OSError as error:  # a probe failure must fail closed, not authorize removal
            return HolderAssessment(
                pid, hostname, start, HolderState.UNKNOWN, f"holder probe failed: {error.strerror or error}"
            )
        if stale:
            return HolderAssessment(
                pid,
                hostname,
                start if isinstance(start, int) else None,
                HolderState.STALE,
                "recorded owner process is gone or its start token no longer matches",
            )
        return HolderAssessment(
            pid,
            hostname,
            start if isinstance(start, int) else None,
            HolderState.LIVE,
            "recorded owner process is alive and matches its start token",
        )

    @staticmethod
    def _lease_ttl_expired(candidate: CandidateRecord) -> bool:
        marker = candidate.marker or {}
        return (
            candidate.kind == "protocol"
            and marker.get("mode") == "lease"
            and candidate.timeliness is not None
            and candidate.timeliness.basis == "lease-duration"
            and candidate.timeliness.ok
        )

    def _decision(self, candidate: CandidateRecord) -> str:
        if candidate.kind == "malformed":
            return CandidateDecision.UNCONFIRMED
        if candidate.holder is None or candidate.holder.state == HolderState.UNKNOWN:
            return CandidateDecision.UNCONFIRMED
        if candidate.timeliness is None or not candidate.timeliness.ok:
            return CandidateDecision.WATCH
        if candidate.holder.state == HolderState.STALE or self._lease_ttl_expired(candidate):
            return CandidateDecision.RECLAIMABLE
        return CandidateDecision.WATCH

    def _gates_pass(self, candidate: CandidateRecord) -> tuple[bool, str]:
        if candidate.kind == "malformed":
            return False, "malformed marker record: generation holder cannot be verified"
        if candidate.holder is None or candidate.holder.state == HolderState.UNKNOWN:
            reason = candidate.holder.reason if candidate.holder else "holder missing"
            return False, f"holder not verifiable: {reason}"
        if candidate.timeliness is None or not candidate.timeliness.ok:
            timeliness = candidate.timeliness
            if timeliness is None:
                return False, "timeliness was not assessed"
            return (
                False,
                f"marker age {timeliness.age_seconds:.3f}s is below threshold "
                f"{timeliness.threshold_seconds:g}s ({timeliness.basis})",
            )
        if candidate.holder.state == HolderState.STALE:
            return True, "expected generation unchanged; holder proven stale; age threshold met"
        if self._lease_ttl_expired(candidate):
            return True, "expected generation unchanged; lease duration elapsed; age threshold met"
        return False, f"recorded holder is live ({candidate.holder.reason})"

    # -- reclaim -------------------------------------------------------------

    def _reclaim_one(self, candidate: CandidateRecord) -> None:
        path = Path(candidate.lock_path)
        now = self.now()
        try:
            stat_result = os.lstat(path)
        except FileNotFoundError:
            candidate.status = CandidateStatus.ALREADY_GONE
            candidate.reason = "marker disappeared before the reclaim decision"
            candidate.resolution = {"at": now}
            self._append_event(
                "candidate-already-gone", candidate_id=candidate.candidate_id, lock_path=candidate.lock_path
            )
            return
        except OSError as error:
            candidate.status = CandidateStatus.UNCONFIRMED
            candidate.reason = f"cannot stat the live marker: {error.strerror or type(error).__name__}"
            candidate.resolution = {"at": now, "error": candidate.reason}
            return
        if not stat.S_ISREG(stat_result.st_mode):
            candidate.status = CandidateStatus.UNCONFIRMED
            candidate.reason = f"live path is not a regular marker ({stat.S_IFMT(stat_result.st_mode)})"
            candidate.resolution = {"at": now}
            return
        try:
            content, _opened = read_lock_file(candidate.lock_path)
        except OSError as error:
            candidate.status = CandidateStatus.UNCONFIRMED
            candidate.reason = f"cannot read the live marker: {error.strerror or type(error).__name__}"
            candidate.resolution = {"at": now, "error": candidate.reason}
            return
        current = Generation.from_stat(stat_result, content or "")
        if content == STRICT_SOFT_SENTINEL_RECORD:
            candidate.status = CandidateStatus.SKIPPED
            candidate.reason = "strict soft-lock sentinel is managed by StrictSoftFileLock"
            candidate.resolution = {"at": now}
            return
        if not current.matches(candidate.generation):
            self._handle_generation_change(candidate, path, now)
            return

        candidate.generation = current
        self._assess(candidate, now)
        allowed, reason = self._gates_pass(candidate)
        if not allowed:
            if candidate.holder is not None and candidate.holder.state == HolderState.LIVE:
                candidate.status = CandidateStatus.KEPT_ACTIVE
            else:
                candidate.status = CandidateStatus.UNCONFIRMED
            candidate.reason = reason
            candidate.resolution = {"at": now, "rechecked_generation": current.to_dict()}
            self._append_event(
                "candidate-kept",
                candidate_id=candidate.candidate_id,
                lock_path=candidate.lock_path,
                status=candidate.status,
                reason=reason,
            )
            return
        if self.policy.dry_run:
            candidate.status = CandidateStatus.PLANNED
            candidate.reason = "all safety checks passed; dry-run removed nothing"
            candidate.resolution = {
                "at": now,
                "dry_run": True,
                "would_remove": True,
                "generation": current.to_dict(),
            }
            self._append_event(
                "reclaim-planned",
                candidate_id=candidate.candidate_id,
                lock_path=candidate.lock_path,
                reason=reason,
            )
            return
        try:
            self._guarded_unlink(path, current)
        except _GenerationChangedError:
            self._handle_generation_change(candidate, path, self.now())
            return
        except FileNotFoundError:
            candidate.status = CandidateStatus.ALREADY_GONE
            candidate.reason = "marker vanished while removing"
            candidate.resolution = {"at": self.now()}
            return
        except OSError as error:
            candidate.status = CandidateStatus.RECLAIM_FAILED
            candidate.reason = f"guarded removal failed: {error.strerror or type(error).__name__}: {error}"
            candidate.resolution = {"at": self.now(), "error": candidate.reason}
            self._append_event(
                "reclaim-failed",
                candidate_id=candidate.candidate_id,
                lock_path=candidate.lock_path,
                error=candidate.reason,
            )
            return
        candidate.status = CandidateStatus.RECLAIMED
        candidate.reason = reason
        candidate.resolution = {
            "at": self.now(),
            "method": "identity-guarded-break",
            "removed_generation": current.to_dict(),
        }
        self._append_event(
            "reclaim-executed",
            candidate_id=candidate.candidate_id,
            lock_path=candidate.lock_path,
            reason=reason,
            removed_ino=current.ino,
        )

    def _handle_generation_change(self, old: CandidateRecord, path: Path, now: float) -> None:
        try:
            stat_result = os.lstat(path)
            content, _opened = read_lock_file(os.fspath(path))
        except FileNotFoundError:
            old.status = CandidateStatus.ALREADY_GONE
            old.reason = "the candidate generation was replaced and the path is now empty"
            old.resolution = {"at": now}
            return
        except OSError as error:
            old.status = CandidateStatus.UNCONFIRMED
            old.reason = f"generation changed but the replacement cannot be read: {error.strerror or error}"
            old.resolution = {"at": now}
            return
        if not stat.S_ISREG(stat_result.st_mode) or content == STRICT_SOFT_SENTINEL_RECORD:
            old.status = CandidateStatus.UNCONFIRMED
            old.reason = "generation changed to a non-marker node; original candidate retained"
            old.resolution = {"at": now, "observed": "non-regular-or-sentinel"}
            return
        current = Generation.from_stat(stat_result, content or "")
        replacement = self._build_candidate(path, stat_result, content or "")
        self._assess(replacement, now)
        replacement.replaces = old.candidate_id
        old.resolution = {
            "at": now,
            "expected_generation": old.generation.to_dict(),
            "observed_generation": current.to_dict(),
        }
        if (
            replacement.kind in {"protocol", "legacy"}
            and replacement.holder is not None
            and replacement.holder.state == HolderState.LIVE
        ):
            replacement.status = CandidateStatus.KEPT_ACTIVE
            replacement.reason = "legitimate re-acquisition published a new live generation"
            old.status = CandidateStatus.SUPERSEDED
            old.reason = "expected generation was replaced by a confirmed live holder before reclaim"
            old.replaced_by = replacement.candidate_id
            old.resolution["change"] = "generation-replaced"
            old.resolution["new_candidate_id"] = replacement.candidate_id
            self._write_candidate(replacement)
            self._append_event(
                "generation-superseded",
                candidate_id=old.candidate_id,
                replacement_id=replacement.candidate_id,
                lock_path=old.lock_path,
                new_ino=current.ino,
            )
        else:
            replacement.status = CandidateStatus.UNCONFIRMED
            replacement.reason = "replacement record cannot be verified as a live lock; it is retained for review"
            old.status = CandidateStatus.UNCONFIRMED
            old.reason = "expected generation changed and the replacement is not confirmable; original item retained"
            old.resolution["change"] = "generation-changed-unconfirmed"
            old.resolution["replacement_kind"] = replacement.kind
            old.resolution["replacement_holder_state"] = replacement.holder.state if replacement.holder else None
            self._write_candidate(replacement)
            self._append_event(
                "generation-change-unconfirmed",
                candidate_id=old.candidate_id,
                replacement_id=replacement.candidate_id,
                lock_path=old.lock_path,
                replacement_kind=replacement.kind,
            )

    @staticmethod
    def _guarded_unlink(path: Path, generation: Generation) -> None:
        # The shared break primitive re-checks (mtime, inode) and exchanges the
        # observed inode aside, so a successor can never be removed by path alone.
        break_lock_file(os.fspath(path), generation.mtime, generation.ino)
        try:
            after = os.lstat(path)
        except FileNotFoundError:
            return
        if (after.st_dev, after.st_ino) != (generation.dev, generation.ino):
            raise _GenerationChangedError
        # Platforms where the exchange break is a no-op get a pinned identity check.
        with pin_inode(os.fspath(path)) as pinned_ino:
            if pinned_ino is not None and pinned_ino != generation.ino:
                raise _GenerationChangedError
            current = os.lstat(path)
            if current.st_ino != generation.ino or current.st_mtime_ns != generation.mtime_ns:
                raise _GenerationChangedError
            path.unlink()

    # -- ledger persistence and queries -------------------------------------

    def _ensure_layout(self) -> None:
        (self.record_dir / CANDIDATES_DIR).mkdir(parents=True, exist_ok=True)
        (self.record_dir / RUNS_DIR).mkdir(parents=True, exist_ok=True)

    def _atomic_json(self, path: Path, payload: Mapping[str, Any]) -> None:
        temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)

    def _write_candidate(self, candidate: CandidateRecord) -> None:
        self._atomic_json(self.record_dir / CANDIDATES_DIR / f"{candidate.candidate_id}.json", candidate.to_dict())

    def _load_candidates(self) -> list[CandidateRecord]:
        directory = self.record_dir / CANDIDATES_DIR
        if not directory.is_dir():
            return []
        return [
            CandidateRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
            for path in sorted(directory.glob("*.json"))
        ]

    def _write_report(self, report: MaintenanceReport) -> None:
        payload = report.to_dict()
        self._atomic_json(self.record_dir / RUNS_DIR / f"{report.run_id}.json", payload)
        self._atomic_json(self.record_dir / LATEST_REPORT_FILE, payload)

    def _append_event(self, event: str, **fields: Any) -> None:
        record: dict[str, Any] = {"ts": self.now(), "event": event, **fields}
        with (self.record_dir / EVENTS_FILE).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def reconcile_soft_locks(
    roots: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    *,
    record_dir: str | os.PathLike[str] | None = None,
    policy: ReconcilePolicy | None = None,
    clock: Callable[[], float] | None = None,
) -> MaintenanceReport:
    """Scan roots and write the candidate ledger without removing anything."""
    return SoftLockReconciler(roots, record_dir=record_dir, policy=policy, clock=clock).reconcile()


def reclaim_soft_locks(
    record_dir: str | os.PathLike[str],
    *,
    policy: ReconcilePolicy | None = None,
    clock: Callable[[], float] | None = None,
) -> MaintenanceReport:
    """Re-verify and reclaim the pending candidates stored in ``record_dir``."""
    return SoftLockReconciler((), record_dir=record_dir, policy=policy, clock=clock).reclaim()


def reconcile_and_reclaim_soft_locks(
    roots: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    *,
    record_dir: str | os.PathLike[str] | None = None,
    policy: ReconcilePolicy | None = None,
    clock: Callable[[], float] | None = None,
) -> MaintenanceReport:
    """Safe one-entry reconcile-then-reclaim workflow used by the duty machine."""
    return SoftLockReconciler(roots, record_dir=record_dir, policy=policy, clock=clock).run()


def load_candidate_records(record_dir: str | os.PathLike[str]) -> tuple[CandidateRecord, ...]:
    """Read every explicit candidate record from a ledger directory."""
    directory = Path(record_dir) / CANDIDATES_DIR
    if not directory.is_dir():
        return ()
    return tuple(
        CandidateRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
        for path in sorted(directory.glob("*.json"))
    )


def load_latest_maintenance_report(record_dir: str | os.PathLike[str]) -> MaintenanceReport | None:
    """Load the newest report snapshot written by a reconcile or reclaim pass."""
    path = Path(record_dir) / LATEST_REPORT_FILE
    if not path.is_file():
        return None
    return MaintenanceReport.from_dict(json.loads(path.read_text(encoding="utf-8")))


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry: ``python -m filelock._soft._maintenance <root>...``."""
    parser = argparse.ArgumentParser(
        prog="python -m filelock._soft._maintenance",
        description="Reconcile leftover marker soft locks and reclaim verified candidates.",
    )
    parser.add_argument("roots", nargs="+", type=Path, help="lock file or directory containing lock markers")
    parser.add_argument("--record-dir", type=Path, default=None, help="candidate ledger directory")
    parser.add_argument("--grace-period", type=float, default=2.0, help="minimum marker age before reclaim (seconds)")
    parser.add_argument("--age-threshold", type=float, default=None, help="explicit age threshold (seconds)")
    parser.add_argument("--lease-ttl", type=float, default=None, help="override lease duration for expiry checks")
    parser.add_argument("--dry-run", action="store_true", help="validate and ledger candidates without unlinking")
    parser.add_argument("--reconcile-only", action="store_true", help="scan and write candidates, skip reclaim")
    args = parser.parse_args(argv)
    policy = ReconcilePolicy(
        grace_period=args.grace_period,
        age_threshold=args.age_threshold,
        lease_ttl_override=args.lease_ttl,
        dry_run=args.dry_run,
    )
    reconciler = SoftLockReconciler(args.roots, record_dir=args.record_dir, policy=policy)
    report = reconciler.reconcile()
    if not args.reconcile_only:
        report = reconciler.reclaim()
    summary = {
        "record_dir": report.record_dir,
        "phase": report.phase,
        "counts": report.counts,
        "reclaimed": [item.lock_path for item in report.reclaimed],
        "active_locks": [item.lock_path for item in report.active_locks],
        "superseded": [item.lock_path for item in report.superseded],
        "unconfirmed": [item.lock_path for item in report.unconfirmed],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))  # noqa: T201  # the CLI's reported summary
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "CandidateDecision",
    "CandidateRecord",
    "CandidateStatus",
    "Generation",
    "HolderAssessment",
    "HolderState",
    "MaintenanceReport",
    "ReconcilePolicy",
    "SoftLockReconciler",
    "TimelinessAssessment",
    "load_candidate_records",
    "load_latest_maintenance_report",
    "main",
    "reclaim_soft_locks",
    "reconcile_and_reclaim_soft_locks",
    "reconcile_soft_locks",
]
