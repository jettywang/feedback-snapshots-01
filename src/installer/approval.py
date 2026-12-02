"""Uniform approval facts for installer deployment destinations.

The installer core (:func:`installer.install`) talks to a deployment backend
through the :class:`~installer.destinations.WheelDestination` protocol:

* ``write_file`` / ``write_script`` return a
  :class:`~installer.records.RecordEntry` for every target the interface
  reports as written;
* ``finalize_installation`` receives the full manifest of
  ``(scheme, RecordEntry)`` pairs that makes up the final ``RECORD``.

A reported ``RecordEntry`` is only a *claim* about a write.  A plan-only
backend can run the same protocol, hash the same streams and return the
exact same entries as a real filesystem backend, while never landing a byte
in storage.  Approval must therefore be based on the targets the interface
actually reported, together with an independent proof that the reported
targets are really where the backend says they are.

This module provides:

* explicit states for the plan, write and final-record stages;
* :class:`ApprovalAuditor` / :class:`AuditedDestination`, which observe an
  existing ``WheelDestination`` without changing the protocol deployers
  implement;
* an optional :class:`LandingInspector` capability, with a
  :class:`FilesystemLandingInspector` reference implementation; backends
  without inspectable storage are reported as ``unknown`` rather than
  approved;
* :class:`PlanDestination`, a local plan-saving backend (one of the two
  destination doubles used by the acceptance comparison);
* :class:`ApprovalReport` / :func:`compare_reports`, which produce the
  approval conclusion and the item-by-item, reviewable evidence.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol, cast, runtime_checkable

from installer._core import install
from installer.destinations import WheelDestination
from installer.records import Hash, RecordEntry
from installer.scripts import Script
from installer.utils import (
    Scheme,
    construct_record_file,
    copyfileobj_with_hashing,
    fix_shebang,
)

if TYPE_CHECKING:
    from installer.scripts import LauncherKind, ScriptSection

__all__ = [
    "ApprovalAuditor",
    "ApprovalComparison",
    "ApprovalDecision",
    "ApprovalReport",
    "ApprovalStatus",
    "AuditedDestination",
    "DecisionStatus",
    "FilesystemLandingInspector",
    "LandingCheck",
    "LandingInspector",
    "LandingState",
    "PlanDestination",
    "PlannedWrite",
    "RecordState",
    "TargetEvidence",
    "TargetRef",
    "WriteState",
    "audit_install",
    "compare_reports",
]


# ---------------------------------------------------------------------------
# State model
# ---------------------------------------------------------------------------


class ApprovalStatus(str, Enum):
    """Per-target approval conclusion."""

    APPROVED = "approved"
    """The interface reported the target and its landing was proven."""

    WITHHELD = "withheld"
    """The interface reported the target, but landing is unproven/unknown."""

    REJECTED = "rejected"
    """The interface reported the target, but storage contradicts the report."""

    NOT_REPORTED = "not_reported"
    """The target was never reported by the destination interface."""


class WriteState(str, Enum):
    """State of the write stage, as reported by ``write_*``."""

    REPORTED = "reported"
    NOT_REPORTED = "not_reported"


class RecordState(str, Enum):
    """State of the final-record stage, as supplied to ``finalize_installation``."""

    RECORDED = "recorded"
    NOT_RECORDED = "not_recorded"


class LandingState(str, Enum):
    """Independent proof of where bytes actually landed."""

    VERIFIED = "verified"
    """Bytes were read back and matched the reported hash/size."""

    MISSING = "missing"
    """The backend storage has no target at the logical location."""

    MISMATCH = "mismatch"
    """The target exists but its contents/size disagree with the report."""

    UNKNOWN = "unknown"
    """The backend has no inspectable landing storage (e.g. a plan store)."""

    NOT_INSPECTED = "not_inspected"
    """No landing inspector was configured for this backend."""


class DecisionStatus(str, Enum):
    """Overall approval conclusion for one backend run."""

    APPROVED = "approved"
    """Every reported target is approved."""

    DENIED = "denied"
    """At least one reported target was contradicted by storage."""

    PENDING = "pending"
    """Evidence is insufficient for full approval (unproven/unknown targets)."""


# ---------------------------------------------------------------------------
# Evidence data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TargetRef:
    """A logical deployment target: a path inside a scheme."""

    scheme: str
    """Scheme name (``purelib``, ``scripts``, ``data``, ...)."""

    path: str
    """Path within the scheme, using POSIX separators."""

    kind: str = "file"
    """One of ``"file"``, ``"script"`` or ``"record"``."""

    @property
    def key(self) -> tuple[str, str]:
        """Stable identity used to correlate stages and backends."""
        return (self.scheme, self.path)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the target reference to a JSON-friendly dictionary."""
        return {"scheme": self.scheme, "path": self.path, "kind": self.kind}


@dataclass(frozen=True)
class LandingCheck:
    """Result of independently checking one target's actual landing."""

    state: LandingState
    detail: str = ""
    observed_size: int | None = None
    observed_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the landing check to a JSON-friendly dictionary."""
        return {
            "state": self.state.value,
            "detail": self.detail,
            "observed_size": self.observed_size,
            "observed_hash": self.observed_hash,
        }


@dataclass
class TargetEvidence:
    """Item-by-item reviewable basis for one target."""

    target: TargetRef
    plan_state: str = "planned"
    """State of the planning stage (``"planned"`` once submitted to protocol)."""

    write_state: WriteState = WriteState.NOT_REPORTED
    reported: RecordEntry | None = None
    """The exact :class:`RecordEntry` returned/reported by the interface."""

    record_state: RecordState = RecordState.NOT_RECORDED
    landing: LandingCheck = field(
        default_factory=lambda: LandingCheck(LandingState.NOT_INSPECTED)
    )
    verdict: ApprovalStatus = ApprovalStatus.NOT_REPORTED
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full item evidence (stages, report, proof, verdict)."""
        return {
            "target": self.target.to_dict(),
            "plan_state": self.plan_state,
            "write_state": self.write_state.value,
            "record_state": self.record_state.value,
            "reported": _record_dict(self.reported),
            "landing": self.landing.to_dict(),
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ApprovalDecision:
    """Aggregated approval conclusion for a backend run."""

    status: DecisionStatus
    total: int
    approved: int
    withheld: int
    rejected: int
    not_reported: int
    reasons: tuple[str, ...] = ()

    @property
    def is_approved(self) -> bool:
        """Whether the run reaches full approval."""
        return self.status is DecisionStatus.APPROVED

    def to_dict(self) -> dict[str, Any]:
        """Serialize the decision and its counters to a dictionary."""
        return {
            "status": self.status.value,
            "total": self.total,
            "approved": self.approved,
            "withheld": self.withheld,
            "rejected": self.rejected,
            "not_reported": self.not_reported,
            "reasons": list(self.reasons),
        }


@dataclass
class ApprovalReport:
    """The audit result for one destination run."""

    backend: str
    """Stable name of the backend (used when comparing reports)."""

    manifest_digest: str
    """SHA-256 of the canonical, interface-reported manifest."""

    items: list[TargetEvidence]
    """One evidence record per reported target, sorted by target."""

    decision: ApprovalDecision
    inspector: str = "none"
    """Name of the landing inspector used (``"none"`` if unavailable)."""

    @property
    def manifest(self) -> tuple[tuple[TargetRef, RecordEntry | None], ...]:
        """The reported manifest as ``(target, reported entry)`` pairs."""
        return tuple((item.target, item.reported) for item in self.items)

    def items_for(self, verdict: ApprovalStatus) -> list[TargetEvidence]:
        """Return the evidence items carrying the given verdict."""
        return [item for item in self.items if item.verdict is verdict]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report, including the manifest and every evidence item."""
        return {
            "backend": self.backend,
            "inspector": self.inspector,
            "manifest_digest": self.manifest_digest,
            "decision": self.decision.to_dict(),
            "manifest": [
                {"target": item.target.to_dict(), "record": _record_dict(item.reported)}
                for item in self.items
            ],
            "items": [item.to_dict() for item in self.items],
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        """Serialize the full reviewable report as JSON."""
        return json.dumps(
            self.to_dict(), indent=indent, ensure_ascii=ensure_ascii, sort_keys=False
        )


@dataclass
class ItemComparison:
    """Per-target comparison across backends."""

    target: TargetRef
    verdicts: dict[str, str]
    landing_states: dict[str, str]
    reported: dict[str, dict[str, Any] | None]

    def to_dict(self) -> dict[str, Any]:
        """Serialize one cross-backend item comparison."""
        return {
            "target": self.target.to_dict(),
            "verdicts": dict(self.verdicts),
            "landing_states": dict(self.landing_states),
            "reported": dict(self.reported),
        }


@dataclass
class ApprovalComparison:
    """Side-by-side comparison of several backend reports."""

    reports: list[ApprovalReport]
    manifest_identical: bool
    manifest_digest: str
    decisions: dict[str, dict[str, Any]]
    items: list[ItemComparison]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the comparison (manifest identity, decisions, item matrix)."""
        return {
            "manifest_identical": self.manifest_identical,
            "manifest_digest": self.manifest_digest,
            "decisions": dict(self.decisions),
            "items": [item.to_dict() for item in self.items],
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        """Serialize the comparison as a JSON string."""
        return json.dumps(
            self.to_dict(), indent=indent, ensure_ascii=ensure_ascii, sort_keys=False
        )

    def render_text(self) -> str:
        """Render a compact, human-readable comparison table."""
        lines = [
            f"Manifest identical: {self.manifest_identical} "
            f"(sha256:{self.manifest_digest[:16]}...)",
            "",
            "Backend decisions:",
        ]
        for backend, decision in self.decisions.items():
            lines.append(
                f"  - {backend:<12} {decision['status']:<8} "
                f"approved={decision['approved']} withheld={decision['withheld']} "
                f"rejected={decision['rejected']} not_reported={decision['not_reported']}"
            )
        lines.extend(["", "Item-by-item evidence:"])
        header = f"  {'target':<48}" + "".join(
            f"{report.backend:>22}" for report in self.reports
        )
        lines.append(header)
        for item in self.items:
            target_label = f"{item.target.scheme}/{item.target.path}"
            if len(target_label) > 46:
                target_label = "..." + target_label[-45:]
            cells = []
            for report in self.reports:
                verdict = item.verdicts.get(report.backend, "missing")
                landing = item.landing_states.get(report.backend, "-")
                cells.append(f"{verdict}/{landing:>11}")
            lines.append(
                f"  {target_label:<48}" + "".join(f"{cell:>22}" for cell in cells)
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Landing inspection
# ---------------------------------------------------------------------------


@runtime_checkable
class LandingInspector(Protocol):
    """Optional capability for a backend to prove where targets landed.

    Deployers keep implementing :class:`~installer.destinations.WheelDestination`
    as usual.  A backend that can inspect its own storage may additionally
    expose ``inspect_landing(scheme, path, record)``; otherwise the auditor
    treats landing facts as unknown (virtual/plan backends are allowed).
    """

    def inspect_landing(
        self, scheme: Scheme, path: str, record: RecordEntry
    ) -> LandingCheck:
        """Check the logical target against the backend's actual storage."""
        ...


class FilesystemLandingInspector:
    """Verify reported entries against files in ``{scheme: root}`` mappings.

    This is the independent read-back check for a real filesystem backend
    (for example :class:`~installer.destinations.SchemeDictionaryDestination`).
    It recomputes size and hash from the bytes actually present at the
    logical location and compares them with the interface-reported
    :class:`RecordEntry`.
    """

    def __init__(
        self,
        scheme_roots: Mapping[str, str | os.PathLike[str]],
        *,
        destdir: str | os.PathLike[str] | None = None,
        hash_algorithm: str = "sha256",
    ) -> None:
        """Map scheme names to filesystem roots, optionally under a destdir."""
        self.scheme_roots = {
            scheme: Path(root) for scheme, root in scheme_roots.items()
        }
        self.destdir = Path(destdir) if destdir is not None else None
        self.hash_algorithm = hash_algorithm

    def _resolve(self, scheme: Scheme, path: str) -> Path:
        # Mirrors SchemeDictionaryDestination._path_with_destdir's traversal
        # guard: the logical path must stay inside its scheme root.
        target_dir = Path(os.path.abspath(self.scheme_roots[scheme]))  # noqa: PTH100
        target = Path(os.path.abspath(target_dir / path))  # noqa: PTH100
        if not target.is_relative_to(target_dir):
            raise ValueError(
                f"Attempting to inspect {path} outside of the {scheme} target directory"
            )
        if self.destdir is not None:
            return self.destdir / target.relative_to(target.anchor)
        return target

    def inspect_landing(
        self, scheme: Scheme, path: str, record: RecordEntry
    ) -> LandingCheck:
        """Read the target back from disk and compare size/hash to ``record``."""
        try:
            target_path = self._resolve(scheme, path)
        except KeyError:
            return LandingCheck(
                LandingState.UNKNOWN,
                f"no scheme root configured for scheme {scheme!r}; storage cannot be read",
            )
        except ValueError as exc:
            return LandingCheck(LandingState.MISMATCH, str(exc))

        if not target_path.is_file():
            return LandingCheck(
                LandingState.MISSING,
                f"no regular file at logical target {target_path}",
            )

        algorithm = (
            record.hash_.name if record.hash_ is not None else self.hash_algorithm
        )
        with target_path.open("rb") as stream:
            observed_hash, observed_size = copyfileobj_with_hashing(
                stream, io.BytesIO(), algorithm
            )

        expected_hash = record.hash_.value if record.hash_ is not None else None
        hash_matches = expected_hash is None or expected_hash == observed_hash
        size_matches = record.size is None or record.size == observed_size

        if hash_matches and size_matches:
            expected = (
                f"{algorithm}={expected_hash}"
                if expected_hash
                else "no content hash reported"
            )
            return LandingCheck(
                LandingState.VERIFIED,
                f"read back {observed_size} bytes at {target_path}; "
                f"observed {algorithm}={observed_hash} matches reported {expected}",
                observed_size=observed_size,
                observed_hash=observed_hash,
            )

        problems: list[str] = []
        if not hash_matches:
            problems.append(
                f"hash mismatch: reported {algorithm}={expected_hash}, "
                f"observed {algorithm}={observed_hash}"
            )
        if not size_matches:
            problems.append(
                f"size mismatch: reported size={record.size}, observed size={observed_size}"
            )
        return LandingCheck(
            LandingState.MISMATCH,
            "; ".join(problems) + f" at {target_path}",
            observed_size=observed_size,
            observed_hash=observed_hash,
        )


class _MethodLandingInspector:
    """Adapt a destination exposing ``inspect_landing`` to the inspector API."""

    def __init__(self, destination: WheelDestination) -> None:
        self._destination = destination

    def inspect_landing(
        self, scheme: Scheme, path: str, record: RecordEntry
    ) -> LandingCheck:
        inspector = cast("LandingInspector", self._destination)
        return inspector.inspect_landing(scheme, path, record)


# ---------------------------------------------------------------------------
# Plan-only destination double
# ---------------------------------------------------------------------------


@dataclass
class PlannedWrite:
    """One target saved into a :class:`PlanDestination` plan."""

    scheme: str
    path: str
    kind: str
    record: RecordEntry
    is_executable: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize one planned write to a JSON-friendly dictionary."""
        return {
            "scheme": self.scheme,
            "path": self.path,
            "kind": self.kind,
            "is_executable": self.is_executable,
            "record": _record_dict(self.record),
        }


class PlanDestination(WheelDestination):
    """Deployment backend that saves the installation as a plan.

    This is the plan-side local double: it implements the same
    :class:`~installer.destinations.WheelDestination` protocol as a real
    writer, computes the same hashes and returns the same
    :class:`RecordEntry` values, but it never creates files.  The plan
    (``planned_writes`` and ``record_csv``) is the only landed artifact;
    whether the logical targets reach real storage is deliberately left
    unverified/unknown until a deployer executes the plan.
    """

    def __init__(
        self,
        *,
        interpreter: str = "python3",
        script_kind: LauncherKind = "posix",
        hash_algorithm: str = "sha256",
    ) -> None:
        """Configure the plan's interpreter, launcher kind and hash algorithm."""
        self.interpreter = interpreter
        self.script_kind = script_kind
        self.hash_algorithm = hash_algorithm
        self.planned_writes: list[PlannedWrite] = []
        self.final_records: list[tuple[Scheme, RecordEntry]] = []
        self.record_file: tuple[Scheme, str] | None = None
        self.record_csv: str = ""

    def _entry_for_stream(self, path: str, stream: BinaryIO) -> RecordEntry:
        hash_value, size = copyfileobj_with_hashing(
            stream, io.BytesIO(), self.hash_algorithm
        )
        return RecordEntry(path, Hash(self.hash_algorithm, hash_value), size)

    @staticmethod
    def _hash_bytes(data: bytes, algorithm: str) -> tuple[str, int]:
        digest = hashlib.new(algorithm, data).digest()
        return (
            base64.urlsafe_b64encode(digest).decode("ascii").rstrip("="),
            len(data),
        )

    def write_file(
        self,
        scheme: Scheme,
        path: str | os.PathLike[str],
        stream: BinaryIO,
        is_executable: bool,
    ) -> RecordEntry:
        """Hash the stream like a writing backend and save a planned file item."""
        path_ = os.fspath(path)
        if scheme == "scripts":
            with fix_shebang(stream, self.interpreter) as prepared_stream:
                record = self._entry_for_stream(path_, prepared_stream)
        else:
            record = self._entry_for_stream(path_, stream)

        self.planned_writes.append(
            PlannedWrite(str(scheme), path_, "file", record, is_executable)
        )
        return record

    def write_script(
        self, name: str, module: str, attr: str, section: ScriptSection
    ) -> RecordEntry:
        """Generate the launcher bytes, hash them and save a planned script item."""
        script = Script(name, module, attr, section)
        script_name, data = script.generate(self.interpreter, self.script_kind)
        hash_value, size = self._hash_bytes(data, self.hash_algorithm)
        record = RecordEntry(script_name, Hash(self.hash_algorithm, hash_value), size)
        self.planned_writes.append(
            PlannedWrite("scripts", script_name, "script", record, True)
        )
        return record

    def finalize_installation(
        self,
        scheme: Scheme,
        record_file_path: str,
        records: Iterable[tuple[Scheme, RecordEntry]],
    ) -> None:
        """Save the final RECORD manifest as CSV text in the plan."""
        record_list = list(records)
        self.record_file = (scheme, record_file_path)
        self.final_records = list(record_list)

        record_stream = construct_record_file(record_list)
        try:
            self.record_csv = record_stream.read().decode("utf-8")
        finally:
            record_stream.close()

    def inspect_landing(
        self, scheme: Scheme, path: str, record: RecordEntry
    ) -> LandingCheck:
        """Report that plan storage holds the plan, not landed bytes."""
        in_plan = any(
            planned.scheme == str(scheme) and planned.path == path
            for planned in self.planned_writes
        )
        if in_plan:
            return LandingCheck(
                LandingState.UNKNOWN,
                "target is recorded in the saved deployment plan with the reported "
                "entry, but this plan-only backend writes no bytes; actual landing "
                "must be proven by the executing deployment backend",
            )
        return LandingCheck(
            LandingState.UNKNOWN,
            "target is not present in the saved plan; landing storage is unknown",
        )

    def plan_to_dict(self) -> dict[str, Any]:
        """Export the saved plan (settings, RECORD CSV and writes) as a dict."""
        return {
            "backend": type(self).__name__,
            "interpreter": self.interpreter,
            "script_kind": self.script_kind,
            "hash_algorithm": self.hash_algorithm,
            "record_file": (
                {"scheme": str(self.record_file[0]), "path": self.record_file[1]}
                if self.record_file is not None
                else None
            ),
            "record_csv": self.record_csv,
            "writes": [write.to_dict() for write in self.planned_writes],
        }


# ---------------------------------------------------------------------------
# Auditor / observing destination
# ---------------------------------------------------------------------------


@dataclass
class _ObservedTarget:
    target: TargetRef
    kind: str = "file"
    write_entry: RecordEntry | None = None
    write_reported: bool = False
    is_executable: bool = False
    finalize_entry: RecordEntry | None = None
    recorded: bool = False


class AuditedDestination(WheelDestination):
    """Decorator that forwards every call and records the reported responses.

    Deployers do not need to change their destination: wrapping any
    :class:`~installer.destinations.WheelDestination` with this class makes
    the exact interface reports available to the auditor.
    """

    def __init__(self, inner: WheelDestination, auditor: ApprovalAuditor) -> None:
        """Wrap ``inner`` and report every call/response to ``auditor``."""
        self._inner = inner
        self._auditor = auditor

    def write_file(
        self,
        scheme: Scheme,
        path: str | os.PathLike[str],
        stream: BinaryIO,
        is_executable: bool,
    ) -> RecordEntry:
        """Delegate the write and record the returned ``RecordEntry``."""
        record = self._inner.write_file(scheme, path, stream, is_executable)
        self._auditor._observe_write(  # noqa: SLF001
            scheme=str(scheme),
            path=os.fspath(path),
            kind="file",
            record=record,
            is_executable=is_executable,
        )
        return record

    def write_script(
        self, name: str, module: str, attr: str, section: ScriptSection
    ) -> RecordEntry:
        """Delegate script generation and record the returned entry."""
        record = self._inner.write_script(name, module, attr, section)
        self._auditor._observe_write(  # noqa: SLF001
            scheme="scripts",
            path=record.path,
            kind="script",
            record=record,
            is_executable=True,
        )
        return record

    def finalize_installation(
        self,
        scheme: Scheme,
        record_file_path: str,
        records: Iterable[tuple[Scheme, RecordEntry]],
    ) -> None:
        """Materialize the manifest, delegate finalization and observe it."""
        record_list = list(records)
        self._inner.finalize_installation(scheme, record_file_path, record_list)
        self._auditor._observe_finalize(  # noqa: SLF001
            root_scheme=str(scheme),
            record_file_path=record_file_path,
            records=record_list,
        )


class ApprovalAuditor:
    """Collect interface reports and build an :class:`ApprovalReport`.

    The audit scope is exactly the target range the destination interface
    actually reported (write return values plus the ``finalize_installation``
    manifest).  Targets that only exist in an imagined plan are never
    approved.  When an inspector is available, each reported target is
    independently checked against the backend's storage.
    """

    def __init__(
        self,
        destination: WheelDestination,
        *,
        inspector: LandingInspector | None = None,
        backend_name: str | None = None,
    ) -> None:
        """Bind a backend and choose its landing inspector (optional)."""
        self._destination = destination
        self.backend_name = backend_name or type(destination).__name__
        if inspector is not None:
            self._inspector: LandingInspector | None = inspector
        elif isinstance(destination, LandingInspector):
            self._inspector = destination
        elif hasattr(destination, "inspect_landing"):
            self._inspector = _MethodLandingInspector(destination)
        else:
            self._inspector = None
        self._observed: dict[tuple[str, str], _ObservedTarget] = {}

    @property
    def destination(self) -> WheelDestination:
        """The observing destination to pass to :func:`installer.install`."""
        return AuditedDestination(self._destination, self)

    @property
    def inspector_name(self) -> str:
        """Name of the active landing inspector, or ``"none"``."""
        return type(self._inspector).__name__ if self._inspector is not None else "none"

    def _observe_write(
        self,
        *,
        scheme: str,
        path: str,
        kind: str,
        record: RecordEntry,
        is_executable: bool,
    ) -> None:
        observed = self._observed.setdefault(
            (scheme, path),
            _ObservedTarget(target=TargetRef(scheme=scheme, path=path, kind=kind)),
        )
        observed.kind = kind
        observed.write_entry = record
        observed.write_reported = True
        observed.is_executable = is_executable

    def _observe_finalize(
        self,
        *,
        root_scheme: str,
        record_file_path: str,
        records: Sequence[tuple[Scheme, RecordEntry]],
    ) -> None:
        for scheme, record in records:
            scheme_name = str(scheme)
            key = (scheme_name, record.path)
            is_record_file = (
                scheme_name == root_scheme and record.path == record_file_path
            )
            observed = self._observed.setdefault(
                key,
                _ObservedTarget(
                    target=TargetRef(
                        scheme=scheme_name,
                        path=record.path,
                        kind="record" if is_record_file else "file",
                    )
                ),
            )
            observed.recorded = True
            observed.finalize_entry = record
            if observed.write_entry is None:
                observed.write_entry = record

    def build_report(self) -> ApprovalReport:
        """Build the approval report from all observations so far."""
        items = [
            self._build_evidence(key, observed)
            for key, observed in sorted(self._observed.items())
        ]
        decision = _build_decision(items)
        digest = _manifest_digest(items)
        return ApprovalReport(
            backend=self.backend_name,
            manifest_digest=digest,
            items=items,
            decision=decision,
            inspector=self.inspector_name,
        )

    def _build_evidence(
        self, key: tuple[str, str], observed: _ObservedTarget
    ) -> TargetEvidence:
        reported = observed.write_entry or observed.finalize_entry
        write_state = (
            WriteState.REPORTED if observed.write_reported else WriteState.NOT_REPORTED
        )
        record_state = (
            RecordState.RECORDED if observed.recorded else RecordState.NOT_RECORDED
        )

        if self._inspector is not None and reported is not None:
            landing = self._inspector.inspect_landing(
                Scheme(observed.target.scheme), observed.target.path, reported
            )
        else:
            landing = LandingCheck(
                LandingState.NOT_INSPECTED,
                "no landing inspector is available for this backend; "
                "the interface report alone cannot prove a write fact",
            )

        verdict, reasons = _decide_item(
            write_state=write_state,
            record_state=record_state,
            landing=landing.state,
        )
        return TargetEvidence(
            target=observed.target,
            plan_state="planned",
            write_state=write_state,
            reported=reported,
            record_state=record_state,
            landing=landing,
            verdict=verdict,
            reasons=reasons,
        )


def audit_install(
    source: Any,
    destination: WheelDestination,
    additional_metadata: dict[str, bytes],
    *,
    inspector: LandingInspector | None = None,
    backend_name: str | None = None,
) -> ApprovalReport:
    """Run :func:`installer.install` through an auditor and return the report.

    This is the one-call entry point for the two-backend comparison::

        disk_report = audit_install(wheel_source, filesystem_dest, metadata,
                                     inspector=FilesystemLandingInspector(scheme_dict),
                                     backend_name="disk")
        plan_report = audit_install(wheel_source, PlanDestination(), metadata,
                                     backend_name="plan")
        comparison = compare_reports([disk_report, plan_report])
    """
    auditor = ApprovalAuditor(
        destination, inspector=inspector, backend_name=backend_name
    )
    install(source, auditor.destination, additional_metadata)
    return auditor.build_report()


def compare_reports(reports: Sequence[ApprovalReport]) -> ApprovalComparison:
    """Compare backend reports: manifest identity and per-target verdicts."""
    report_list = list(reports)
    if not report_list:
        raise ValueError("compare_reports requires at least one ApprovalReport")

    manifest_digest = report_list[0].manifest_digest
    manifest_identical = all(
        report.manifest_digest == manifest_digest for report in report_list[1:]
    )

    targets = sorted(
        {item.target for report in report_list for item in report.items},
        key=lambda target: target.key,
    )

    item_comparisons: list[ItemComparison] = []
    for target in targets:
        verdicts: dict[str, str] = {}
        landing_states: dict[str, str] = {}
        reported_by_backend: dict[str, dict[str, Any] | None] = {}
        for report in report_list:
            evidence = next(
                (item for item in report.items if item.target.key == target.key),
                None,
            )
            name = report.backend
            if evidence is None:
                verdicts[name] = ApprovalStatus.NOT_REPORTED.value
                landing_states[name] = LandingState.NOT_INSPECTED.value
                reported_by_backend[name] = None
            else:
                verdicts[name] = evidence.verdict.value
                landing_states[name] = evidence.landing.state.value
                reported_by_backend[name] = _record_dict(evidence.reported)
        item_comparisons.append(
            ItemComparison(
                target=target,
                verdicts=verdicts,
                landing_states=landing_states,
                reported=reported_by_backend,
            )
        )

    return ApprovalComparison(
        reports=report_list,
        manifest_identical=manifest_identical,
        manifest_digest=manifest_digest,
        decisions={report.backend: report.decision.to_dict() for report in report_list},
        items=item_comparisons,
    )


# ---------------------------------------------------------------------------
# Decision rules and serialization helpers
# ---------------------------------------------------------------------------


def _decide_item(
    *,
    write_state: WriteState,
    record_state: RecordState,
    landing: LandingState,
) -> tuple[ApprovalStatus, list[str]]:
    reported_by_interface = (
        write_state is WriteState.REPORTED or record_state is RecordState.RECORDED
    )
    if not reported_by_interface:
        return ApprovalStatus.NOT_REPORTED, [
            "target is absent from every interface report; it cannot be approved"
        ]

    if landing is LandingState.VERIFIED:
        return ApprovalStatus.APPROVED, [
            "destination interface reported the target with a RecordEntry; "
            "independent read-back matched size and hash at the logical location"
        ]
    if landing is LandingState.MISMATCH:
        return ApprovalStatus.REJECTED, [
            "destination interface reported the target, but bytes at the logical "
            "location do not match the reported RecordEntry"
        ]
    if landing is LandingState.MISSING:
        return ApprovalStatus.REJECTED, [
            "destination interface reported a write for the target, but the backend "
            "storage has no file at the logical location"
        ]
    if landing is LandingState.UNKNOWN:
        return ApprovalStatus.WITHHELD, [
            "destination interface reported the same RecordEntry, but the backend "
            "does not expose provable landing storage (plan-only/virtual); the "
            "write fact is not proven"
        ]
    return ApprovalStatus.WITHHELD, [
        "destination interface reported the target, but no independent landing "
        "check was performed; the write fact is not proven"
    ]


def _build_decision(items: Sequence[TargetEvidence]) -> ApprovalDecision:
    counts = {status: 0 for status in ApprovalStatus}
    for item in items:
        counts[item.verdict] += 1

    if counts[ApprovalStatus.REJECTED]:
        status = DecisionStatus.DENIED
        reasons = ("at least one reported target was missing or mismatched in storage",)
    elif counts[ApprovalStatus.WITHHELD] or counts[ApprovalStatus.NOT_REPORTED]:
        status = DecisionStatus.PENDING
        reasons = (
            "not every reported target has a verified landing proof; "
            "approval is withheld pending execution or inspection",
        )
    else:
        status = DecisionStatus.APPROVED
        reasons = ("every interface-reported target was verified in backend storage",)

    return ApprovalDecision(
        status=status,
        total=len(items),
        approved=counts[ApprovalStatus.APPROVED],
        withheld=counts[ApprovalStatus.WITHHELD],
        rejected=counts[ApprovalStatus.REJECTED],
        not_reported=counts[ApprovalStatus.NOT_REPORTED],
        reasons=reasons,
    )


def _record_dict(record: RecordEntry | None) -> dict[str, Any] | None:
    if record is None:
        return None
    return {
        "path": record.path,
        "hash": str(record.hash_) if record.hash_ is not None else None,
        "size": record.size,
    }


def _manifest_digest(items: Sequence[TargetEvidence]) -> str:
    rows = [
        [
            item.target.scheme,
            item.target.path,
            item.target.kind,
            _record_dict(item.reported),
        ]
        for item in items
    ]
    canonical = json.dumps(
        rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
