# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.
"""Read-only comparison of two PEP 735 dependency group declarations.

The resolution performed by :mod:`packaging.dependency_groups` produces the
sequence of requirements handed to later installation steps.  This module never
re-runs or mutates that resolution; it independently expands *two* versions of
the same ``[dependency-groups]`` table, evaluates markers against per-job
environments, and reports where the resulting requirement sequences actually
diverge.

Three successful outcomes are distinguished for every queried job:

* the effective requirement sequence changed (order, duplicates, constraints);
* only the spelling changed (whitespace, quotes, equivalent specifier forms),
  while every effective requirement is identical;
* the sequence is unchanged, including items a marker caused this job not to
  adopt.

A fourth status, ``error``, covers jobs whose groups cannot be expanded or
whose markers cannot be evaluated in the supplied environment.

Each surviving entry keeps its full include path, so requirements reached
through two different include chains, or declared twice by two groups, remain
distinct and attributable.  A job whose groups are missing or cyclic records a
job-level error without affecting the results of the other jobs.
"""

from __future__ import annotations

__lazy_modules__ = {
    "difflib",
    f"{__spec__.parent}.dependency_groups",
    f"{__spec__.parent}.errors",
    f"{__spec__.parent}.markers",
    f"{__spec__.parent}.requirements",
}

import difflib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, cast

from .dependency_groups import (
    CyclicDependencyGroup,
    DependencyGroupInclude,
    DependencyGroupResolver,
    _normalize_name,
)
from .errors import ExceptionGroup
from .markers import (
    UndefinedComparison,
    UndefinedEnvironmentName,
    default_environment,
)
from .requirements import Requirement

__all__ = [
    "DependencyGroupDiff",
    "EntryDelta",
    "JobDiffResult",
    "JobError",
    "JobResolution",
    "JobSpec",
    "ResolvedEntry",
    "SourceFrame",
    "diff_dependency_groups",
    "render_report",
    "resolve_job",
    "result_to_dict",
]


def __dir__() -> list[str]:
    return __all__


GroupsTable = Mapping[str, Sequence[str | Mapping[str, str]]]


# ----------------
# Provenance model
# ----------------


@dataclass(frozen=True)
class SourceFrame:
    """One frame of the include path a requirement was reached through.

    :param group: Normalized name of the group containing the item.
    :param index: Position of the item within that group's declaration.
    :param include_group: Normalized name of the included group, when this
        frame is an ``include-group`` directive; ``None`` for a requirement.
    """

    group: str
    index: int
    include_group: str | None = None

    def describe(self) -> str:
        if self.include_group is None:
            return f"{self.group}[{self.index}]"
        return f"{self.group}[{self.index}] -> {self.include_group}"


@dataclass(frozen=True)
class ResolvedEntry:
    """One occurrence of a requirement in an expanded sequence.

    Two occurrences of the same requirement reached through different include
    paths are separate entries, which is how duplicates retain their sources.

    :param requirement: The parsed requirement, marker attached.
    :param raw: The original requirement string from the group declaration.
    :param source_path: Include path, outermost group first.
    :param adopted: Whether the requirement's marker accepted this job's
        environment.
    """

    requirement: Requirement
    raw: str
    source_path: tuple[SourceFrame, ...]
    adopted: bool

    @property
    def source(self) -> str:
        return " > ".join(frame.describe() for frame in self.source_path)


# ----------------
# Resolution output
# ----------------


@dataclass(frozen=True)
class JobResolution:
    """The expansion of one version of the groups for one job.

    :param name: The job's name.
    :param root_groups: Normalized names of the requested root groups, in
        request order.
    :param environment: Marker environment overrides used for this job.
    :param entries: Every requirement occurrence in expansion order, including
        entries whose marker was not adopted.
    :param skipped: Entries whose marker evaluated to ``False``.
    """

    name: str
    root_groups: tuple[str, ...]
    environment: dict[str, str]
    entries: tuple[ResolvedEntry, ...]
    skipped: tuple[ResolvedEntry, ...]

    @property
    def effective(self) -> tuple[ResolvedEntry, ...]:
        """The entries adopted by this job's marker environment, in order."""
        return tuple(entry for entry in self.entries if entry.adopted)


@dataclass(frozen=True)
class JobError:
    """A failure that prevented a job from producing a requirement sequence.

    :param kind: One of ``"missing-group"``, ``"cyclic-group"``,
        ``"invalid-groups"``, or ``"marker-environment"``.
    :param message: The underlying exception's message.
    :param exception_type: Qualified class name of the underlying exception.
    """

    kind: str
    message: str
    exception_type: str


# ----------------
# Diff model
# ----------------


@dataclass(frozen=True)
class EntryDelta:
    """One aligned change between two effective sequences.

    :param kind: One of ``"equal"``, ``"replaced"``, ``"added"``, or
        ``"removed"``.
    :param old_entry: The entry on the candidate side of the comparison, or
        ``None`` for an addition.
    :param new_entry: The entry on the current side of the comparison, or
        ``None`` for a removal.
    """

    kind: str
    old_entry: ResolvedEntry | None
    new_entry: ResolvedEntry | None


@dataclass(frozen=True)
class JobDiffResult:
    """The comparison outcome for a single job.

    :param name: The job's name.
    :param status: One of ``"unchanged"``, ``"spelling-only"``,
        ``"sequence-changed"``, or ``"error"``.
    :param old: The candidate-side resolution, or ``None`` on error.
    :param new: The current-side resolution, or ``None`` on error.
    :param deltas: Aligned changes between the two effective sequences.
    :param skipped_delta: Change classification restricted to entries whose
        markers were not adopted; ``None`` when either side errored.
    :param errors: Job-level errors; empty for a successful resolution.
    """

    name: str
    status: str
    old: JobResolution | None
    new: JobResolution | None
    deltas: tuple[EntryDelta, ...]
    skipped_delta: str | None
    errors: tuple[JobError, ...] = field(default_factory=tuple)

    @property
    def has_sequence_change(self) -> bool:
        return self.status == "sequence-changed"

    @property
    def has_error(self) -> bool:
        return self.status == "error"


@dataclass(frozen=True)
class JobSpec:
    """A pipeline job: the root groups it installs and its marker environment.

    :param name: The job's name.
    :param root_groups: Names of the groups requested by the job.
    :param environment: Marker environment overrides, such as
        ``{"python_version": "3.11"}``; missing keys fall back to the current
        process environment.
    """

    name: str
    root_groups: tuple[str, ...]
    environment: dict[str, str]

    @classmethod
    def from_mapping(cls, name: str, data: Mapping[str, Any]) -> JobSpec:
        root_groups = data.get("root_groups", data.get("root-groups", ()))
        environment = data.get("environment", {})
        return cls(
            name=name,
            root_groups=tuple(root_groups),
            environment=dict(environment),
        )


# -------------------------
# Single-version resolution
# -------------------------


def resolve_job(groups: GroupsTable, job: JobSpec) -> JobResolution:
    """Expand a version of the groups for a job, without comparing versions.

    :param groups: The parsed ``[dependency-groups]`` table.
    :param job: The job's root groups and marker environment.
    :raises ExceptionGroup: If the table contains missing or cyclic groups, or
        otherwise invalid group data.
    :raises UndefinedComparison: If a marker cannot be compared in the job's
        environment.
    :raises UndefinedEnvironmentName: If a marker references an environment key
        the job does not provide.
    """
    resolver = DependencyGroupResolver(groups)
    root_groups = tuple(_normalize_name(group) for group in job.root_groups)
    # Validate every reachable group once per job so the error matches the
    # expansion the pipeline itself would perform for these roots.
    for root in root_groups:
        resolver.resolve(root)

    entries: list[ResolvedEntry] = []
    for root in root_groups:
        entries.extend(_walk(resolver, root, ()))

    environment = cast("dict[str, str]", default_environment() | dict(job.environment))
    if (
        "python_version" in job.environment
        and "python_full_version" not in job.environment
    ):
        environment["python_full_version"] = f"{job.environment['python_version']}.0"
    evaluated: list[ResolvedEntry] = []
    for entry in entries:
        marker = entry.requirement.marker
        if marker is None:
            adopted = True
        else:
            adopted = marker.evaluate(environment, context="requirement")
        evaluated.append(replace(entry, adopted=adopted))

    skipped = tuple(entry for entry in evaluated if not entry.adopted)
    return JobResolution(
        name=job.name,
        root_groups=root_groups,
        environment=dict(environment),
        entries=tuple(evaluated),
        skipped=skipped,
    )


def _walk(
    resolver: DependencyGroupResolver,
    group: str,
    path: tuple[SourceFrame, ...],
) -> list[ResolvedEntry]:
    """Expand one group, attaching an include path to every requirement."""
    literal_items = resolver.dependency_groups[group]
    entries: list[ResolvedEntry] = []
    for index, item in enumerate(resolver.lookup(group)):
        if isinstance(item, Requirement):
            literal = literal_items[index]
            raw = literal if isinstance(literal, str) else str(item)
            entries.append(
                ResolvedEntry(
                    requirement=item,
                    raw=raw,
                    source_path=(
                        *path,
                        SourceFrame(group=group, index=index),
                    ),
                    adopted=False,
                )
            )
        else:
            assert isinstance(item, DependencyGroupInclude)
            include_group = _normalize_name(item.include_group)
            entries.extend(
                _walk(
                    resolver,
                    include_group,
                    (
                        *path,
                        SourceFrame(
                            group=group,
                            index=index,
                            include_group=include_group,
                        ),
                    ),
                )
            )
    return entries


# ----------------
# Error classification
# ----------------


def _classify(exc: BaseException) -> JobError:
    exception_type = f"{type(exc).__module__}.{type(exc).__name__}"
    if isinstance(exc, LookupError):
        kind = "missing-group"
    elif isinstance(exc, CyclicDependencyGroup):
        kind = "cyclic-group"
    else:
        kind = "invalid-groups"
    return JobError(kind=kind, message=str(exc), exception_type=exception_type)


def _flatten(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, ExceptionGroup):
        flattened: list[BaseException] = []
        for inner in exc.exceptions:
            flattened.extend(_flatten(inner))
        return flattened
    return [exc]


def _safe_resolve(
    groups: GroupsTable, job: JobSpec
) -> tuple[JobResolution | None, tuple[JobError, ...]]:
    try:
        return resolve_job(groups, job), ()
    except ExceptionGroup as exc:
        return None, tuple(_classify(inner) for inner in _flatten(exc))
    except (UndefinedComparison, UndefinedEnvironmentName) as exc:
        error = JobError(
            kind="marker-environment",
            message=str(exc),
            exception_type=f"{type(exc).__module__}.{type(exc).__name__}",
        )
        return None, (error,)


# ----------------
# Sequence comparison
# ----------------


def _identity(entry: ResolvedEntry) -> Requirement:
    return entry.requirement


def _classify_skips(old: JobResolution | None, new: JobResolution | None) -> str | None:
    if old is None or new is None:
        return None
    old_skips = tuple(entry.requirement for entry in old.skipped)
    new_skips = tuple(entry.requirement for entry in new.skipped)
    if old_skips == new_skips:
        return "unchanged"
    if tuple(str(item) for item in old_skips) == tuple(str(item) for item in new_skips):
        return "spelling-only"
    return "sequence-changed"


def _diff_sequences(
    old: tuple[ResolvedEntry, ...], new: tuple[ResolvedEntry, ...]
) -> tuple[EntryDelta, ...]:
    matcher = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    deltas: list[EntryDelta] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for left, right in zip(old[i1:i2], new[j1:j2]):
                deltas.append(EntryDelta("equal", left, right))
        elif tag == "replace":
            length = max(i2 - i1, j2 - j1)
            for offset in range(length):
                replaced_left: ResolvedEntry | None = (
                    old[i1 + offset] if offset < i2 - i1 else None
                )
                replaced_right: ResolvedEntry | None = (
                    new[j1 + offset] if offset < j2 - j1 else None
                )
                if replaced_left is None:
                    kind = "added"
                elif replaced_right is None:
                    kind = "removed"
                else:
                    kind = "replaced"
                deltas.append(EntryDelta(kind, replaced_left, replaced_right))
        elif tag == "insert":
            for right in new[j1:j2]:
                deltas.append(EntryDelta("added", None, right))
        else:  # delete
            for left in old[i1:i2]:
                deltas.append(EntryDelta("removed", left, None))
    return tuple(deltas)


def _compare_job(
    old_groups: GroupsTable, new_groups: GroupsTable, job: JobSpec
) -> JobDiffResult:
    old, old_errors = _safe_resolve(old_groups, job)
    new, new_errors = _safe_resolve(new_groups, job)
    errors = old_errors + new_errors

    if errors:
        return JobDiffResult(
            name=job.name,
            status="error",
            old=old,
            new=new,
            deltas=(),
            skipped_delta=None,
            errors=errors,
        )

    assert old is not None and new is not None
    old_effective = old.effective
    new_effective = new.effective
    deltas = _diff_sequences(old_effective, new_effective)

    old_identity = tuple(_identity(entry) for entry in old_effective)
    new_identity = tuple(_identity(entry) for entry in new_effective)
    old_raw = tuple(entry.raw for entry in old_effective)
    new_raw = tuple(entry.raw for entry in new_effective)

    if old_identity == new_identity:
        status = "spelling-only" if old_raw != new_raw else "unchanged"
    else:
        status = "sequence-changed"

    return JobDiffResult(
        name=job.name,
        status=status,
        old=old,
        new=new,
        deltas=deltas,
        skipped_delta=_classify_skips(old, new),
        errors=(),
    )


# ----------------
# Public entry point
# ----------------


def diff_dependency_groups(
    old_groups: GroupsTable,
    new_groups: GroupsTable,
    jobs: Sequence[JobSpec],
) -> tuple[JobDiffResult, ...]:
    """Compare two versions of a dependency groups table per job.

    Results are returned sorted by job name and are independent of the order
    in which jobs are queried: every job is resolved from scratch.

    :param old_groups: The candidate version of the ``[dependency-groups]``
        table.
    :param new_groups: The current, deployed version of the table.
    :param jobs: The pipeline jobs to evaluate, each with its root groups and
        marker environment.
    """
    results = [_compare_job(old_groups, new_groups, job) for job in jobs]
    results.sort(key=lambda result: result.name)
    return tuple(results)


class DependencyGroupDiff:
    """Reusable, read-only comparison of two dependency group declarations.

    The object holds no resolution state from the deployment pipeline; each
    query builds fresh resolvers for both table versions.

    :param old_groups: The candidate version of the ``[dependency-groups]``
        table.
    :param new_groups: The current, deployed version of the table.
    """

    def __init__(self, old_groups: GroupsTable, new_groups: GroupsTable) -> None:
        self.old_groups = dict(old_groups)
        self.new_groups = dict(new_groups)

    def diff(self, jobs: Sequence[JobSpec]) -> tuple[JobDiffResult, ...]:
        """Return :func:`diff_dependency_groups` results for ``jobs``."""
        return diff_dependency_groups(self.old_groups, self.new_groups, jobs)

    def diff_one(self, job: JobSpec) -> JobDiffResult:
        """Return the comparison result for a single job."""
        return _compare_job(self.old_groups, self.new_groups, job)


# -----------------
# Report generation
# -----------------

_STATUS_LABELS = {
    "unchanged": "unchanged",
    "spelling-only": "spelling-only change",
    "sequence-changed": "SEQUENCE CHANGED",
    "error": "ERROR",
}

_DELTA_LABELS = {
    "equal": "  =",
    "replaced": "  ~",
    "added": "  +",
    "removed": "  -",
}


def _entry_to_dict(entry: ResolvedEntry) -> dict[str, Any]:
    return {
        "requirement": str(entry.requirement),
        "raw": entry.raw,
        "adopted": entry.adopted,
        "source": entry.source,
        "source_path": [
            {
                "group": frame.group,
                "index": frame.index,
                "include_group": frame.include_group,
            }
            for frame in entry.source_path
        ],
    }


def result_to_dict(results: Sequence[JobDiffResult]) -> dict[str, Any]:
    """Serialize diff results to JSON-compatible data.

    The output contains the job status, every error, and the aligned deltas
    with full provenance so an external approval system can consume it without
    importing this module.
    """
    payload: dict[str, Any] = {"jobs": {}}
    for result in results:
        job_payload: dict[str, Any] = {
            "status": result.status,
            "errors": [_error_to_dict(error) for error in result.errors],
            "skipped": result.skipped_delta,
            "deltas": [],
            "effective": {},
        }
        if result.old is not None:
            job_payload["effective"]["old"] = [
                _entry_to_dict(entry) for entry in result.old.effective
            ]
        if result.new is not None:
            job_payload["effective"]["new"] = [
                _entry_to_dict(entry) for entry in result.new.effective
            ]
        for delta in result.deltas:
            job_payload["deltas"].append(
                {
                    "kind": delta.kind,
                    "old": _entry_to_dict(delta.old_entry)
                    if delta.old_entry is not None
                    else None,
                    "new": _entry_to_dict(delta.new_entry)
                    if delta.new_entry is not None
                    else None,
                }
            )
        payload["jobs"][result.name] = job_payload
    return payload


def _format_entry(entry: ResolvedEntry | None) -> str:
    if entry is None:
        return ""
    return f"{entry.raw}  [{entry.source}]"


def render_report(results: Sequence[JobDiffResult]) -> str:
    """Render a human-readable report for an approver, one section per job."""
    lines: list[str] = []
    for result in results:
        lines.append(f"job {result.name}: {_STATUS_LABELS[result.status]}")
        for error in result.errors:
            lines.append(f"  error ({error.kind}): {error.message}")
        if result.skipped_delta is not None:
            lines.append(f"  marker-skipped entries: {result.skipped_delta}")
        for delta in result.deltas:
            label = _DELTA_LABELS[delta.kind]
            if delta.kind == "equal":
                lines.append(f"{label} {_format_entry(delta.new_entry)}")
            else:
                if delta.old_entry is not None:
                    lines.append(f"{label} old: {_format_entry(delta.old_entry)}")
                if delta.new_entry is not None:
                    lines.append(f"{label} new: {_format_entry(delta.new_entry)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _error_to_dict(error: JobError) -> dict[str, str]:
    return {
        "kind": error.kind,
        "message": error.message,
        "exception_type": error.exception_type,
    }
