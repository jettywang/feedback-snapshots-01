"""Offline review support for release metadata and lock files.

This module compares an already-reviewed distribution (its core metadata and,
optionally, a PEP 751 pylock file) against a candidate release.  Everything it
does is based on :mod:`packaging`'s own parsers and validators; no network
access is involved, so it can run fully offline as part of an internal review.

Only fields that participate in a release condition are able to invalidate a
prior approval.  Descriptive fields are still reported when they change, but
they never require re-review.  A field that is missing or that cannot be
interpreted is assigned a :class:`TraceStatus` instead of being guessed at, and
the prior review verdict is always preserved on the report.
"""

from __future__ import annotations

__lazy_modules__ = {
    "pathlib",
    f"{__spec__.parent}.markers",
    f"{__spec__.parent}.metadata",
    f"{__spec__.parent}.pylock",
    f"{__spec__.parent}.requirements",
    f"{__spec__.parent}.specifiers",
    f"{__spec__.parent}.utils",
}

import enum
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .markers import InvalidMarker, Marker
from .metadata import Metadata, parse_email
from .pylock import Pylock, PylockValidationError
from .requirements import InvalidRequirement, Requirement
from .specifiers import InvalidSpecifier, SpecifierSet
from .utils import canonicalize_name
from .version import InvalidVersion, Version

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

if TYPE_CHECKING:
    from .utils import NormalizedName

__all__ = [
    "FieldChange",
    "FieldCategory",
    "ReleaseCheckReport",
    "TargetImpact",
    "TraceStatus",
    "check_release",
    "load_lock",
    "load_metadata",
    "read_lock",
    "read_metadata",
]


class FieldCategory(enum.Enum):
    """How a core metadata field relates to a release condition."""

    #: The field describes the project but cannot change installability or the
    #: legal terms of a release; changes do not invalidate an approval.
    DESCRIPTIVE = "descriptive"
    #: The field is part of a release condition (compatibility or legal
    #: terms); an effective change requires the approval to be re-reviewed.
    RELEASE_CONDITION = "release_condition"
    #: The field is not recognized as core metadata, so its role cannot be
    #: decided and the entry is left for manual tracing.
    UNINTERPRETABLE = "uninterpretable"


class TraceStatus(enum.Enum):
    """Why an entry needs manual tracing instead of an automatic verdict."""

    #: The field is present on one side of the comparison only.
    MISSING_FIELD = "missing_field"
    #: The field value could not be parsed by the relevant packaging parser.
    UNINTERPRETABLE_VALUE = "uninterpretable_value"
    #: The header itself is not a recognized core metadata field.
    UNKNOWN_FIELD = "unknown_field"
    #: A lock entry carries a marker that cannot be reduced to a target.
    UNINTERPRETABLE_TARGET = "uninterpretable_target"
    #: The lock file is not a valid PEP 751 pylock file.
    UNREADABLE_LOCK = "unreadable_lock"


@dataclass(frozen=True, slots=True)
class FieldChange:
    """A single metadata field whose value differs between two releases.

    Only entries whose value actually changed appear here; unchanged fields are
    intentionally omitted from the report.
    """

    field: str
    category: FieldCategory
    old_value: str | None
    new_value: str | None
    requires_rereview: bool
    trace: TraceStatus | None = None


@dataclass(frozen=True, slots=True)
class TargetImpact:
    """A lock target affected by an effective release-condition change."""

    #: Canonical name of the changed package, as recorded in the lock file.
    package: NormalizedName
    #: Marker text selecting the target, or ``None`` for an unconditional entry.
    marker: str | None
    #: The affected lock environments the target belongs to (PEP 751
    #: ``environments``), or an empty sequence when the lock declares none.
    environments: tuple[str, ...]
    trace: TraceStatus | None = None


@dataclass(frozen=True, slots=True)
class ReleaseCheckReport:
    """Result of comparing a reviewed release with a candidate release."""

    package: NormalizedName
    prior_approval: str
    changed_fields: tuple[FieldChange, ...]
    affected_targets: tuple[TargetImpact, ...]
    trace_items: tuple[FieldChange, ...]
    lock_trace: tuple[TraceStatus, ...] = ()

    @property
    def requires_rereview(self) -> bool:
        """Whether at least one effective release-condition change was found."""
        return any(change.requires_rereview for change in self.changed_fields)

    @property
    def rereview_fields(self) -> tuple[str, ...]:
        """Fields carrying an effective change that must be re-reviewed."""
        return tuple(
            change.field
            for change in self.changed_fields
            if change.requires_rereview
        )


# Fields that only describe a release.  Everything else that packaging
# recognizes is treated as part of a release condition.
_DESCRIPTIVE_FIELDS = frozenset(
    {
        "summary",
        "description",
        "description_content_type",
        "keywords",
        "home_page",
        "download_url",
        "project_urls",
        "author",
        "author_email",
        "maintainer",
        "maintainer_email",
        "classifiers",
    }
)

# Fields whose parsed representation must be compared through a dedicated
# parser so that an effective change is detected even if the raw spelling
# differs (e.g. whitespace in a specifier set).
_PARSED_FIELDS = frozenset(
    {
        "requires_python",
        "requires_dist",
        "license_expression",
        "provides_extra",
        "version",
    }
)

# Release-condition fields that identify rather than constrain a release.  A
# change here is recorded but never invalidates an approval on its own; the
# blocking conditions are the compatibility and legal fields below.
_NON_BLOCKING_CONDITION_FIELDS = frozenset({"name", "version", "metadata_version"})


def read_metadata(path: str | Path) -> Metadata:
    """Read and validate distribution metadata from a local file.

    Reading uses the same :class:`~packaging.metadata.Metadata` path as the rest
    of the project and never touches the network.
    """
    data = Path(path).read_bytes()
    return Metadata.from_email(data, validate=True)


def load_metadata(data: bytes | str) -> Metadata:
    """Parse and validate distribution metadata from bytes or text."""
    return Metadata.from_email(data, validate=True)


def read_lock(path: str | Path) -> Pylock:
    """Read and validate a PEP 751 pylock file from a local file."""
    with Path(path).open("rb") as handle:
        data = tomllib.load(handle)
    return Pylock.from_dict(data)


def load_lock(data: bytes | str) -> Pylock:
    """Parse and validate a PEP 751 pylock file from bytes or text."""
    if isinstance(data, str):
        parsed = tomllib.loads(data)
    else:
        parsed = tomllib.loads(data.decode("utf-8"))
    return Pylock.from_dict(parsed)


def _field_category(field: str, known_fields: frozenset[str]) -> FieldCategory:
    if field not in known_fields:
        return FieldCategory.UNINTERPRETABLE
    if field in _DESCRIPTIVE_FIELDS:
        return FieldCategory.DESCRIPTIVE
    return FieldCategory.RELEASE_CONDITION


def _is_blocking(
    field: str, category: FieldCategory, trace: TraceStatus | None
) -> bool:
    """Whether an interpretable change invalidates the prior approval."""
    if trace is not None:
        return False
    if category is not FieldCategory.RELEASE_CONDITION:
        return False
    return field not in _NON_BLOCKING_CONDITION_FIELDS


def _render(value: Any) -> str | None:  # noqa: ANN401
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return "\n".join(str(item) for item in value)
    if isinstance(value, Mapping):
        return "\n".join(f"{key}: {value[key]}" for key in sorted(value))
    return str(value)


def _parsed_value(
    field: str, raw_value: Any
) -> tuple[Any, TraceStatus | None]:
    """Return a canonical comparable value for a parser-backed field."""
    try:
        if field == "requires_python":
            return str(SpecifierSet(str(raw_value))), None
        if field == "version":
            return str(Version(str(raw_value))), None
        if field == "license_expression":
            # Metadata validation already normalized the expression; comparing
            # the raw text is sufficient and avoids reaching into private APIs.
            return str(raw_value), None
        if field == "provides_extra":
            return tuple(
                str(canonicalize_name(str(item))) for item in raw_value
            ), None
        if field == "requires_dist":
            return tuple(
                str(Requirement(str(item))) for item in raw_value
            ), None
    except (
        InvalidRequirement,
        InvalidSpecifier,
        InvalidVersion,
    ):
        return raw_value, TraceStatus.UNINTERPRETABLE_VALUE
    return raw_value, None


def _snapshot(metadata: Metadata) -> dict[str, Any]:
    """Return every field's raw value regardless of validation strategy.

    Eager validation moves each field out of ``_raw`` into the instance
    ``__dict__`` as an enriched object.  Prefer the untouched raw scalar from
    ``_raw`` and only fall back to the cached (possibly enriched) value for
    fields that have already been popped, rendering it back to a string.
    """
    snapshot: dict[str, Any] = dict(metadata._raw)
    for field_name, value in metadata.__dict__.items():
        if field_name == "_raw" or field_name in snapshot:
            continue
        snapshot[field_name] = str(value)
    return snapshot


def _compare_field(
    field: str,
    old_raw: Mapping[str, Any],
    new_raw: Mapping[str, Any],
    known_fields: frozenset[str],
) -> FieldChange | None:
    old_present = field in old_raw
    new_present = field in new_raw
    if old_present != new_present:
        category = _field_category(field, known_fields)
        trace = TraceStatus.MISSING_FIELD
        if category is FieldCategory.UNINTERPRETABLE:
            trace = TraceStatus.UNKNOWN_FIELD
        # A trace entry is handed to a human and never auto-invalidates the
        # prior approval, regardless of the field's category.
        return FieldChange(
            field=field,
            category=category,
            old_value=_render(old_raw.get(field)),
            new_value=_render(new_raw.get(field)),
            requires_rereview=False,
            trace=trace,
        )
    if not old_present:
        return None

    old_value: Any = old_raw[field]
    new_value: Any = new_raw[field]
    trace: TraceStatus | None = None
    if field in _PARSED_FIELDS:
        old_compared, old_trace = _parsed_value(field, old_value)
        new_compared, new_trace = _parsed_value(field, new_value)
        if old_trace is not None or new_trace is not None:
            trace = TraceStatus.UNINTERPRETABLE_VALUE
        old_value, new_value = old_compared, new_compared
    if old_value == new_value:
        return None

    category = _field_category(field, known_fields)
    return FieldChange(
        field=field,
        category=category,
        old_value=_render(old_raw.get(field)),
        new_value=_render(new_raw.get(field)),
        requires_rereview=_is_blocking(field, category, trace),
        trace=trace,
    )


def _simple_marker_terms(marker: Marker) -> tuple[tuple[str, str], ...] | None:
    """Reduce a marker to ``(variable, value)`` equality terms if possible.

    Markers using operators other than equality, boolean operators, or nested
    groups cannot be mapped onto a single target, so they return ``None`` and
    are reported for manual tracing.
    """
    text = str(marker)
    try:
        parsed = Marker(text)
    except InvalidMarker:
        return None
    terms: list[tuple[str, str]] = []
    for clause in parsed._markers:  # noqa: SLF001
        if isinstance(clause, str):
            if clause != "and":
                return None
            continue
        if not isinstance(clause, tuple) or len(clause) != 3:
            return None
        variable, operator, value = clause
        if str(operator) != "==":
            return None
        terms.append((str(variable), str(value).strip('"')))
    return tuple(terms)


def _affected_targets(
    lock: Pylock,
    package: NormalizedName,
) -> tuple[list[TargetImpact], list[TraceStatus]]:
    environments = tuple(str(marker) for marker in lock.environments or ())
    impacts: list[TargetImpact] = []
    traces: list[TraceStatus] = []
    seen: set[tuple[str, str | None]] = set()
    for entry in lock.packages:
        if entry.name != package:
            continue
        marker_text = str(entry.marker) if entry.marker is not None else None
        key = (entry.name, marker_text)
        if key in seen:
            continue
        seen.add(key)
        trace: TraceStatus | None = None
        if entry.marker is not None:
            terms = _simple_marker_terms(entry.marker)
            if terms is None:
                trace = TraceStatus.UNINTERPRETABLE_TARGET
                traces.append(TraceStatus.UNINTERPRETABLE_TARGET)
        impacts.append(
            TargetImpact(
                package=entry.name,
                marker=marker_text,
                environments=environments,
                trace=trace,
            )
        )
    return impacts, traces


def check_release(
    reviewed: Metadata,
    candidate: Metadata,
    *,
    prior_approval: str,
    lock: Pylock | None = None,
    extra_fields: Mapping[str, Sequence[str]] | None = None,
    lock_trace: Sequence[TraceStatus] = (),
) -> ReleaseCheckReport:
    """Compare a reviewed release with a candidate release offline.

    The two :class:`~packaging.metadata.Metadata` objects are read with the
    project's standard parser.  Only fields that changed are reported.  A
    release-condition change flips :attr:`ReleaseCheckReport.requires_rereview`
    on; descriptive changes never do.  Missing or unparseable data produces a
    trace entry while leaving *prior_approval* untouched.

    *extra_fields* carries headers that :func:`~packaging.metadata.parse_email`
    could not map to core metadata; they are reported with
    :attr:`TraceStatus.UNKNOWN_FIELD` so nothing is silently dropped.

    When *lock* is supplied, the lock entries of the changed package are mapped
    to the targets affected by an effective release-condition change.
    """
    # Snapshot before comparison: eager validation pops raw values into an
    # enriched cache, while lazy construction leaves them in ``_raw``.
    old_raw = _snapshot(reviewed)
    new_raw = _snapshot(candidate)
    package = canonicalize_name(str(new_raw.get("name") or old_raw.get("name")))
    known_fields: frozenset[str] = frozenset(Metadata.__annotations__) - {"_raw"}

    all_fields = frozenset(old_raw) | frozenset(new_raw)
    changes: list[FieldChange] = []
    for field_name in sorted(all_fields):
        change = _compare_field(field_name, old_raw, new_raw, known_fields)
        if change is not None:
            changes.append(change)

    for field_name, values in sorted((extra_fields or {}).items()):
        changes.append(
            FieldChange(
                field=field_name,
                category=FieldCategory.UNINTERPRETABLE,
                old_value=_render(list(values)),
                new_value=None,
                requires_rereview=False,
                trace=TraceStatus.UNKNOWN_FIELD,
            )
        )

    trace_items = tuple(change for change in changes if change.trace is not None)

    impacts: list[TargetImpact] = []
    target_traces: list[TraceStatus] = []
    if lock is not None and any(
        change.requires_rereview for change in changes
    ):
        impacts, target_traces = _affected_targets(lock, package)

    return ReleaseCheckReport(
        package=package,
        prior_approval=prior_approval,
        changed_fields=tuple(changes),
        affected_targets=tuple(impacts),
        trace_items=trace_items,
        lock_trace=tuple(lock_trace) + tuple(target_traces),
    )


def check_release_files(
    reviewed_path: str | Path,
    candidate_path: str | Path,
    *,
    prior_approval: str,
    lock_path: str | Path | None = None,
) -> ReleaseCheckReport:
    """Convenience wrapper running :func:`check_release` against local files.

    Metadata is parsed without eager validation so that a candidate with a
    malformed field still yields trace items instead of aborting the whole
    review; fields that are readable keep using the usual packaging parsers.
    """
    reviewed_raw, reviewed_unparsed = parse_email(
        Path(reviewed_path).read_bytes()
    )
    candidate_raw, candidate_unparsed = parse_email(
        Path(candidate_path).read_bytes()
    )
    reviewed = Metadata.from_raw(reviewed_raw, validate=False)
    candidate = Metadata.from_raw(candidate_raw, validate=False)
    extra_fields = {**reviewed_unparsed, **candidate_unparsed}

    lock: Pylock | None = None
    lock_traces: list[TraceStatus] = []
    if lock_path is not None:
        try:
            lock = read_lock(lock_path)
        except (PylockValidationError, tomllib.TOMLDecodeError, OSError):
            lock_traces.append(TraceStatus.UNREADABLE_LOCK)

    return check_release(
        reviewed,
        candidate,
        prior_approval=prior_approval,
        lock=lock,
        extra_fields=extra_fields,
        lock_trace=lock_traces,
    )
