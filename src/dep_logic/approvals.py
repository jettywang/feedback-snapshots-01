"""Revocable version-approval expressions built on ``dep_logic.specifiers``.

A patch-governance tool may grant a temporary exemption over a short version
window (for example a two-segment line such as ``>=1.5,<1.7``) and later
withdraw that exemption early.  The merged range shown in the UI is only a
view; the approval records remain the source of truth:

* Each :class:`Approval` keeps its **original** PEP 440 expression and its own
  prerelease policy, so endpoint inclusivity (``<=`` vs ``<``) is always
  judged with the boundary semantics the approver actually granted.
* :class:`ApprovalRegistry` merges the active approvals with dep-logic's
  logical OR for display and keeps a provenance ledger that maps every merged
  display segment back to the approval records contributing to it, including
  shared boundary versions.
* :meth:`ApprovalRegistry.revoke` marks one record revoked.  Coverage is then
  recomputed from the remaining original expressions.  A version sitting on a
  boundary shared by two approvals stays approved by the surviving one.
  Subtracting the withdrawn range from the merged display string is
  deliberately avoided: that can erase a closed boundary still covered by
  another approval (the adjacent-boundary counterexample).

Prereleases follow an explicit per-approval policy instead of relying on
``packaging``'s ``prereleases=None`` default, whose meaning changed in
packaging 26.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from functools import reduce
from operator import or_
from typing import Iterable, Sequence

from packaging.version import Version

from dep_logic.specifiers import (
    RangeSpecifier,
    UnionSpecifier,
    parse_version_specifier,
)
from dep_logic.specifiers.base import BaseSpecifier, VersionSpecifier
from dep_logic.specifiers.special import EmptySpecifier

UnparsedVersion = "Version | str"


class ApprovalError(ValueError):
    """Base class for approval-registry errors."""


class UnknownApprovalError(ApprovalError):
    """Raised when an operation references an unregistered approval id."""


class AlreadyRevokedError(ApprovalError):
    """Raised when an approval is revoked more than once."""


class PrereleasePolicy(str, enum.Enum):
    """Explicit prerelease selection policy for a single approval.

    ``STABLE_ONLY`` (the default for patch exemptions) rejects prerelease and
    development versions before any range comparison.  ``INCLUDE_IN_RANGE``
    lets prerelease versions be judged by the original expression's boundary
    semantics under PEP 440 ordering.
    """

    STABLE_ONLY = "stable_only"
    INCLUDE_IN_RANGE = "include_in_range"

    @property
    def allows_prereleases(self) -> bool:
        return self is PrereleasePolicy.INCLUDE_IN_RANGE


@dataclass(frozen=True, slots=True)
class Approval:
    """One version approval (exemption) record.

    ``expression`` is the authoritative grant as written by the approver.
    It is parsed through :func:`parse_version_specifier` and never rewritten
    when the display range is merged.
    """

    id: str
    expression: str
    title: str = ""
    owner: str = ""
    prerelease_policy: PrereleasePolicy = PrereleasePolicy.STABLE_ONLY
    granted_at: str | None = None
    note: str = ""


@dataclass(frozen=True, slots=True)
class Revocation:
    """Audit record produced by :meth:`ApprovalRegistry.revoke`."""

    approval_id: str
    reason: str
    revoked_at: str


@dataclass(frozen=True, slots=True)
class Hit:
    """Evaluation of one version against one active approval."""

    approval_id: str
    approved: bool
    prerelease_rejected_by_policy: bool = False


@dataclass(frozen=True, slots=True)
class Verdict:
    """Effective decision for one version across all active approvals."""

    version: str
    approved: bool
    sources: tuple[str, ...]
    hits: tuple[Hit, ...]

    def hit_for(self, approval_id: str) -> Hit | None:
        return next((hit for hit in self.hits if hit.approval_id == approval_id), None)


@dataclass(frozen=True, slots=True)
class BoundaryFact:
    """One endpoint of one approval's original range."""

    approval_id: str
    version: Version
    spelling: str
    position: str  # "lower" | "upper"
    inclusive: bool
    expression: str

    @property
    def operator(self) -> str:
        if self.position == "lower":
            return ">=" if self.inclusive else ">"
        return "<=" if self.inclusive else "<"

    def render(self) -> str:
        return f"{self.operator}{self.spelling}"


@dataclass(frozen=True, slots=True)
class DisplaySegment:
    """One merged display segment and the approval ids that source it."""

    expression: str
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Provenance:
    """Reverse mapping from the merged display range to actual sources."""

    display_expression: str
    segments: tuple[DisplaySegment, ...]
    boundaries: tuple[BoundaryFact, ...]
    shared_boundaries: tuple[tuple[Version, tuple[BoundaryFact, ...]], ...]


def coerce_version(version: Version | str) -> Version:
    return version if isinstance(version, Version) else Version(version)


def is_prerelease_version(version: Version) -> bool:
    return bool(version.is_prerelease or version.is_devrelease)


def evaluate_approval(
    approval: Approval,
    specifier: VersionSpecifier,
    version: Version | str,
) -> Hit:
    """Evaluate one approval against one version with its explicit policy."""

    parsed = coerce_version(version)
    policy_rejects = (
        is_prerelease_version(parsed)
        and not approval.prerelease_policy.allows_prereleases
    )
    if policy_rejects:
        return Hit(approval.id, False, True)
    approved = specifier.contains(
        parsed,
        prereleases=approval.prerelease_policy.allows_prereleases,
    )
    return Hit(approval.id, bool(approved), False)


def atomic_ranges(specifier: BaseSpecifier) -> tuple[RangeSpecifier, ...]:
    """Return the ordered ``RangeSpecifier`` atoms behind a specifier."""

    if isinstance(specifier, RangeSpecifier):
        return (specifier,)
    if isinstance(specifier, UnionSpecifier):
        return tuple(specifier.ranges)
    return ()


def naive_subtract_from_display(
    display: BaseSpecifier, withdrawn: VersionSpecifier
) -> BaseSpecifier:
    """Subtract a withdrawn approval from the merged display view.

    This is the *incorrect* revocation shortcut kept for contrast: because the
    merged string has already lost endpoint provenance, set subtraction can
    remove a boundary version that a surviving approval still covers.  Correct
    revocation re-evaluates the active :class:`Approval` records instead.
    """

    return display & ~withdrawn


class ApprovalRegistry:
    """Registry of version approvals with revocable lifecycle and provenance."""

    def __init__(self, approvals: Iterable[Approval] = ()) -> None:
        self._approvals: dict[str, Approval] = {}
        self._specifiers: dict[str, VersionSpecifier] = {}
        self._revocations: dict[str, Revocation] = {}
        for approval in approvals:
            self.add(approval)

    def add(self, approval: Approval) -> None:
        if approval.id in self._approvals:
            raise ApprovalError(f"Approval id {approval.id!r} is already registered")
        specifier = parse_version_specifier(approval.expression)
        if not isinstance(specifier, VersionSpecifier):
            raise ApprovalError(
                f"Approval {approval.id!r} expression {approval.expression!r} parses "
                f"to {type(specifier).__name__}, which cannot evaluate versions"
            )
        self._approvals[approval.id] = approval
        self._specifiers[approval.id] = specifier

    def revoke(
        self,
        approval_id: str,
        reason: str = "",
        *,
        revoked_at: str = "",
    ) -> Revocation:
        if approval_id not in self._approvals:
            raise UnknownApprovalError(f"Unknown approval id {approval_id!r}")
        if approval_id in self._revocations:
            raise AlreadyRevokedError(f"Approval {approval_id!r} is already revoked")
        revocation = Revocation(approval_id, reason, revoked_at)
        self._revocations[approval_id] = revocation
        return revocation

    def get(self, approval_id: str) -> Approval:
        return self._approvals[approval_id]

    def specifier(self, approval_id: str) -> VersionSpecifier:
        return self._specifiers[approval_id]

    def revocation(self, approval_id: str) -> Revocation | None:
        return self._revocations.get(approval_id)

    def is_revoked(self, approval_id: str) -> bool:
        return approval_id in self._revocations

    @property
    def approvals(self) -> tuple[Approval, ...]:
        return tuple(self._approvals.values())

    @property
    def active_approvals(self) -> tuple[Approval, ...]:
        return tuple(
            approval
            for approval in self._approvals.values()
            if approval.id not in self._revocations
        )

    @property
    def revocations(self) -> tuple[Revocation, ...]:
        return tuple(self._revocations.values())

    def merged_display(self) -> BaseSpecifier:
        """Logical OR of the active original expressions (display view only)."""

        active = self.active_approvals
        if not active:
            return EmptySpecifier()
        return reduce(or_, (self._specifiers[approval.id] for approval in active))

    def display_expression(self) -> str:
        return str(self.merged_display())

    def evaluate(self, version: Version | str) -> Verdict:
        """Evaluate one version against every active approval."""

        hits: list[Hit] = []
        sources: list[str] = []
        for approval in self.active_approvals:
            hit = evaluate_approval(approval, self._specifiers[approval.id], version)
            hits.append(hit)
            if hit.approved:
                sources.append(approval.id)
        return Verdict(
            str(coerce_version(version)),
            bool(sources),
            tuple(sources),
            tuple(hits),
        )

    def check(self, versions: Iterable[Version | str]) -> list[Verdict]:
        """Evaluate a batch of independent sample versions."""

        return [self.evaluate(version) for version in versions]

    def provenance(self) -> Provenance:
        """Map the merged display range back to its actual approval sources."""

        active = self.active_approvals
        merged = self.merged_display()
        merged_atoms = atomic_ranges(merged)

        segments: list[DisplaySegment] = []
        for merged_range in merged_atoms:
            sources = tuple(
                approval.id
                for approval in active
                if any(
                    not isinstance(merged_range & source_range, EmptySpecifier)
                    for source_range in atomic_ranges(self._specifiers[approval.id])
                )
            )
            segments.append(DisplaySegment(str(merged_range), sources))

        boundaries: list[BoundaryFact] = []
        for approval in active:
            for source_range in atomic_ranges(self._specifiers[approval.id]):
                if source_range.min is not None:
                    boundaries.append(
                        BoundaryFact(
                            approval.id,
                            source_range.min,
                            str(source_range.min),
                            "lower",
                            source_range.include_min,
                            approval.expression,
                        )
                    )
                if source_range.max is not None:
                    boundaries.append(
                        BoundaryFact(
                            approval.id,
                            source_range.max,
                            str(source_range.max),
                            "upper",
                            source_range.include_max,
                            approval.expression,
                        )
                    )

        groups: dict[Version, list[BoundaryFact]] = {}
        for fact in boundaries:
            groups.setdefault(fact.version, []).append(fact)
        shared_boundaries = tuple(
            (version, tuple(facts))
            for version, facts in groups.items()
            if len({fact.approval_id for fact in facts}) >= 2
        )
        return Provenance(
            display_expression=str(merged),
            segments=tuple(segments),
            boundaries=tuple(boundaries),
            shared_boundaries=shared_boundaries,
        )

    def revocation_diff(
        self,
        samples: Sequence[tuple[str, str]],
        approval_id: str,
        reason: str,
        *,
        revoked_at: str = "",
    ) -> "RevocationCheck":
        """Check ``samples`` before and after revoking one approval.

        ``samples`` is a sequence of ``(version, role)`` pairs using the same
        independent version list for both passes.  The registry is mutated by
        the revocation and the returned report carries both verdicts.
        """

        before = {version: self.evaluate(version) for version, _role in samples}
        revocation = self.revoke(approval_id, reason, revoked_at=revoked_at)
        after = {version: self.evaluate(version) for version, _role in samples}
        rows = tuple(
            SampleCheck(
                version=version,
                role=role,
                before=before[version],
                after=after[version],
            )
            for version, role in samples
        )
        return RevocationCheck(revocation=revocation, rows=rows)


@dataclass(frozen=True, slots=True)
class SampleCheck:
    """Before/after verdicts for one independent sample version."""

    version: str
    role: str
    before: Verdict
    after: Verdict

    @property
    def decision_changed(self) -> bool:
        return self.before.approved != self.after.approved

    @property
    def lost_approval(self) -> bool:
        return self.before.approved and not self.after.approved

    @property
    def retained(self) -> bool:
        return self.after.approved


@dataclass(frozen=True, slots=True)
class RevocationCheck:
    """Result of a before/after sample check around one revocation."""

    revocation: Revocation
    rows: tuple[SampleCheck, ...]

    @property
    def changed_rows(self) -> tuple[SampleCheck, ...]:
        return tuple(row for row in self.rows if row.decision_changed)

    @property
    def retained_rows(self) -> tuple[SampleCheck, ...]:
        return tuple(row for row in self.rows if row.retained)

    @property
    def unchanged_denied_rows(self) -> tuple[SampleCheck, ...]:
        return tuple(
            row
            for row in self.rows
            if not row.before.approved and not row.after.approved
        )


__all__ = [
    "AlreadyRevokedError",
    "Approval",
    "ApprovalError",
    "ApprovalRegistry",
    "BoundaryFact",
    "DisplaySegment",
    "Hit",
    "PrereleasePolicy",
    "Provenance",
    "Revocation",
    "RevocationCheck",
    "SampleCheck",
    "UnknownApprovalError",
    "Verdict",
    "atomic_ranges",
    "coerce_version",
    "evaluate_approval",
    "is_prerelease_version",
    "naive_subtract_from_display",
]
