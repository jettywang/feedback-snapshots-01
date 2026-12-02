"""One-confirmation configuration migration.

A migration compares an existing :class:`KeyRecord` against a requested target
and classifies the difference into exactly one of:

* ``NO_CHANGE``        - the target describes the same state;
* ``ANNOTATION_ONLY``  - only maintenance metadata changes (safe to apply with
  no approval and without creating a purpose version);
* ``PURPOSE_CHANGE``   - the security purpose or its permissions change, which
  must append a new, separately approved purpose version.

Building the :class:`MigrationPlan` already materializes the record that would
result, so callers can inspect the new purpose version and approval trail.
:func:`confirm_migration` is the single confirmation step that returns that
record, refusing a purpose change that lacks an approver instead of
half-applying it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from securesystemslib.keymanage._models import (
    KeyPolicy,
    KeyRecord,
    PurposeVersion,
    default_permissions_for,
    utc_now_iso,
)
from securesystemslib.keymanage.exceptions import (
    IdentityMismatchError,
    PurposeApprovalError,
)


class ChangeKind(Enum):
    """The category of a migration between two key configurations."""

    NO_CHANGE = "no-change"
    ANNOTATION_ONLY = "annotation-only"
    PURPOSE_CHANGE = "purpose-change"


@dataclass(frozen=True)
class PurposeRequest:
    """A requested security purpose (and optional explicit permissions)."""

    purpose: str
    rationale: str = ""
    approver: str | None = None
    approval_ref: str | None = None
    permissions: frozenset[str] | None = None

    def resolved_permissions(self) -> frozenset[str]:
        if self.permissions is None:
            return default_permissions_for(self.purpose)
        return self.permissions


@dataclass(frozen=True)
class MigrationPlan:
    """The fully determined result of comparing two configurations.

    ``record`` is the record produced by applying the migration, so the plan is
    ready to be confirmed without further computation.
    """

    kind: ChangeKind
    identity: str
    record: KeyRecord
    annotation_changes: dict[str, Any] = field(default_factory=dict)
    previous_purpose: str | None = None
    requested_purpose: str | None = None
    requires_approval: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "identity": self.identity,
            "requires_approval": self.requires_approval,
            "previous_purpose": self.previous_purpose,
            "requested_purpose": self.requested_purpose,
            "annotation_changes": dict(self.annotation_changes),
            "reason": self.reason,
        }


def _annotation_fields(
    maintainer: str | None,
    contact: str | None,
    note: str | None,
) -> dict[str, Any]:
    """Collect only the annotation fields the caller actually supplied."""
    changes: dict[str, Any] = {}
    if maintainer is not None:
        changes["maintainer"] = maintainer
    if contact is not None:
        changes["contact"] = contact
    if note is not None:
        changes["note"] = note
    return changes


def _apply_annotations(policy: KeyPolicy, changes: dict[str, Any]) -> KeyPolicy:
    for name, value in changes.items():
        setattr(policy, name, value)
    if changes:
        policy.annotation_revision += 1
        policy.updated_at = utc_now_iso()
    return policy


def _append_purpose_version(policy: KeyPolicy, request: PurposeRequest) -> KeyPolicy:
    """Append a purpose version, approving it when an approver is supplied.

    The previously effective approved version is linked via
    ``superseded_by`` so the approval trail stays readable. Without an
    approver the version is drafted but left unapproved, so effective
    permissions do not change until a later approval.
    """
    next_number = (
        max((version.version for version in policy.purpose_versions), default=0) + 1
    )

    drafted = PurposeVersion(
        version=next_number,
        purpose=request.purpose,
        permissions=request.resolved_permissions(),
        rationale=request.rationale,
    )
    if request.approver:
        drafted = drafted.approve(request.approver, request.approval_ref)

    updated: list[PurposeVersion] = []
    for version in policy.purpose_versions:
        if version.is_approved and version.superseded_by is None:
            updated.append(version.mark_superseded(next_number))
        else:
            updated.append(version)
    updated.append(drafted)

    policy.purpose_versions = updated
    policy.updated_at = drafted.approved_at or drafted.created_at
    return policy


def build_migration_plan(
    existing: KeyRecord,
    candidate: KeyRecord,
    *,
    purpose_request: PurposeRequest | None = None,
    maintainer: str | None = None,
    contact: str | None = None,
    note: str | None = None,
) -> MigrationPlan:
    """Compare ``existing`` with ``candidate`` and classify the migration.

    ``candidate`` must wrap the same public key material as ``existing``; the
    keyid label may differ because identity is derived from the material. The
    returned plan carries the record produced by applying the requested
    annotations and purpose change to ``candidate``'s policy.
    """
    if not existing.same_material(candidate):
        raise IdentityMismatchError(
            "migration target holds different public key material: "
            f"existing {existing.identity} != target {candidate.identity}"
        )

    annotation_changes = _annotation_fields(maintainer, contact, note)
    current = existing.policy.effective_version()

    wants_purpose_change = purpose_request is not None and (
        existing.is_legacy
        or purpose_request.purpose != current.purpose
        or purpose_request.resolved_permissions() != current.permissions
    )

    # Build on the existing policy history so purpose versions accumulate.
    # The candidate supplies the (possibly relabeled) key material and any
    # verification-irrelevant extensions it carries.
    policy = KeyPolicy.from_dict(existing.policy.to_dict())
    if annotation_changes:
        _apply_annotations(policy, annotation_changes)
    if wants_purpose_change and purpose_request is not None:
        _append_purpose_version(policy, purpose_request)

    resulting = KeyRecord(candidate.key, policy)

    if wants_purpose_change:
        kind = ChangeKind.PURPOSE_CHANGE
        requires_approval = (
            purpose_request is not None and purpose_request.approver is None
        )
        reason = (
            "security purpose/permissions change requires a new approved "
            "purpose version"
        )
    elif annotation_changes:
        kind = ChangeKind.ANNOTATION_ONLY
        requires_approval = False
        reason = "only maintenance annotations change; no approval required"
    else:
        kind = ChangeKind.NO_CHANGE
        requires_approval = False
        reason = "requested configuration already matches the current record"

    return MigrationPlan(
        kind=kind,
        identity=existing.identity,
        record=resulting,
        annotation_changes=annotation_changes,
        previous_purpose=None if existing.is_legacy else current.purpose,
        requested_purpose=purpose_request.purpose
        if purpose_request is not None
        else current.purpose,
        requires_approval=requires_approval,
        reason=reason,
    )


def confirm_migration(plan: MigrationPlan) -> KeyRecord:
    """Apply a reviewed :class:`MigrationPlan` in a single confirmation.

    Raises:
        PurposeApprovalError: a purpose change lacking an approver.
    """
    if plan.kind is ChangeKind.PURPOSE_CHANGE and plan.requires_approval:
        raise PurposeApprovalError(
            "cannot confirm purpose change without an approver: provide "
            "PurposeRequest.approver so the new purpose version is approved"
        )
    return plan.record
