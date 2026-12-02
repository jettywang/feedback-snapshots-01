"""Domain models for key purpose, permissions and maintenance metadata.

The :mod:`securesystemslib.signer` layer answers "is this signature valid for
this key material?". The models here answer a separate question on top of the
same key: "what is this key allowed to be used for, and who approved that?".

Purpose changes are append-only and versioned. Annotation-only changes
(maintainer, contact, free-form note) never create a new purpose version and
never require an approval.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from securesystemslib.signer import Key, SSlibKey
from securesystemslib.signer._utils import compute_default_keyid

from securesystemslib.keymanage.exceptions import KeyPolicyError

# Name under which the policy is carried inside a key's "unrecognized fields".
# The signer layer treats this as opaque metadata, so it round-trips through
# Key.to_dict/from_dict without affecting signature verification.
POLICY_FIELD = "x-key-policy"

# Fine-grained permissions that can be attached to a purpose version.
PERM_SIGN = "sign"
PERM_ROTATE = "rotate"
PERM_VERIFY = "verify"
ALL_PERMISSIONS = frozenset({PERM_SIGN, PERM_ROTATE, PERM_VERIFY})

# Standard security purposes. Callers may use custom purpose strings; the
# mapping below only provides default permissions for the well-known ones.
PURPOSE_ROOT_SIGNING = "root-signing"
PURPOSE_TARGETS_SIGNING = "targets-signing"
PURPOSE_VERIFICATION_ONLY = "verification-only"
PURPOSE_DECOMMISSIONED = "decommissioned"
PURPOSE_LEGACY = "legacy-unrestricted"

_DEFAULT_PERMISSIONS: dict[str, frozenset[str]] = {
    PURPOSE_ROOT_SIGNING: ALL_PERMISSIONS,
    PURPOSE_TARGETS_SIGNING: frozenset({PERM_SIGN, PERM_VERIFY}),
    PURPOSE_VERIFICATION_ONLY: frozenset({PERM_VERIFY}),
    PURPOSE_DECOMMISSIONED: frozenset({PERM_VERIFY}),
    PURPOSE_LEGACY: ALL_PERMISSIONS,
}


def utc_now_iso() -> str:
    """Return the current time as a timezone-aware UTC ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def default_permissions_for(purpose: str) -> frozenset[str]:
    """Return the default permission set for a well-known purpose.

    Unknown purposes default to verification-only so that a typo cannot silently
    grant signing authority.
    """
    return _DEFAULT_PERMISSIONS.get(purpose, frozenset({PERM_VERIFY}))


def key_identity(keytype: str, scheme: str, keyval: dict[str, Any]) -> str:
    """Identify a key purely from its actual public material.

    The returned identity is recomputed from ``keytype``/``scheme``/``keyval``
    and deliberately ignores the stored ``keyid`` label, which is not verified
    to be derived from the material. Two records carrying the same public key
    therefore resolve to the same identity even if their keyid labels differ.
    """
    return compute_default_keyid(keytype, scheme, keyval)


@dataclass(frozen=True)
class PurposeVersion:
    """One immutable point in the approval-tracked history of a key's purpose.

    A version only becomes *effective* once it is approved (``approved_by`` and
    ``approved_at`` are set). Drafted but unapproved versions are kept for the
    audit trail but do not change effective permissions.
    """

    version: int
    purpose: str
    permissions: frozenset[str]
    rationale: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    approved_by: str | None = None
    approved_at: str | None = None
    approval_ref: str | None = None
    superseded_by: int | None = None

    @property
    def is_approved(self) -> bool:
        return self.approved_by is not None and self.approved_at is not None

    def approve(
        self, approver: str, approval_ref: str | None = None
    ) -> "PurposeVersion":
        """Return an approved copy of this version."""
        if not approver:
            raise KeyPolicyError("an approver is required to approve a purpose")
        return PurposeVersion(
            version=self.version,
            purpose=self.purpose,
            permissions=self.permissions,
            rationale=self.rationale,
            created_at=self.created_at,
            approved_by=approver,
            approved_at=utc_now_iso(),
            approval_ref=approval_ref,
            superseded_by=self.superseded_by,
        )

    def mark_superseded(self, new_version: int) -> "PurposeVersion":
        """Return a copy linked to the version that replaced it."""
        return PurposeVersion(
            version=self.version,
            purpose=self.purpose,
            permissions=self.permissions,
            rationale=self.rationale,
            created_at=self.created_at,
            approved_by=self.approved_by,
            approved_at=self.approved_at,
            approval_ref=self.approval_ref,
            superseded_by=new_version,
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": self.version,
            "purpose": self.purpose,
            "permissions": sorted(self.permissions),
            "rationale": self.rationale,
            "created_at": self.created_at,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "approval_ref": self.approval_ref,
            "superseded_by": self.superseded_by,
        }
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PurposeVersion":
        try:
            return cls(
                version=int(data["version"]),
                purpose=str(data["purpose"]),
                permissions=frozenset(data["permissions"]),
                rationale=str(data.get("rationale", "")),
                created_at=str(data["created_at"]),
                approved_by=data.get("approved_by"),
                approved_at=data.get("approved_at"),
                approval_ref=data.get("approval_ref"),
                superseded_by=data.get("superseded_by"),
            )
        except KeyError as error:
            raise KeyPolicyError(f"purpose version missing field: {error}") from error


@dataclass
class KeyPolicy:
    """Maintenance metadata plus the append-only purpose history for one key.

    Annotation fields (``maintainer``, ``contact``, ``note``) may change freely
    and bump ``annotation_revision``. Purpose changes instead append a new
    :class:`PurposeVersion` and never mutate an existing one.
    """

    purpose_versions: list[PurposeVersion] = field(default_factory=list)
    maintainer: str | None = None
    contact: str | None = None
    note: str | None = None
    annotation_revision: int = 0
    updated_at: str = field(default_factory=utc_now_iso)

    @property
    def is_legacy(self) -> bool:
        """True when no purpose history exists (old base-fields-only record)."""
        return not self.purpose_versions

    def legacy_baseline(self) -> PurposeVersion:
        """Synthesize the unrestricted baseline implied by a legacy record.

        The baseline is never persisted: migrating the record is what writes a
        real, approval-tracked version.
        """
        return PurposeVersion(
            version=0,
            purpose=PURPOSE_LEGACY,
            permissions=ALL_PERMISSIONS,
            rationale="synthesized from legacy record without purpose policy",
            created_at=self.updated_at,
            approved_by="legacy",
            approved_at=self.updated_at,
        )

    def current_version(self) -> PurposeVersion | None:
        """Return the latest drafted version, approved or not."""
        if not self.purpose_versions:
            return None
        return max(self.purpose_versions, key=lambda version: version.version)

    def effective_version(self, at: datetime | None = None) -> PurposeVersion:
        """Return the permission set that applies at ``at`` (default: now).

        Only approved versions are considered, and the most recently approved
        version whose ``approved_at`` is not later than ``at`` wins. Legacy
        records fall back to the unrestricted baseline.
        """
        if not self.purpose_versions:
            return self.legacy_baseline()

        point = at or datetime.now(timezone.utc)
        approved = [
            version
            for version in self.purpose_versions
            if version.is_approved
            and datetime.fromisoformat(version.approved_at or "") <= point
        ]
        if not approved:
            return self.legacy_baseline()
        return max(approved, key=lambda version: version.version)

    def purpose(self, at: datetime | None = None) -> str:
        """Return the effective purpose at ``at``."""
        return self.effective_version(at).purpose

    def allows(self, permission: str, at: datetime | None = None) -> bool:
        """Return whether the effective policy grants ``permission`` at ``at``."""
        return permission in self.effective_version(at).permissions

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "annotation_revision": self.annotation_revision,
            "updated_at": self.updated_at,
            "maintainer": self.maintainer,
            "contact": self.contact,
            "note": self.note,
            "purpose_versions": [
                version.to_dict() for version in self.purpose_versions
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KeyPolicy":
        versions = [
            PurposeVersion.from_dict(item)
            for item in data.get("purpose_versions", [])
        ]
        versions.sort(key=lambda version: version.version)
        return cls(
            purpose_versions=versions,
            maintainer=data.get("maintainer"),
            contact=data.get("contact"),
            note=data.get("note"),
            annotation_revision=int(data.get("annotation_revision", 0)),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


class KeyRecord:
    """A public key together with its purpose policy.

    Signature verification is delegated unchanged to the wrapped
    :class:`~securesystemslib.signer.SSlibKey`, so the policy metadata can never
    alter whether a signature is cryptographically valid.
    """

    def __init__(self, key: SSlibKey, policy: KeyPolicy | None = None):
        self._key = key
        self._policy = policy or KeyPolicy()

    @property
    def key(self) -> SSlibKey:
        return self._key

    @property
    def policy(self) -> KeyPolicy:
        return self._policy

    @property
    def identity(self) -> str:
        """Material-derived identity, independent of the stored keyid label."""
        return key_identity(self._key.keytype, self._key.scheme, self._key.keyval)

    @property
    def is_legacy(self) -> bool:
        return self._policy.is_legacy

    def same_material(self, other: "KeyRecord") -> bool:
        """Return whether both records wrap the identical public key material."""
        return (
            self._key.keytype == other._key.keytype
            and self._key.scheme == other._key.scheme
            and self._key.keyval == other._key.keyval
        )

    def allows(self, permission: str, at: datetime | None = None) -> bool:
        return self._policy.allows(permission, at)

    def purpose(self, at: datetime | None = None) -> str:
        return self._policy.purpose(at)

    def verify_signature(self, signature: Any, data: bytes) -> None:
        """Verify ``signature`` over ``data`` using the actual key material.

        Raises:
            UnverifiedSignatureError / VerificationError: on verification failure.
        """
        self._key.verify_signature(signature, data)

    def to_dict(self) -> dict[str, Any]:
        data = self._key.to_dict()
        # A legacy record (no purpose history and no annotations) serializes
        # back to its original base-fields-only form; the policy extension is
        # only written once the record actually carries policy content.
        if not self._policy.is_legacy or self._has_annotations():
            data[POLICY_FIELD] = self._policy.to_dict()
        return data

    def _has_annotations(self) -> bool:
        return any(
            value is not None
            for value in (
                self._policy.maintainer,
                self._policy.contact,
                self._policy.note,
            )
        )

    @classmethod
    def from_key(cls, key: SSlibKey, policy: KeyPolicy | None = None) -> "KeyRecord":
        return cls(key, policy)

    @classmethod
    def from_dict(cls, keyid: str, key_dict: dict[str, Any]) -> "KeyRecord":
        # Key.from_dict pops the base fields and leaves extensions behind.
        key = Key.from_dict(keyid, dict(key_dict))
        if not isinstance(key, SSlibKey):
            raise KeyPolicyError(
                f"purpose management requires SSlibKey material, got {type(key)}"
            )
        policy_data = key.unrecognized_fields.get(POLICY_FIELD)
        policy = KeyPolicy.from_dict(policy_data) if policy_data else KeyPolicy()
        return cls(key, policy)
