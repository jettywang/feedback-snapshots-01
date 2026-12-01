"""Core domain model: three evidence bases and install identity.

The recovery rule is identity-first: a distribution instance is identified
by (canonical name, exact version, provenance source, artifact hash), never
by name alone.  Two installs of the same name and version from different
sources are different instances and must not be mixed up.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


def canonical_name(name: str) -> str:
    """PEP 503 normalized distribution name (lowercase, runs of -/_/.)."""
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


# pipenv's clean routine deliberately skips these names
# (pipenv/utils/dependencies.py: BAD_PACKAGES).
BAD_PACKAGES = frozenset(
    canonical_name(name)
    for name in ("distribute", "pip", "pkg-resources", "setuptools", "wheel")
)


def normalize_hash(value: str | None) -> str | None:
    """Normalize a sha256 value that may carry a ``sha256=`` / ``sha256:`` prefix."""
    if not value:
        return None
    digest = value.strip()
    for prefix in ("sha256=", "sha256:"):
        if digest.startswith(prefix):
            digest = digest[len(prefix):]
            break
    return digest.lower() or None


def identity_fingerprint(
    name: str,
    version: str,
    source_id: str | None = "",
    artifact: str | None = "",
    sha256: str | None = "",
) -> str:
    """Stable 16-hex fingerprint of an install identity."""
    raw = "\u0000".join(
        [
            canonical_name(name),
            str(version or ""),
            (source_id or "").strip(),
            (artifact or "").strip(),
            normalize_hash(sha256) or "",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class Verdict(str, Enum):
    """Reconciliation verdict for one observed distribution / ledger intent."""

    APPROVED_CURRENT = "approved_current"
    BUILTIN_PROTECTED = "builtin_protected"
    SOURCE_REVOKED_SAME_VERSION = "source_revoked_same_version"
    NONCOMPLIANT_OLD_VERSION = "noncompliant_old_version"
    EXTRANEOUS_UNAPPROVED = "extraneous_unapproved"
    UNREGISTERED_SOURCE = "unregistered_source"
    SOURCE_EVIDENCE_MISSING = "source_evidence_missing"
    DUPLICATE_IDENTITY = "duplicate_identity"
    # Ledger-intent resolutions after a lost uninstall receipt:
    OLD_INSTANCE_GONE = "old_instance_gone"
    REPLACED_BY_APPROVED = "replaced_by_approved"
    OLD_IDENTITY_RESIDUAL = "old_identity_residual"
    RESIDUAL_OTHER_IDENTITY = "residual_other_identity"
    ENV_TARGET_MISMATCH = "env_target_mismatch"
    LEDGER_INTENT_UNKNOWN = "ledger_intent_unknown"


class Decision(str, Enum):
    """Business decision derived from a verdict."""

    KEEP_APPROVED = "keep_approved"
    KEEP_BUILTIN = "keep_builtin"
    CLOSE_GONE = "close_gone"
    PROTECT_REPLACED = "protect_replaced"
    REUNINSTALL_RESIDUAL = "reuninstall_residual"
    REMOVE_NONCOMPLIANT = "remove_noncompliant"
    HOLD_REAPPROVAL = "hold_reapproval"
    BLOCK_ENV_MISMATCH = "block_env_mismatch"
    SYNC_APPROVED_VERSION = "sync_approved_version"
    NO_ACTION = "no_action"


# Verdicts that prove the current instance is still deterministically
# non-compliant and may be uninstalled by an identity-scoped action.
REMOVABLE_VERDICTS = frozenset(
    {
        Verdict.SOURCE_REVOKED_SAME_VERSION.value,
        Verdict.NONCOMPLIANT_OLD_VERSION.value,
        Verdict.EXTRANEOUS_UNAPPROVED.value,
        Verdict.OLD_IDENTITY_RESIDUAL.value,
    }
)

# Verdicts that require a human / re-approval decision before any removal.
HOLD_VERDICTS = frozenset(
    {
        Verdict.UNREGISTERED_SOURCE.value,
        Verdict.SOURCE_EVIDENCE_MISSING.value,
        Verdict.DUPLICATE_IDENTITY.value,
        Verdict.RESIDUAL_OTHER_IDENTITY.value,
        Verdict.LEDGER_INTENT_UNKNOWN.value,
    }
)


@dataclass(frozen=True)
class EnvRef:
    """Target interpreter/environment identity (the second evidence basis)."""

    env_id: str
    label: str
    prefix: str
    python_executable: str
    python_version: str = "3.12"
    site_packages_dir: str = "lib/python3.12/site-packages"
    root: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "env_id": self.env_id,
            "label": self.label,
            "prefix": self.prefix,
            "python_executable": self.python_executable,
            "python_version": self.python_version,
            "site_packages_dir": self.site_packages_dir,
            "root": self.root,
        }


@dataclass(frozen=True)
class SourceEvidence:
    """Actual distribution provenance (the third evidence basis)."""

    kind: str  # index | local_wheel | vcs | unknown
    source_id: str
    url: str | None = None
    artifact: str | None = None
    sha256: str | None = None
    direct_url_present: bool = False
    installer: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "source_id": self.source_id,
            "url": self.url,
            "artifact": self.artifact,
            "sha256": self.sha256,
            "direct_url_present": self.direct_url_present,
            "installer": self.installer,
        }


@dataclass(frozen=True)
class InstalledDist:
    """One distribution instance observed inside a target environment."""

    name: str
    canonical: str
    version: str
    env: EnvRef
    dist_info: str
    source: SourceEvidence
    fp: str

    @classmethod
    def from_parts(
        cls,
        *,
        name: str,
        version: str,
        env: EnvRef,
        dist_info: str,
        source: SourceEvidence,
    ) -> "InstalledDist":
        canonical = canonical_name(name)
        fp = identity_fingerprint(
            canonical, version, source.source_id, source.artifact, source.sha256
        )
        return cls(
            name=name,
            canonical=canonical,
            version=version,
            env=env,
            dist_info=dist_info,
            source=source,
            fp=fp,
        )

    def identity_snapshot(self) -> dict[str, Any]:
        return {
            "name": self.canonical,
            "metadata_name": self.name,
            "version": self.version,
            "fp": self.fp,
            "env_id": self.env.env_id,
            "prefix": self.env.prefix,
            "python_executable": self.env.python_executable,
            "dist_info": self.dist_info,
            "source": self.source.to_dict(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "canonical": self.canonical,
            "version": self.version,
            "fp": self.fp,
            "env_id": self.env.env_id,
            "dist_info": self.dist_info,
            "source": self.source.to_dict(),
        }


@dataclass(frozen=True)
class LockEntry:
    """One package entry in a Pipfile.lock section (the approved basis)."""

    section: str
    name: str
    canonical: str
    version: str
    hashes: tuple[str, ...] = ()
    source_name: str | None = None
    source_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "section": self.section,
            "name": self.name,
            "canonical": self.canonical,
            "version": self.version,
            "hashes": list(self.hashes),
            "source_name": self.source_name,
            "source_url": self.source_url,
        }


@dataclass
class LockBasis:
    """Parsed Pipfile.lock: approved versions + declared sources."""

    path: str | None
    sources: dict[str, str] = field(default_factory=dict)
    entries: dict[str, list[LockEntry]] = field(default_factory=dict)

    def entries_for(self, canonical: str) -> list[LockEntry]:
        return self.entries.get(canonical_name(canonical), [])

    def approved_versions(self, canonical: str) -> set[str]:
        return {entry.version for entry in self.entries_for(canonical)}

    def lock_hashes(self, canonical: str) -> set[str]:
        out: set[str] = set()
        for entry in self.entries_for(canonical):
            for digest in entry.hashes:
                normalized = normalize_hash(digest)
                if normalized:
                    out.add(normalized)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sources": self.sources,
            "entries": {
                name: [entry.to_dict() for entry in entries]
                for name, entries in self.entries.items()
            },
        }


@dataclass(frozen=True)
class Approval:
    """One entry of the patch-baseline approval registry.

    An approval binds an approved version to a source identity and artifact
    hash.  This binding is what a name-only ``pip uninstall`` cannot see.
    """

    approval_id: str
    name: str
    canonical: str
    version: str
    source_id: str
    source_kind: str
    source_url: str | None = None
    artifact: str | None = None
    sha256: str | None = None
    lock_section: str | None = None
    source_name: str | None = None
    issued_by: str | None = None
    note: str | None = None

    def matches_dist(self, dist: InstalledDist) -> bool:
        if dist.canonical != self.canonical or dist.version != self.version:
            return False
        digest = normalize_hash(self.sha256)
        dist_digest = normalize_hash(dist.source.sha256)
        if digest and dist_digest and digest == dist_digest:
            return True
        if self.source_id and dist.source.source_id and self.source_id == dist.source.source_id:
            # Same source identity; require artifact/hash corroboration when both
            # sides carry one, otherwise accept the registry binding.
            if self.artifact and dist.source.artifact and self.artifact != dist.source.artifact:
                return False
            if digest and dist_digest and digest != dist_digest:
                return False
            return True
        if digest and dist_digest and digest == dist_digest:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "name": self.name,
            "canonical": self.canonical,
            "version": self.version,
            "source_id": self.source_id,
            "source_kind": self.source_kind,
            "source_url": self.source_url,
            "artifact": self.artifact,
            "sha256": self.sha256,
            "lock_section": self.lock_section,
            "source_name": self.source_name,
            "issued_by": self.issued_by,
            "note": self.note,
        }


@dataclass
class Classification:
    """Result of reconciling one observed distribution against the bases."""

    dist: InstalledDist
    verdict: str
    decision: str
    reasons: list[str] = field(default_factory=list)
    patch_gap: list[str] = field(default_factory=list)
    approval: Approval | None = None
    lock_entries: list[LockEntry] = field(default_factory=list)

    def to_row(self) -> dict[str, Any]:
        return {
            "canonical_name": self.dist.canonical,
            "metadata_name": self.dist.name,
            "observed_version": self.dist.version,
            "env_id": self.dist.env.env_id,
            "fp": self.dist.fp,
            "verdict": self.verdict,
            "decision": self.decision,
            "reasons": self.reasons,
            "patch_gap": self.patch_gap,
            "approval_id": self.approval.approval_id if self.approval else None,
            "lock": [entry.to_dict() for entry in self.lock_entries],
            "interpreter": self.dist.env.to_dict(),
            "source": self.dist.source.to_dict(),
            "dist_info": self.dist.dist_info,
        }
