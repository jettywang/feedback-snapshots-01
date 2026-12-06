"""Provenance credentials for version resolution.

Release signing needs to know *which* source provided the version -- a live
VCS worktree, archive metadata, or a configured fallback -- because identical
version strings produced from different sources are not interchangeable
evidence.  The optional :class:`VersionProvenance` credential links the
decision that actually succeeded, the inputs that identify the material, and
the resulting version metadata.

Sources that were tried but missed are recorded as :class:`ProvenanceAttempt`
entries -- never as the used source.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import TYPE_CHECKING, Any

from ._scm_metadata import ScmVersionData

if TYPE_CHECKING:
    from ._version_fields import VersionFields

# Source labels for resolutions that do not come from a workdir.
SOURCE_PRETEND_VERSION = "pretend-version"
"""The version was forced via a ``*_PRETEND_VERSION`` environment variable."""

SOURCE_LEGACY_PARSE = "legacy-parse"
"""The version came from a deprecated ``parse=`` callable or legacy entry point."""


@dataclass(frozen=True)
class ProvenanceAttempt:
    """A source that was tried during resolution but did not yield a version."""

    source: str
    """The source label that was attempted, e.g. ``git-archive``."""

    material: str
    """Identity of the material that was probed, e.g. the archival file path."""

    reason: str
    """Why the attempt did not produce a version."""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class VersionProvenance:
    """Credential linking a resolved version to the source that provided it.

    ``source`` names the branch of the resolution pipeline that actually
    produced the version; ``material`` and ``inputs`` identify the concrete
    material so that two builds yielding the same version string from
    different sources still leave distinguishable evidence.  ``version``
    carries the resulting version metadata, and ``attempts`` lists the
    sources that were tried first but missed.
    """

    source: str
    """The source that actually provided the version, e.g. ``git-worktree``."""

    material: str
    """Identity of the material used, e.g. the worktree or archival file path."""

    inputs: dict[str, str]
    """Distinguishing evidence drawn from the material (node, describe name, ...)."""

    version: ScmVersionData
    """The version metadata the credential belongs to."""

    attempts: tuple[ProvenanceAttempt, ...] = dc_field(default=())
    """Sources tried before ``source`` succeeded, in the order they were tried."""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the credential to a JSON-compatible dict."""
        return {
            "source": self.source,
            "material": self.material,
            "inputs": dict(self.inputs),
            "version": self.version.to_dict(),
            "attempts": [attempt.to_dict() for attempt in self.attempts],
        }

    def verify(self, version: VersionFields, *, material: str | None = None) -> bool:
        """Check this credential against actual version metadata.

        ``version`` is the version metadata found in the built artifact (a
        live ``ScmVersion`` or a serialized ``ScmVersionData``); ``material``
        optionally pins the expected material identity.  Returns True only if
        every recorded field matches -- a credential for a different source
        or material does not verify even when the version string is the same.
        """
        recorded = self.version
        if recorded.tag != str(version.tag):
            return False
        if recorded.distance != version.distance:
            return False
        if recorded.node != version.node:
            return False
        if recorded.dirty != version.dirty:
            return False
        if recorded.branch != version.branch:
            return False
        recorded_node_date = recorded.node_date or None
        actual_node_date = version.node_date
        if actual_node_date is not None:
            actual_node_date = str(actual_node_date)
        if recorded_node_date != actual_node_date:
            return False
        if material is not None and material != self.material:
            return False
        return True
