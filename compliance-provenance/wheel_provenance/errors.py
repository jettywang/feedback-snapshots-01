"""Error types for the wheel provenance backend."""

from __future__ import annotations


class ProvenanceError(RuntimeError):
    """Base class for every error raised by this backend."""


class ProvenanceInputError(ProvenanceError, ValueError):
    """Caller-supplied deployment metadata is missing required provenance."""


class AttributionError(ProvenanceError):
    """A deployer-owned write would shadow a publisher-owned wheel file."""


class AttributionConflict(ProvenanceError):
    """Two declarations claim the same purpose and scope with incompatible values."""


class VerificationError(ProvenanceError):
    """Post-installation verification found an on-disk mismatch."""
