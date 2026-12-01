"""Patch-baseline interrupted-clean recovery toolkit.

Identity-aware reconciliation for recovering a interrupted
``pipenv clean`` / patch-baseline removal on a release host.

The package is standard-library only at runtime; ``packaging``/pipenv are
used opportunistically for command-shape discovery and cross-checks.
"""

from .model import (
    Decision,
    InstalledDist,
    LockBasis,
    LockEntry,
    Approval,
    EnvRef,
    SourceEvidence,
    Verdict,
    canonical_name,
    identity_fingerprint,
)

__version__ = "1.0.0"

__all__ = [
    "Decision",
    "InstalledDist",
    "LockBasis",
    "LockEntry",
    "Approval",
    "EnvRef",
    "SourceEvidence",
    "Verdict",
    "canonical_name",
    "identity_fingerprint",
    "__version__",
]
