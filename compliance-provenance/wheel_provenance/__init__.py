"""Reusable backend for installing wheels with explicit metadata attribution.

Public entry points:

* :func:`install_wheel_with_provenance` — receive a wheel plus caller metadata,
  validate the wheel, resolve same-purpose overlaps, and install via the public
  ``installer`` library with a RECORD-covered provenance manifest.
* :func:`verify_installation` — reviewer-facing on-disk verification.
* :class:`DeploymentMetadata` — the caller-supplied local metadata item.
"""

from .backend import InstallResult, install_wheel_with_provenance
from .model import (
    Claim,
    DeploymentMetadata,
    PublisherSnapshot,
    SCHEMA_MANIFEST,
)
from .verify import VerificationReport, verify_installation

__version__ = "0.1.0"

__all__ = [
    "Claim",
    "DeploymentMetadata",
    "InstallResult",
    "PublisherSnapshot",
    "SCHEMA_MANIFEST",
    "VerificationReport",
    "install_wheel_with_provenance",
    "verify_installation",
]
