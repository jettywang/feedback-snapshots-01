# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Deployment modes and verification statuses for the migration facade.

The :class:`VerificationMode` selects which attestation formats a
deployment trusts while both generations coexist. The
:class:`VerificationStatus` explains, per material, why verification
succeeded, needs human confirmation, or could not be accepted. Every
status is self-explanatory and stable so that callers can branch on it
without parsing free-form error messages.
"""

import enum


class VerificationMode(enum.Enum):
    """Formats a deployment is configured to accept.

    Attributes:
        LEGACY_ONLY: Only historical Metablock records are accepted; DSSE
            materials are reported as
            :attr:`VerificationStatus.FORMAT_NOT_ALLOWED`.
        DUAL: Both Metablock and DSSE are accepted. A migration DSSE whose
            reference to the archived Metablock cannot be confirmed stays
            readable but is reported as
            :attr:`VerificationStatus.MIGRATION_UNCONFIRMED` and must be
            confirmed by an operator before it counts as approved.
        DSSE_ONLY: Only DSSE materials are accepted; Metablock records are
            reported as :attr:`VerificationStatus.FORMAT_NOT_ALLOWED`.
    """

    LEGACY_ONLY = "legacy-only"
    DUAL = "dual"
    DSSE_ONLY = "dsse-only"


class VerificationStatus(enum.Enum):
    """Outcome of verifying one material against the deployment policy.

    Attributes:
        VERIFIED: The format is allowed in the active mode, a configured
            trusted key validly signed the exact signing input, and (for
            migration statements) the reference to the source record is
            confirmed.
        MIGRATION_UNCONFIRMED: The DSSE signature is valid and the format
            is allowed, but the migration statement's reference to the
            original Metablock could not be confirmed (source missing,
            content identifier mismatch, or source signature invalid).
            This is the one status that requires explicit operator
            confirmation; the material must not be auto-approved.
        FORMAT_NOT_ALLOWED: The material's format is disabled by the
            active :class:`VerificationMode`.
        UNTRUSTED_SIGNER: No signature was made by a key configured in the
            trust store.
        SIGNATURE_INVALID: A matching key exists but its signature does
            not verify over the format-specific signing input.
        MALFORMED: The bytes cannot be parsed as Metablock or DSSE, or a
            required migration statement field is missing or invalid.
    """

    VERIFIED = "verified"
    MIGRATION_UNCONFIRMED = "migration-unconfirmed"
    FORMAT_NOT_ALLOWED = "format-not-allowed"
    UNTRUSTED_SIGNER = "untrusted-signer"
    SIGNATURE_INVALID = "signature-invalid"
    MALFORMED = "malformed"

    @property
    def accepted(self):
        """Whether the material may be auto-accepted without confirmation."""
        return self is VerificationStatus.VERIFIED

    @property
    def requires_confirmation(self):
        """Whether an operator must review the material before approval."""
        return self is VerificationStatus.MIGRATION_UNCONFIRMED
