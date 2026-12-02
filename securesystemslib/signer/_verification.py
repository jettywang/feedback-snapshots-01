"""Observation records for signature verification

This module provides an optional, non-throwing observation interface in
addition to the throwing :meth:`~securesystemslib.signer.Key.verify_signature`
method. A :class:`VerificationResult` captures what an actual verification call
established, so that auditors can inspect and compare verified facts even when
the archived objects do not carry all contextual information.

The three pieces of evidence that are individually preserved are:

* the actual public key scheme (``keytype``/``scheme`` of the verifying key),
* the identity the signature object claims (its ``keyid``), and
* the original encoding of the signature (the HEX ``sig`` string).

Fields that an archived object does not provide are represented as ``None``
with an explicit :data:`VerificationStatus.UNKNOWN` status, rather than being
silently treated as failure.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from securesystemslib._internal.utils import make_hashable

if TYPE_CHECKING:
    from securesystemslib.signer._signature import Signature


class VerificationStatus(str, Enum):
    """Outcome of an observed signature verification call.

    The status is a string enum so that observation records can themselves be
    serialized into audit logs.
    """

    #: The cryptographic verification call succeeded.
    VERIFIED = "verified"

    #: The cryptographic verification call failed: the signature did not match
    #: the data under the given public key.
    INVALID = "invalid"

    #: Verification could not be completed because of a processing error
    #: (e.g. an unsupported library or malformed key material).
    ERROR = "error"

    #: No verification call has been made, or the archived object lacks the
    #: information needed for a claim. This is an explicit "unknown", not a
    #: failure.
    UNKNOWN = "unknown"


@dataclass
class VerificationResult:
    """Observation record of a signature verification.

    The record keeps the evidence of a verification attempt separate from its
    outcome:

    * :attr:`status` is the outcome of an actual
      :meth:`~securesystemslib.signer.Key.verify_signature` call (or
      :data:`VerificationStatus.UNKNOWN` when no such call was made).
    * :attr:`keytype` and :attr:`scheme` describe the actual public key that
      was used, as claimed by the key object itself.
    * :attr:`signature_keyid` is the identity the signature object claims.
    * :attr:`signature_hex` is the original HEX encoding of the signature.
    * :attr:`verifier_keyid` is the identity the verifying key claims. A
      mismatch with :attr:`signature_keyid` is a verified fact, not an error
      state by itself.

    All evidence fields may be ``None``: historical archives that do not
    contain the corresponding information remain comparable on the fields they
    do have. Results support equality comparison and hashing so verified facts
    can be compared between an original object and a reloaded one.

    Args:
        status: Outcome of the verification call.
        keytype: Key type of the verifying public key, if available.
        scheme: Signature scheme of the verifying public key, if available.
        verifier_keyid: Keyid of the verifying public key, if available.
        signature_keyid: Keyid claimed by the signature object, if available.
        signature_hex: Original HEX-encoded signature, if available.
        error: Human-readable reason when the status is
            :data:`VerificationStatus.ERROR`.
    """

    status: VerificationStatus = VerificationStatus.UNKNOWN
    keytype: str | None = None
    scheme: str | None = None
    verifier_keyid: str | None = None
    signature_keyid: str | None = None
    signature_hex: str | None = None
    error: str | None = None

    @classmethod
    def unknown(
        cls,
        keytype: str | None = None,
        scheme: str | None = None,
        verifier_keyid: str | None = None,
        signature: Signature | None = None,
    ) -> VerificationResult:
        """Create a record with :data:`VerificationStatus.UNKNOWN`.

        This represents an archived object whose self-description is
        incomplete: whatever evidence is available is preserved, but no
        verification result is claimed.

        Args:
            keytype: Key type of the public key, if available.
            scheme: Signature scheme of the public key, if available.
            verifier_keyid: Keyid of the public key, if available.
            signature: Signature object whose claimed identity and original
                encoding should be recorded, if available.
        """
        return cls(
            status=VerificationStatus.UNKNOWN,
            keytype=keytype,
            scheme=scheme,
            verifier_keyid=verifier_keyid,
            signature_keyid=signature.keyid if signature is not None else None,
            signature_hex=signature.signature if signature is not None else None,
        )

    @property
    def verified(self) -> bool:
        """Whether the record traces back to a successful verification."""
        return self.status is VerificationStatus.VERIFIED

    @property
    def keyid_match(self) -> bool | None:
        """Whether signature and verifier claim the same keyid.

        Returns:
            ``True`` or ``False`` if both keyids are known, ``None`` if the
            archived objects do not provide enough information to decide.
        """
        if self.verifier_keyid is None or self.signature_keyid is None:
            return None
        return self.verifier_keyid == self.signature_keyid

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation of self."""
        return {
            "status": self.status.value,
            "keytype": self.keytype,
            "scheme": self.scheme,
            "verifier_keyid": self.verifier_keyid,
            "signature_keyid": self.signature_keyid,
            "signature_hex": self.signature_hex,
            "error": self.error,
        }

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VerificationResult):
            return False
        return self.to_dict() == other.to_dict()

    def __hash__(self) -> int:
        return hash(make_hashable(self.to_dict()))
