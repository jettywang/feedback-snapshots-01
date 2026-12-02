"""Signature container class"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from securesystemslib._internal.utils import make_hashable

if TYPE_CHECKING:
    from securesystemslib.signer._key import Key
    from securesystemslib.signer._verification import VerificationResult

logger = logging.getLogger(__name__)


class Signature:
    """A container class containing information about a signature.

    Contains a signature and the keyid uniquely identifying the key used
    to generate the signature.

    Provides utility methods to easily create an object from a dictionary
    and return the dictionary representation of the object.

    Args:
        keyid: HEX string used as a unique identifier of the key.
        sig: HEX string representing the signature.
        unrecognized_fields: Dictionary of all attributes that are not managed
            by securesystemslib.

    Attributes:
        keyid: HEX string used as a unique identifier of the key.
        signature: HEX string representing the signature.
        unrecognized_fields: Dictionary of all attributes that are not managed
            by securesystemslib.

    """

    def __init__(
        self,
        keyid: str,
        sig: str,
        unrecognized_fields: dict[str, Any] | None = None,
    ):
        self.keyid = keyid
        self.signature = sig

        if unrecognized_fields is None:
            unrecognized_fields = {}

        self.unrecognized_fields = unrecognized_fields

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, Signature):
            return False

        return (
            self.keyid == other.keyid
            and self.signature == other.signature
            and self.unrecognized_fields == other.unrecognized_fields
        )

    def __hash__(self) -> int:
        return hash(
            (
                self.keyid,
                self.signature,
                make_hashable(self.unrecognized_fields),
            )
        )

    @classmethod
    def from_dict(cls, signature_dict: dict) -> Signature:
        """Creates a Signature object from its JSON/dict representation.

        Arguments:
            signature_dict:
                A dict containing a valid keyid and a signature.
                Note that the fields in it should be named "keyid" and "sig"
                respectively.

        Raises:
            KeyError: If any of the "keyid" and "sig" fields are missing from
                the signature_dict.

        Side Effect:
            Destroys the metadata dict passed by reference.

        Returns:
            A "Signature" instance.
        """

        keyid = signature_dict.pop("keyid")
        sig = signature_dict.pop("sig")
        # All fields left in the signature_dict are unrecognized.
        return cls(keyid, sig, signature_dict)

    def to_dict(self) -> dict:
        """Returns the JSON-serializable dictionary representation of self."""

        return {
            "keyid": self.keyid,
            "sig": self.signature,
            **self.unrecognized_fields,
        }

    def observe_verification(
        self, data: bytes, key: Key | None = None
    ) -> VerificationResult:
        """Return an observation record for this signature's verification.

        This is an optional auditing interface on the signature record:

        * If ``key`` is provided, a real verification call is made through
          :meth:`Key.observe_verify_signature` and the returned record's status
          traces back to that call. The actual public key scheme, the identity
          claimed by this signature (``keyid``) and the original HEX encoding
          (``sig``) are each preserved on the record.
        * If ``key`` is ``None`` -- as is common for historical archives whose
          key material is not available -- no verification is attempted. The
          returned record has the explicit status
          :data:`~securesystemslib.signer.VerificationStatus.UNKNOWN` and still
          carries the signature's claimed identity and original encoding, so the
          facts the archive does provide remain comparable with records that
          were verified.

        This method never raises.

        Args:
            data: Payload bytes the signature is expected to cover.
            key: Public key to verify with, or ``None`` for an unverified
                observation of an archived signature.

        Returns:
            A :class:`~securesystemslib.signer.VerificationResult` describing
            the verified or explicitly unknown facts about this signature.
        """
        # Local import avoids a circular import between _signature and _key.
        from securesystemslib.signer._verification import VerificationResult

        if key is None:
            return VerificationResult.unknown(signature=self)

        return key.observe_verify_signature(self, data)
