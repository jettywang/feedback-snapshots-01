"""Certificate-based signer verification for JWS.

A JWS may carry the signer's certificate chain in the ``x5c`` header
parameter (RFC 7515, section 4.1.6).  Two different components typically
have a stake in the result:

- one component inspects the *certificate material* (the ``x5c`` chain)
  and decides whether it chains up to an already approved signer, and
- another component holds the *public key* actually used to check the
  signature.

This module provides a single, explicit convergence point –
:func:`verify_signer` – that combines two independently reachable
conclusions:

1. the :class:`ChainStatus` of the certificate chain validation, and
2. the :class:`BindingStatus` of the binding between the leaf certificate
   and the public key used for signature verification.

The pre-existing, certificate-free flow (a bare JWK passed to
:meth:`josepy.jws.JWS.verify`) is untouched and remains fully supported.
Callers that want certificate-based assurance opt in explicitly.

The chain validation itself is delegated to a swappable
:class:`CertificateChainVerifier`.  :class:`WebPKIChainVerifier` is a
production verifier built on top of :mod:`cryptography`'s X.509 path
validation; tests and local demos can substitute a deterministic
:class:`StubChainVerifier` without generating a real PKI.
"""

import enum
from typing import Optional, Protocol, Sequence, runtime_checkable

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from josepy import errors, util
from josepy.jwk import JWK


class ChainStatus(enum.Enum):
    """Outcome of validating the certificate material.

    :cvar VALID: the chain builds to a trusted, approved anchor.
    :cvar INSUFFICIENT_MATERIAL: no usable chain was supplied, or the
        supplied material cannot build a path to an approved anchor.
        This is the status that lets upper layers distinguish "we were
        not given enough to decide" from a hard rejection.
    :cvar UNTRUSTED: a chain was supplied and validated structurally, but
        it is expired, revoked or otherwise not acceptable for an
        approved signer.
    """

    VALID = "valid"
    INSUFFICIENT_MATERIAL = "insufficient_material"
    UNTRUSTED = "untrusted"


class BindingStatus(enum.Enum):
    """Outcome of binding the signing key to the leaf certificate.

    :cvar MATCH: the public key used for signature verification is the
        public key of the leaf certificate.
    :cvar MISMATCH: the leaf certificate carries a different public key.
    :cvar UNDETERMINED: a binding could not be evaluated, typically
        because no usable leaf certificate was available.
    """

    MATCH = "match"
    MISMATCH = "mismatch"
    UNDETERMINED = "undetermined"


class ChainVerificationResult(util.ImmutableMap):
    """Conclusion of the certificate chain check.

    :ivar ChainStatus status: chain validation status.
    :ivar reason: optional human-readable explanation, primarily populated
        for non-:data:`ChainStatus.VALID` outcomes.
    """

    __slots__ = ("status", "reason")

    status: ChainStatus
    reason: Optional[str]


class KeyBindingResult(util.ImmutableMap):
    """Conclusion of the key-to-certificate binding check.

    :ivar BindingStatus status: key binding status.
    :ivar reason: optional human-readable explanation.
    """

    __slots__ = ("status", "reason")

    status: BindingStatus
    reason: Optional[str]


class SignerVerificationResult(util.ImmutableMap):
    """Combined conclusion returned by :func:`verify_signer`.

    The two component conclusions are kept independent so callers can
    react to a chain problem and a binding problem separately.
    :meth:`approved` is the overall verdict: the cryptographic signature
    must be valid, the chain must be :data:`ChainStatus.VALID` and the
    binding must be :data:`BindingStatus.MATCH`.

    :ivar ChainVerificationResult chain: chain validation conclusion.
    :ivar KeyBindingResult binding: key binding conclusion.
    :ivar bool signature_valid: whether the JWS cryptographic signature
        verifies with the supplied public key.
    """

    __slots__ = ("chain", "binding", "signature_valid")

    chain: ChainVerificationResult
    binding: KeyBindingResult
    signature_valid: bool

    @property
    def approved(self) -> bool:
        """Whether the same approved signer is proven end to end."""
        return (
            self.signature_valid
            and self.chain.status is ChainStatus.VALID
            and self.binding.status is BindingStatus.MATCH
        )


@runtime_checkable
class CertificateChainVerifier(Protocol):
    """Strategy that validates an ``x5c`` certificate chain.

    Implementations must not raise for ordinary validation failures; they
    return a :class:`ChainVerificationResult` so that the reason can be
    surfaced to upper layers in a structured way.
    """

    def verify_chain(
        self, chain: Sequence[x509.Certificate]
    ) -> ChainVerificationResult:
        """Validate ``chain`` against the verifier's trust anchors."""
        ...


class WebPKIChainVerifier:
    """Chain verifier backed by :mod:`cryptography` X.509 validation.

    The verifier is constructed with the set of certificates considered
    *approved signer* trust anchors.  Chains that do not reach one of
    those anchors are reported as
    :data:`ChainStatus.INSUFFICIENT_MATERIAL`; chains that build a path
    but fail validation (for example an expired certificate) are reported
    as :data:`ChainStatus.UNTRUSTED`.
    """

    def __init__(self, trust_anchors: Sequence[x509.Certificate]) -> None:
        if not trust_anchors:
            raise ValueError("At least one trust anchor is required")
        self._anchors = tuple(trust_anchors)
        self._verifier = (
            PolicyBuilder()
            .store(Store(self._anchors))
            .build_client_verifier()
        )

    def verify_chain(
        self, chain: Sequence[x509.Certificate]
    ) -> ChainVerificationResult:
        if not chain:
            return ChainVerificationResult(
                status=ChainStatus.INSUFFICIENT_MATERIAL,
                reason="No certificates were supplied in the x5c header",
            )

        leaf, *intermediates = chain
        try:
            self._verifier.verify(leaf, intermediates)
        except VerificationError as error:
            return ChainVerificationResult(
                status=self._classify_error(str(error)), reason=str(error)
            )
        return ChainVerificationResult(status=ChainStatus.VALID, reason=None)

    @staticmethod
    def _classify_error(message: str) -> ChainStatus:
        # A path that cannot be built to an anchor means the supplied
        # material is not enough to prove an approved signer; any other
        # validation failure (validity, revocation, ...) is untrusted.
        path_markers = (
            "unable to find",
            "no path",
            "path building",
            "unknown issuer",
            "missing issuer",
            "could not find",
            "candidates exhausted",
        )
        lowered = message.lower()
        if any(marker in lowered for marker in path_markers):
            return ChainStatus.INSUFFICIENT_MATERIAL
        return ChainStatus.UNTRUSTED


class StubChainVerifier:
    """Deterministic chain verifier for tests and local demos.

    It does not perform real cryptographic path validation.  Instead the
    caller tells it which leaf certificates should be considered
    :data:`~ChainStatus.VALID`; anything else is reported as
    :data:`~ChainStatus.INSUFFICIENT_MATERIAL`.  This keeps the demo
    self-contained while still exercising the same convergence logic as
    the production verifier.
    """

    def __init__(
        self,
        approved_leaves: Sequence[x509.Certificate] = (),
        status: Optional[ChainStatus] = None,
        reason: Optional[str] = None,
    ) -> None:
        self._approved = {self._fingerprint(cert) for cert in approved_leaves}
        self._forced_status = status
        self._forced_reason = reason

    def verify_chain(
        self, chain: Sequence[x509.Certificate]
    ) -> ChainVerificationResult:
        if self._forced_status is not None:
            return ChainVerificationResult(
                status=self._forced_status, reason=self._forced_reason
            )
        if not chain:
            return ChainVerificationResult(
                status=ChainStatus.INSUFFICIENT_MATERIAL,
                reason="No certificates were supplied in the x5c header",
            )
        if self._fingerprint(chain[0]) in self._approved:
            return ChainVerificationResult(status=ChainStatus.VALID, reason=None)
        return ChainVerificationResult(
            status=ChainStatus.INSUFFICIENT_MATERIAL,
            reason="Leaf certificate is not among the approved signers",
        )

    @staticmethod
    def _fingerprint(cert: x509.Certificate) -> bytes:
        return cert.fingerprint(cert.signature_hash_algorithm)


def _public_key_spki(jwk_key: JWK) -> bytes:
    """Return the DER SubjectPublicKeyInfo of a JWK's public key."""
    return jwk_key.public_key().key.public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )


def verify_key_binding(
    jwk_key: JWK, leaf: Optional[x509.Certificate]
) -> KeyBindingResult:
    """Bind the signing public key to the leaf certificate.

    The two keys are compared through their canonical DER
    SubjectPublicKeyInfo encoding, which is independent of the concrete
    algorithm (RSA or EC).
    """
    if leaf is None:
        return KeyBindingResult(
            status=BindingStatus.UNDETERMINED,
            reason="No leaf certificate available to bind against",
        )
    try:
        cert_spki = leaf.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
    except Exception as error:  # pragma: no cover - defensive
        raise errors.Error("Unable to read leaf certificate public key: {0}".format(error))

    if cert_spki == _public_key_spki(jwk_key):
        return KeyBindingResult(status=BindingStatus.MATCH, reason=None)
    return KeyBindingResult(
        status=BindingStatus.MISMATCH,
        reason="Leaf certificate public key does not match the signing key",
    )


def verify_signer(
    jwk_key: JWK,
    chain: Sequence[x509.Certificate],
    chain_verifier: CertificateChainVerifier,
    signature_valid: bool = True,
) -> SignerVerificationResult:
    """Convergence point for certificate-based signer verification.

    This is the single place that proves the public key used to verify
    the signature and the certificate material describe the *same*
    approved signer.  It runs the two checks independently and returns
    both conclusions rather than collapsing them into a single boolean.

    :param JWK jwk_key: the public key actually used for signature
        verification.
    :param chain: the ``x5c`` certificate chain from the JWS header, leaf
        first.
    :param chain_verifier: strategy used to validate ``chain``.
    :param bool signature_valid: whether the JWS cryptographic signature
        was already verified with ``jwk_key``. The JWS layer computes this
        and passes it in; a caller using this function directly defaults to
        treating the signature as valid.
    :rtype: SignerVerificationResult
    """
    chain_result = chain_verifier.verify_chain(chain)
    leaf = chain[0] if chain else None
    binding_result = verify_key_binding(jwk_key, leaf)
    return SignerVerificationResult(
        chain=chain_result,
        binding=binding_result,
        signature_valid=signature_valid,
    )
