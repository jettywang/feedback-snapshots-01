# Copyright 2022 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Batch admission of DSSE envelopes against a versioned identity registry.

This module lets an artifact registry admit a batch of DSSE envelopes by
verifying each envelope with Sigstore's real verification machinery
(`Verifier.verify_dsse`) and then independently checking the envelope's
signing identity against a snapshot of the registry's identity policy
(`sigstore.verify.policy.Identity`).

The two checks are deliberately separated so that an envelope that fails
cryptographic verification is reported differently from one that is
cryptographically sound but whose signer is not on the current identity
list. Each batch pins the policy version it started with, so an update to
the registry while a batch is in flight never changes the results of that
batch; the new policy only takes effect for subsequently started batches.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from cryptography.x509 import (
    ExtensionNotFound,
    ObjectIdentifier,
    OtherName,
    RFC822Name,
    SubjectAlternativeName,
    UniformResourceIdentifier,
)

from sigstore.errors import VerificationError
from sigstore.models import Bundle
from sigstore.verify.policy import Identity

_logger = logging.getLogger(__name__)

# The Sigstore-specific otherName OID that carries a non-email/non-URI SAN.
# Mirrors `sigstore.verify.policy._OTHERNAME_OID`.
_OTHERNAME_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.7")


class AdmissionOutcome(StrEnum):
    """
    The admission decision for a single envelope.

    `ALLOWED` means the envelope verified cryptographically and its signer
    was found in the pinned identity policy. `ENVELOPE_FAILED` means the
    DSSE envelope (or its Sigstore materials) could not be verified.
    `IDENTITY_NOT_ALLOWED` means the envelope verified but its signer is not
    present in the pinned identity policy.
    """

    ALLOWED = "allowed"
    ENVELOPE_FAILED = "envelope_failed"
    IDENTITY_NOT_ALLOWED = "identity_not_allowed"


@dataclass(frozen=True)
class RegisteredIdentity:
    """
    A single entry in an identity policy: an expected SAN identity and the
    OIDC issuer that must assert it.
    """

    identity: str
    issuer: str


@dataclass(frozen=True)
class IdentityPolicySnapshot:
    """
    An immutable, versioned view of an identity registry.

    A snapshot is taken when a batch starts and is held for the batch's whole
    lifetime. Subsequent updates to the registry (and the next snapshot's
    version number) do not affect this object.
    """

    version: int
    identities: tuple[RegisteredIdentity, ...]
    _by_identity: dict[str, str] = field(
        default_factory=dict, repr=False, compare=False, init=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "_by_identity",
            {entry.identity: entry.issuer for entry in self.identities},
        )

    def lookup(self, identity: str) -> str | None:
        """Return the registered issuer for `identity`, or `None`."""
        return self._by_identity.get(identity)

    def __contains__(self, identity: object) -> bool:
        return identity in self._by_identity

    def __len__(self) -> int:
        return len(self.identities)


class IdentityRegistry:
    """
    A versioned registry of the identities allowed to sign admitted
    envelopes.

    Each replacement of the identity list bumps the version. Registries are
    safe to update between batches (and while an earlier batch is still in
    flight) because every batch works from its own
    `IdentityPolicySnapshot`.
    """

    def __init__(self, identities: Iterable[RegisteredIdentity] = ()) -> None:
        self._version = 0
        self._identities: tuple[RegisteredIdentity, ...] = tuple(identities)

    @property
    def version(self) -> int:
        """The current policy version."""
        return self._version

    def snapshot(self) -> IdentityPolicySnapshot:
        """Return an immutable snapshot of the current policy."""
        return IdentityPolicySnapshot(self._version, self._identities)

    def update(
        self, identities: Iterable[RegisteredIdentity]
    ) -> IdentityPolicySnapshot:
        """
        Replace the identity list, bumping the policy version, and return the
        new snapshot.
        """
        self._identities = tuple(identities)
        self._version += 1
        return self.snapshot()


@dataclass(frozen=True)
class BatchItem:
    """
    One unit of work in a batch: the Sigstore `Bundle` carrying the DSSE
    envelope and the identity the submitter claims it was signed by.
    """

    name: str
    bundle: Bundle
    claimed_identity: str


@dataclass(frozen=True)
class ItemResult:
    """
    The admission result for one `BatchItem`.

    `presented_identity` is the SAN actually carried by the verified signing
    certificate (when it could be read), and `detail` carries the underlying
    verification message on failure.
    """

    name: str
    outcome: AdmissionOutcome
    claimed_identity: str
    policy_version: int
    presented_identity: str | None
    detail: str | None = None

    @property
    def allowed(self) -> bool:
        """Whether the item was admitted."""
        return self.outcome is AdmissionOutcome.ALLOWED


@dataclass(frozen=True)
class BatchReport:
    """
    The results of admitting a batch against one pinned policy snapshot.
    """

    batch_id: str
    policy_version: int
    results: tuple[ItemResult, ...]

    @property
    def allowed(self) -> tuple[ItemResult, ...]:
        """The results admitted by this batch."""
        return tuple(r for r in self.results if r.allowed)

    @property
    def rejected(self) -> tuple[ItemResult, ...]:
        """The results rejected by this batch, by either reason."""
        return tuple(r for r in self.results if not r.allowed)

    def by_outcome(self, outcome: AdmissionOutcome) -> tuple[ItemResult, ...]:
        """Return all results with the given outcome."""
        return tuple(r for r in self.results if r.outcome is outcome)


class _EnvelopeOnlyGate:
    """
    A permissive policy used only during the envelope phase of admission.

    The real identity decision is made separately with
    `sigstore.verify.policy.Identity`; this gate exists so the cryptographic
    envelope check (`Verifier.verify_dsse`, which requires *some* policy
    argument) can run without gating on identity. It performs no verification
    itself and must never be used as an acceptance decision on its own.
    """

    def verify(self, cert: object) -> None:
        """No-op: identity is checked in the separate identity phase."""


def _presented_identity(bundle: Bundle) -> str | None:
    """
    Read the first SAN identity from the bundle's signing certificate.

    Returns `None` if the certificate carries no readable SAN.
    """
    try:
        san_ext = bundle.signing_certificate.extensions.get_extension_for_class(
            SubjectAlternativeName
        ).value
    except ExtensionNotFound:
        return None
    sans = set(san_ext.get_values_for_type(RFC822Name))
    sans.update(san_ext.get_values_for_type(UniformResourceIdentifier))
    sans.update(
        on.value.decode()
        for on in san_ext.get_values_for_type(OtherName)
        if on.type_id == _OTHERNAME_OID
    )
    return next(iter(sans), None)


class _VerifierLike(Protocol):
    """Structural type for the `Verifier.verify_dsse` entry point in use."""

    def verify_dsse(self, bundle: Bundle, policy: object) -> tuple[str, bytes]: ...


class BatchVerifier:
    """
    Admits batches of DSSE envelopes against a versioned `IdentityRegistry`.

    Every batch pins an `IdentityPolicySnapshot` at start time, so registry
    updates made while a batch is running only affect batches started
    afterwards.
    """

    def __init__(self, verifier: _VerifierLike, registry: IdentityRegistry) -> None:
        self._verifier = verifier
        self._registry = registry

    @property
    def registry(self) -> IdentityRegistry:
        """The identity registry this verifier reads from."""
        return self._registry

    def run_batch(self, batch_id: str, items: Sequence[BatchItem]) -> BatchReport:
        """
        Admit `items` as one batch against a freshly pinned policy snapshot.
        """
        snapshot = self._registry.snapshot()
        results = tuple(self.verify_item(item, snapshot) for item in items)
        return BatchReport(
            batch_id=batch_id,
            policy_version=snapshot.version,
            results=results,
        )

    def verify_item(
        self, item: BatchItem, snapshot: IdentityPolicySnapshot
    ) -> ItemResult:
        """
        Verify one item against a pinned policy snapshot.

        Envelope verification and identity-policy verification are performed
        in that order and reported as distinct failure reasons.
        """
        presented = _presented_identity(item.bundle)

        # Phase 1: real cryptographic DSSE/Sigstore verification. Failure here
        # means the envelope cannot be trusted, so identity is never assessed.
        try:
            self._verifier.verify_dsse(item.bundle, _EnvelopeOnlyGate())
        except VerificationError as exc:
            _logger.debug("envelope verification failed for %s: %s", item.name, exc)
            return ItemResult(
                name=item.name,
                outcome=AdmissionOutcome.ENVELOPE_FAILED,
                claimed_identity=item.claimed_identity,
                policy_version=snapshot.version,
                presented_identity=presented,
                detail=str(exc),
            )

        # Phase 2: real identity-policy verification against the pinned list.
        issuer = snapshot.lookup(item.claimed_identity)
        if issuer is None:
            detail = (
                f"identity {item.claimed_identity!r} is not in the identity "
                f"policy (version {snapshot.version})"
            )
            outcome = AdmissionOutcome.IDENTITY_NOT_ALLOWED
        else:
            try:
                Identity(
                    identity=item.claimed_identity, issuer=issuer
                ).verify(item.bundle.signing_certificate)
                outcome = AdmissionOutcome.ALLOWED
                detail = None
            except VerificationError as exc:
                outcome = AdmissionOutcome.IDENTITY_NOT_ALLOWED
                detail = str(exc)

        return ItemResult(
            name=item.name,
            outcome=outcome,
            claimed_identity=item.claimed_identity,
            policy_version=snapshot.version,
            presented_identity=presented,
            detail=detail,
        )
