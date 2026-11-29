"""Threshold (multi-signature) confirmation against a signer roster.

A JWS may carry signatures produced by several keys.  :func:`verify_quorum`
answers a different question than :meth:`josepy.jws.JWS.verify`: not "did
every signature verify?", but "how many *independent, authorized* signers
produced a valid signature?".

The roster is the authority.  A signature is attributed to a roster entry by
the public key that actually verifies it, not by the ``kid`` header alone.
Key identity is the JWK thumbprint from :meth:`josepy.jwk.JWK.thumbprint`, so
a key registered under two names during a rotation still counts as one
authorization.  Transitional keys count, retired keys never do; a valid
signature under retired material leaves a :class:`RetiredReceipt` instead.

Example::

    roster = QuorumRoster(
        entries=(
            RosterEntry("custodian-a-2025", key_a.public_key()),
            RosterEntry("custodian-a-2026", key_a.public_key()),
            RosterEntry("custodian-b", key_b.public_key()),
        ),
        threshold=2,
    )
    result = jws.verify_quorum(roster)
    assert result.satisfied
    assert result.signature_count == 3
    assert result.independent_count == 2

The distinction between :attr:`QuorumResult.signature_count` and
:attr:`QuorumResult.independent_count` is deliberate: several signatures made
with one key are several signature events but a single authorization.

"""

from __future__ import annotations

import enum
import hashlib
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Sequence, Tuple

from josepy import b64, jwk as jwk_mod

if TYPE_CHECKING:
    from josepy.jws import JWS, Signature

logger = logging.getLogger(__name__)


class KeyStatus(enum.StrEnum):
    """Lifecycle state of a key listed in a roster."""

    ACTIVE = "active"
    TRANSITIONAL = "transitional"
    RETIRED = "retired"

    @property
    def authorizes(self) -> bool:
        """Whether signatures made with this key may count toward a quorum."""
        return self is not KeyStatus.RETIRED


class FindingReason(enum.StrEnum):
    """Outcome recorded for a single JWS signature."""

    COUNTED = "counted"
    DUPLICATE_KEY = "duplicate_key"
    RETIRED_KEY = "retired_key"
    UNREGISTERED_KEY = "unregistered_key"
    KEY_ID_MISMATCH = "key_id_mismatch"
    UNKNOWN_KEY_ID = "unknown_key_id"
    INVALID_SIGNATURE = "invalid_signature"


@dataclass(frozen=True)
class RosterEntry:
    """A single registered name for a key.

    :param str name: Registered signer name (for example the ``kid`` value).
    :param josepy.jwk.JWK jwk: Public key registered under ``name``.  Private
        keys are accepted and compared by their public part.
    :param KeyStatus status: Lifecycle state of the key.

    Several entries may reference the same key under different names.  They
    are treated as aliases of one identity for quorum counting.
    """

    name: str
    jwk: jwk_mod.JWK
    status: KeyStatus = KeyStatus.ACTIVE

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("Roster entry name must be a non-empty string")
        if not isinstance(self.jwk, jwk_mod.JWK):
            raise TypeError("Roster entry key must be a josepy.jwk.JWK instance")
        object.__setattr__(self, "status", KeyStatus(self.status))

    def thumbprint(self) -> bytes:
        """Retrieve the key identity used for de-duplication."""
        return self.jwk.public_key().thumbprint()


@dataclass(frozen=True)
class QuorumRoster:
    """A list of authorized signers and the number of independent ones needed.

    :param tuple entries: :class:`RosterEntry` objects.  Names must be unique;
        the same key may occur more than once under different names.
    :param int threshold: Number of distinct authorized keys required.

    Raises :class:`ValueError` or :class:`TypeError` for an inconsistent
    roster.  A threshold larger than the roster is allowed; the result simply
    cannot be satisfied.
    """

    entries: Tuple[RosterEntry, ...]
    threshold: int

    def __post_init__(self) -> None:
        entries = tuple(self.entries)
        object.__setattr__(self, "entries", entries)
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int):
            raise TypeError("Quorum threshold must be an integer")
        if self.threshold < 1:
            raise ValueError("Quorum threshold must be at least 1")

        names = set()
        for entry in entries:
            if not isinstance(entry, RosterEntry):
                raise TypeError("Quorum roster entries must be RosterEntry instances")
            if entry.name in names:
                raise ValueError("Duplicate roster name: {0!r}".format(entry.name))
            names.add(entry.name)

    def verify(self, jws: "JWS", *, threshold: Optional[int] = None) -> "QuorumResult":
        """Confirm ``jws`` against this roster.

        Equivalent to :func:`verify_quorum`; provided for call-site clarity.
        """
        return verify_quorum(jws, self, threshold=threshold)


@dataclass(frozen=True)
class SignatureFinding:
    """Per-signature identity and decision, for caller inspection.

    :param int index: Position of the signature in ``JWS.signatures``.
    :param bool signature_valid: Whether the signature is cryptographically
        valid under the key identified by :attr:`key_thumbprint`.
    :param bool counted: Whether this signature contributed a new independent
        authorization to the quorum.
    :param FindingReason reason: Why the signature was or was not counted.
    :param tuple registered_names: Registered roster names for the actual (or,
        when invalid, declared) key.
    :param bytes key_thumbprint: Thumbprint of the key that verified the
        signature.  ``None`` when no key verified it.
    :param KeyStatus key_status: Roster status of :attr:`key_thumbprint`.
    :param str key_id: ``kid`` value declared in the signature header.
    :param bytes declared_thumbprint: Thumbprint of an embedded ``jwk``
        header, if one was present.
    :param str algorithm: JOSE algorithm name used by the signature.

    :attr:`key_id` and :attr:`declared_thumbprint` describe what the signature
    claimed; :attr:`key_thumbprint` and :attr:`registered_names` describe what
    the roster verification actually established.
    """

    index: int
    signature_valid: bool
    counted: bool
    reason: FindingReason
    registered_names: Tuple[str, ...] = ()
    key_thumbprint: Optional[bytes] = None
    key_status: Optional[KeyStatus] = None
    key_id: Optional[str] = None
    declared_thumbprint: Optional[bytes] = None
    algorithm: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason", FindingReason(self.reason))
        object.__setattr__(self, "registered_names", tuple(self.registered_names))
        if self.key_status is not None:
            object.__setattr__(self, "key_status", KeyStatus(self.key_status))
        if self.algorithm is not None:
            object.__setattr__(self, "algorithm", str(self.algorithm))

    @property
    def identity(self) -> Optional[str]:
        """Primary registered name for the key, if the roster matched one."""
        return self.registered_names[0] if self.registered_names else None

    @property
    def key_thumbprint_b64(self) -> Optional[str]:
        """JOSE Base64 representation of :attr:`key_thumbprint`."""
        if self.key_thumbprint is None:
            return None
        return b64.b64encode(self.key_thumbprint).decode("ascii")


@dataclass(frozen=True)
class RetiredReceipt:
    """Historical record left by a valid signature under retired material."""

    index: int
    key_thumbprint: bytes
    registered_names: Tuple[str, ...]
    algorithm: Optional[str] = None
    key_id: Optional[str] = None
    payload_sha256: bytes = b""
    signature_sha256: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "registered_names", tuple(self.registered_names))

    @property
    def key_thumbprint_b64(self) -> str:
        """JOSE Base64 representation of :attr:`key_thumbprint`."""
        return b64.b64encode(self.key_thumbprint).decode("ascii")


@dataclass(frozen=True)
class QuorumResult:
    """Outcome of a threshold confirmation.

    :param int threshold: Number of independent authorizations required.
    :param int signature_count: Number of signatures examined.
    :param int valid_signature_count: Number of cryptographically valid
        signatures, including duplicates, unregistered and retired keys.
    :param int independent_count: Number of distinct authorized keys counted.
    :param tuple findings: One :class:`SignatureFinding` per signature.
    :param tuple retired_receipts: Historical records for valid signatures
        under retired keys.
    :param bytes payload_sha256: SHA-256 digest of the signed payload.
    """

    threshold: int
    signature_count: int
    valid_signature_count: int
    independent_count: int
    findings: Tuple[SignatureFinding, ...]
    retired_receipts: Tuple[RetiredReceipt, ...] = ()
    payload_sha256: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "retired_receipts", tuple(self.retired_receipts))

    @property
    def satisfied(self) -> bool:
        """Whether enough independent authorized keys signed."""
        return self.independent_count >= self.threshold

    @property
    def missing(self) -> int:
        """How many additional independent authorizations are needed."""
        return max(0, self.threshold - self.independent_count)

    @property
    def counted_findings(self) -> Tuple[SignatureFinding, ...]:
        """Findings that contributed an independent authorization."""
        return tuple(finding for finding in self.findings if finding.counted)

    @property
    def counted_names(self) -> Tuple[str, ...]:
        """Registered names of the keys that satisfied the quorum."""
        return tuple(
            finding.identity
            for finding in self.counted_findings
            if finding.identity is not None
        )

    @property
    def unauthorized_findings(self) -> Tuple[SignatureFinding, ...]:
        """Findings that did not contribute, for rejection reporting."""
        return tuple(finding for finding in self.findings if not finding.counted)

    @property
    def independent_thumbprints(self) -> Tuple[bytes, ...]:
        """Thumbprints of the distinct keys that were counted."""
        thumbprints: List[bytes] = []
        for finding in self.counted_findings:
            if finding.key_thumbprint is not None and finding.key_thumbprint not in thumbprints:
                thumbprints.append(finding.key_thumbprint)
        return tuple(thumbprints)

    def finding(self, index: int) -> SignatureFinding:
        """Retrieve the finding for a signature position."""
        for finding in self.findings:
            if finding.index == index:
                return finding
        raise KeyError(index)


@dataclass(frozen=True)
class _KeyGroup:
    """All roster names that reference the same physical key."""

    jwk: jwk_mod.JWK
    names: Tuple[str, ...]
    thumbprint: bytes
    status: KeyStatus


def _group_entries(entries: Iterable[RosterEntry]) -> Tuple[_KeyGroup, ...]:
    groups: List[_KeyGroup] = []
    index: Dict[bytes, int] = {}
    for entry in entries:
        thumbprint = entry.thumbprint()
        position = index.get(thumbprint)
        if position is None:
            index[thumbprint] = len(groups)
            groups.append(
                _KeyGroup(
                    jwk=entry.jwk,
                    names=(entry.name,),
                    thumbprint=thumbprint,
                    status=entry.status,
                )
            )
            continue

        group = groups[position]
        names = group.names + (entry.name,)
        statuses = {group.status, entry.status}
        if KeyStatus.ACTIVE in statuses:
            status = KeyStatus.ACTIVE
        elif KeyStatus.TRANSITIONAL in statuses:
            status = KeyStatus.TRANSITIONAL
        else:
            status = KeyStatus.RETIRED
        groups[position] = _KeyGroup(
            jwk=group.jwk, names=names, thumbprint=thumbprint, status=status
        )
    return tuple(groups)


def _try_verify(signature: "Signature", payload: bytes, key: jwk_mod.JWK) -> bool:
    try:
        return bool(signature.verify(payload, key=key.public_key()))
    except Exception as error:  # malformed or wrong-type material must not abort the check
        logger.debug("Signature verification with roster key failed: %s", error)
        return False


def _thumbprint_or_none(jwk: Optional[jwk_mod.JWK]) -> Optional[bytes]:
    if jwk is None:
        return None
    try:
        return jwk.public_key().thumbprint()
    except Exception as error:  # pragma: no cover - defensive, JWK is already decoded
        logger.debug("Could not derive embedded key thumbprint: %s", error)
        return None


def _finding(
    *,
    index: int,
    signature_valid: bool,
    counted: bool,
    reason: FindingReason,
    names: Sequence[str] = (),
    thumbprint: Optional[bytes] = None,
    status: Optional[KeyStatus] = None,
    key_id: Optional[str] = None,
    declared_thumbprint: Optional[bytes] = None,
    algorithm: Optional[str] = None,
) -> SignatureFinding:
    return SignatureFinding(
        index=index,
        signature_valid=signature_valid,
        counted=counted,
        reason=reason,
        registered_names=tuple(names),
        key_thumbprint=thumbprint,
        key_status=status,
        key_id=key_id,
        declared_thumbprint=declared_thumbprint,
        algorithm=algorithm,
    )


def _classify(
    index: int,
    signature: "Signature",
    payload: bytes,
    groups: Tuple[_KeyGroup, ...],
    by_name: Dict[str, _KeyGroup],
    counted: set[bytes],
    payload_sha256: bytes,
    receipts: List[RetiredReceipt],
) -> SignatureFinding:
    header = signature.combined
    algorithm = header.alg.name if header.alg is not None else None
    key_id = header.kid
    declared_thumbprint = _thumbprint_or_none(header.jwk)

    # Try keys the header actually points at first, then fall back to the
    # whole roster.  Attribution is always decided by which key verifies.
    declared_groups: List[_KeyGroup] = []
    declared_set: set[bytes] = set()
    if declared_thumbprint is not None:
        for candidate in groups:
            if candidate.thumbprint == declared_thumbprint:
                declared_groups.append(candidate)
                declared_set.add(candidate.thumbprint)
                break
    if key_id is not None:
        group = by_name.get(key_id)
        if group is not None and group.thumbprint not in declared_set:
            declared_groups.append(group)
            declared_set.add(group.thumbprint)

    actual: Optional[_KeyGroup] = None
    for group in declared_groups:
        if _try_verify(signature, payload, group.jwk):
            actual = group
            break
    if actual is None:
        for group in groups:
            if group.thumbprint in declared_set:
                continue
            if _try_verify(signature, payload, group.jwk):
                actual = group
                break

    if actual is not None:
        # The signature is cryptographically valid under a roster key.  It is
        # only considered authorized if its declared identity (if any) points
        # at that same key identity.
        if declared_thumbprint is not None and declared_thumbprint != actual.thumbprint:
            return _finding(
                index=index,
                signature_valid=True,
                counted=False,
                reason=FindingReason.KEY_ID_MISMATCH,
                names=actual.names,
                thumbprint=actual.thumbprint,
                status=actual.status,
                key_id=key_id,
                declared_thumbprint=declared_thumbprint,
                algorithm=algorithm,
            )
        if key_id is not None and key_id not in by_name:
            return _finding(
                index=index,
                signature_valid=True,
                counted=False,
                reason=FindingReason.UNKNOWN_KEY_ID,
                names=actual.names,
                thumbprint=actual.thumbprint,
                status=actual.status,
                key_id=key_id,
                declared_thumbprint=declared_thumbprint,
                algorithm=algorithm,
            )
        if key_id is not None and key_id not in actual.names:
            return _finding(
                index=index,
                signature_valid=True,
                counted=False,
                reason=FindingReason.KEY_ID_MISMATCH,
                names=actual.names,
                thumbprint=actual.thumbprint,
                status=actual.status,
                key_id=key_id,
                declared_thumbprint=declared_thumbprint,
                algorithm=algorithm,
            )

        if actual.status is KeyStatus.RETIRED:
            receipts.append(
                RetiredReceipt(
                    index=index,
                    key_thumbprint=actual.thumbprint,
                    registered_names=actual.names,
                    algorithm=algorithm,
                    key_id=key_id,
                    payload_sha256=payload_sha256,
                    signature_sha256=hashlib.sha256(signature.signature).digest(),
                )
            )
            return _finding(
                index=index,
                signature_valid=True,
                counted=False,
                reason=FindingReason.RETIRED_KEY,
                names=actual.names,
                thumbprint=actual.thumbprint,
                status=actual.status,
                key_id=key_id,
                declared_thumbprint=declared_thumbprint,
                algorithm=algorithm,
            )

        if actual.thumbprint in counted:
            return _finding(
                index=index,
                signature_valid=True,
                counted=False,
                reason=FindingReason.DUPLICATE_KEY,
                names=actual.names,
                thumbprint=actual.thumbprint,
                status=actual.status,
                key_id=key_id,
                declared_thumbprint=declared_thumbprint,
                algorithm=algorithm,
            )

        counted.add(actual.thumbprint)
        return _finding(
            index=index,
            signature_valid=True,
            counted=True,
            reason=FindingReason.COUNTED,
            names=actual.names,
            thumbprint=actual.thumbprint,
            status=actual.status,
            key_id=key_id,
            declared_thumbprint=declared_thumbprint,
            algorithm=algorithm,
        )

    # No roster key verified the signature.  If the header carried its own
    # key and that key verifies, the signature is genuine but unregistered.
    embedded = header.jwk
    if embedded is not None and _try_verify(signature, payload, embedded):
        return _finding(
            index=index,
            signature_valid=True,
            counted=False,
            reason=FindingReason.UNREGISTERED_KEY,
            thumbprint=declared_thumbprint,
            key_id=key_id,
            declared_thumbprint=declared_thumbprint,
            algorithm=algorithm,
        )

    if key_id is not None and key_id not in by_name:
        return _finding(
            index=index,
            signature_valid=False,
            counted=False,
            reason=FindingReason.UNKNOWN_KEY_ID,
            key_id=key_id,
            declared_thumbprint=declared_thumbprint,
            algorithm=algorithm,
        )

    declared_group = by_name.get(key_id) if key_id is not None else None
    return _finding(
        index=index,
        signature_valid=False,
        counted=False,
        reason=FindingReason.INVALID_SIGNATURE,
        names=declared_group.names if declared_group is not None else (),
        thumbprint=declared_group.thumbprint if declared_group is not None else None,
        status=declared_group.status if declared_group is not None else None,
        key_id=key_id,
        declared_thumbprint=declared_thumbprint,
        algorithm=algorithm,
    )


def verify_quorum(
    jws: "JWS",
    roster: QuorumRoster,
    *,
    threshold: Optional[int] = None,
) -> QuorumResult:
    """Confirm a JWS against a signer roster and an independence threshold.

    Ordinary signature verification is unaffected; use
    :meth:`josepy.jws.JWS.verify` for the classic all-signatures check.

    :param JWS jws: JWS whose signatures are attributed to roster keys.
    :param QuorumRoster roster: Authorized signers and their key lifecycle.
    :param int threshold: Optional override of ``roster.threshold``.
    :returns: :class:`QuorumResult` with one finding per signature and
        receipts for retired material.

    A signature counts only if it is cryptographically valid under a key in
    the roster and that key's status is active or transitional.  Distinct
    roster names for the same physical key never count twice.  A valid
    signature under a fully retired key produces a
    :class:`RetiredReceipt` and does not contribute to the quorum.

    Raises :class:`TypeError` or :class:`ValueError` for an invalid roster or
    threshold argument.
    """
    if not isinstance(roster, QuorumRoster):
        raise TypeError("roster must be a QuorumRoster instance")
    if threshold is None:
        effective_threshold = roster.threshold
    else:
        if isinstance(threshold, bool) or not isinstance(threshold, int):
            raise TypeError("Quorum threshold must be an integer")
        if threshold < 1:
            raise ValueError("Quorum threshold must be at least 1")
        effective_threshold = threshold

    groups = _group_entries(roster.entries)
    by_name: Dict[str, _KeyGroup] = {
        name: group for group in groups for name in group.names
    }
    payload_sha256 = hashlib.sha256(jws.payload).digest()

    findings: List[SignatureFinding] = []
    receipts: List[RetiredReceipt] = []
    counted: set[bytes] = set()
    for index, signature in enumerate(jws.signatures):
        findings.append(
            _classify(
                index=index,
                signature=signature,
                payload=jws.payload,
                groups=groups,
                by_name=by_name,
                counted=counted,
                payload_sha256=payload_sha256,
                receipts=receipts,
            )
        )

    return QuorumResult(
        threshold=effective_threshold,
        signature_count=len(findings),
        valid_signature_count=sum(finding.signature_valid for finding in findings),
        independent_count=len(counted),
        findings=tuple(findings),
        retired_receipts=tuple(receipts),
        payload_sha256=payload_sha256,
    )
