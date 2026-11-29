"""Approval delivery example: Compact JWS receipts vs. complete JSON JWS.

This module is runnable from the repository root::

    .venv/bin/python examples/approval_delivery.py

It is an application-level migration example, not part of josepy's public API.
The important boundary is provided by josepy itself: :meth:`josepy.jws.JWS.to_compact`
requires exactly one signature and requires ``alg`` to be in the protected
header.  Anything in the unprotected header is lost by compact serialization.
Consequently a compact receipt can represent one signature, while a general
JSON JWS (``{"payload": ..., "signatures": [...]}``) can retain every approval
signature and its protected claims.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

import josepy
from josepy import json_util, jwa, jwk, jws

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTDATA = REPO_ROOT / "tests" / "testdata"

# These are the claims that have to survive in a legacy receipt.  They are all
# protected, so Compact serialization cannot silently drop them.
REQUIRED_PROTECTED = frozenset(
    {
        "alg",
        "archive_id",
        "approval_id",
        "approval_version",
        "signer",
        "required_approvals",
        "release_sha256",
        "approval_set_sha256",
    }
)

LEGACY_FULL = "legacy-compact-full-approval"
LEGACY_PROJECTION = "legacy-compact-projection"
NEW_CHANNEL = "new-channel-json"
WAIT = "wait-for-new-channel"


class DeliveryError(Exception):
    """Base class for delivery-policy failures."""


class LegacyChannelBlocked(DeliveryError):
    """Raised when a compact receipt cannot preserve the required material."""


class ApprovalHeader(jws.Header):
    """Protected approval metadata carried by every signature."""

    archive_id: Optional[str] = json_util.field("archive_id", omitempty=True)
    approval_id: Optional[str] = json_util.field("approval_id", omitempty=True)
    approval_version: Optional[str] = json_util.field("approval_version", omitempty=True)
    signer: Optional[str] = json_util.field("signer", omitempty=True)
    required_approvals: Optional[int] = json_util.field("required_approvals", omitempty=True)
    release_sha256: Optional[str] = json_util.field("release_sha256", omitempty=True)
    approval_set_sha256: Optional[str] = json_util.field("approval_set_sha256", omitempty=True)


class ApprovalSignature(jws.Signature):
    """Signature type carrying :class:`ApprovalHeader` metadata."""

    # Signature's own slots must be repeated in the subclass; otherwise the
    # metaclass would only expose newly declared fields and lose ``combined``.
    __slots__ = ("combined",)
    header_cls = ApprovalHeader
    header: ApprovalHeader = json_util.field(
        "header", omitempty=True, default=ApprovalHeader(), decoder=ApprovalHeader.from_json
    )


class ApprovalJWS(jws.JWS):
    """JWS type used for both the complete archive record and compact receipts."""

    __slots__ = ("payload", "signatures")
    signature_cls = ApprovalSignature


@dataclass(frozen=True)
class ApprovalRequest:
    """An approval identity declared before any signature is produced."""

    approval_id: str
    signer: str


@dataclass(frozen=True)
class Approval:
    """A signature plus the approval identity it was produced for."""

    request: ApprovalRequest
    signature: ApprovalSignature


@dataclass(frozen=True)
class LegacyReceipt:
    """A compact receipt and a statement of what it can prove."""

    compact: bytes
    archive_id: str
    approval_id: str
    approval_version: str
    signer: str
    approval_set_sha256: str
    complete: bool


@dataclass(frozen=True)
class ApprovalRecord:
    """Result of verifying one signature in one archive version."""

    approval_id: str
    approval_version: str
    signer: str
    signature_valid: bool
    claims_valid: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class VersionReview:
    """Independent verification result for one archive version."""

    archive_id: str
    approval_version: str
    required_approvals: int
    records: tuple[ApprovalRecord, ...]

    @property
    def complete(self) -> bool:
        return len(self.records) == self.required_approvals and all(
            record.signature_valid and record.claims_valid for record in self.records
        )


@dataclass(frozen=True)
class DeliveryPlan:
    """What may be generated for a release, and why."""

    mode: str
    archive_json: Optional[str]
    receipts: tuple[LegacyReceipt, ...]
    complete_conditions_channel: str
    reasons: tuple[str, ...]


def canonical_json(value: Any) -> bytes:
    """Canonical JSON bytes used for approval-set and release digests."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def payload_sha256(payload: bytes) -> str:
    """Digest binding an approval to the exact release payload."""

    return hashlib.sha256(payload).hexdigest()


def approval_set_digest(
    archive_id: str,
    approval_version: str,
    required_approvals: int,
    requests: Sequence[ApprovalRequest],
) -> str:
    """Digest of the complete intended approval set for one version.

    Every signature for a version carries this digest.  A legacy receipt can
    therefore point at the complete archive set even though the receipt itself
    contains only one signature.
    """

    normalized = sorted((request.approval_id, request.signer) for request in requests)
    material = {
        "archive_id": archive_id,
        "approval_version": approval_version,
        "required_approvals": required_approvals,
        "approvals": [
            {"approval_id": approval_id, "signer": signer} for approval_id, signer in normalized
        ],
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def _protected_header(signature: ApprovalSignature) -> ApprovalHeader:
    if not signature.protected:
        raise LegacyChannelBlocked("signature has no protected header")
    return ApprovalHeader.json_loads(signature.protected)


def _assert_approval_claims(bundle: "ApprovalBundle", approval: Approval) -> ApprovalHeader:
    """Check one signature's protected claims against this version."""

    header = _protected_header(approval.signature)
    if header.archive_id != bundle.archive_id:
        raise DeliveryError("approval is bound to a different archive")
    if header.approval_version != bundle.approval_version:
        raise DeliveryError("approval is bound to a different approval version")
    if header.required_approvals != bundle.required_approvals:
        raise DeliveryError("approval is bound to a different approval policy")
    if header.release_sha256 != payload_sha256(bundle.payload):
        raise DeliveryError("approval is bound to a different release payload")
    if header.approval_set_sha256 != bundle.approval_set_sha256:
        raise DeliveryError("approval is bound to a different approval set")
    return header


@dataclass(frozen=True)
class ApprovalBundle:
    """All signatures for one release version, plus their archive identity."""

    archive_id: str
    approval_version: str
    required_approvals: int
    payload: bytes
    approvals: tuple[Approval, ...]

    def __post_init__(self) -> None:
        if len(self.approvals) != self.required_approvals:
            raise DeliveryError(
                "archive has {0} signatures, policy requires {1}".format(
                    len(self.approvals), self.required_approvals
                )
            )
        signers = [approval.request.signer for approval in self.approvals]
        if len(set(signers)) != len(signers):
            raise DeliveryError("independent approvals must use distinct signers")

    def require_consistent_claims(self) -> None:
        """Fail fast while producing a new bundle.

        Loading archived material deliberately skips this check: verification
        must report per-signature failures instead of rejecting the record.
        """

        for approval in self.approvals:
            _assert_approval_claims(self, approval)

    @property
    def approval_set_sha256(self) -> str:
        return approval_set_digest(
            self.archive_id,
            self.approval_version,
            self.required_approvals,
            [approval.request for approval in self.approvals],
        )

    def jws(self) -> ApprovalJWS:
        """Complete JSON JWS containing every signature for this version."""

        return ApprovalJWS(
            payload=self.payload,
            signatures=tuple(approval.signature for approval in self.approvals),
        )

    def archive_json(self) -> str:
        """General JSON JWS serialization (never a compact projection)."""

        # Force the non-flat form even for one signature so the archive has a
        # stable shape: payload + signatures[].
        return json.dumps(
            self.jws().to_partial_json(flat=False),
            default=ApprovalJWS.json_dump_default,
            sort_keys=True,
            indent=2,
        )

    def legacy_receipt(
        self, approval: Approval, *, allow_projection: bool = False
    ) -> LegacyReceipt:
        """Create a compact receipt from one signature.

        ``allow_projection`` permits a receipt for one signature of a release
        that requires multiple approvals.  Such a receipt is traceable through
        ``approval_set_sha256`` but is not, by itself, proof of the complete
        approval condition.
        """

        if approval not in self.approvals:
            raise LegacyChannelBlocked("approval is not part of this archive version")
        if self.required_approvals != 1 and not allow_projection:
            raise LegacyChannelBlocked(
                "compact receipt cannot carry {0} approvals".format(self.required_approvals)
            )

        try:
            header = _assert_approval_claims(self, approval)
        except DeliveryError as error:
            raise LegacyChannelBlocked(str(error)) from error
        missing = REQUIRED_PROTECTED.difference(header.not_omitted())
        if missing:
            raise LegacyChannelBlocked(
                "required claims are not protected: {0}".format(", ".join(sorted(missing)))
            )
        # Anything in the unprotected header is silently discarded by
        # Compact serialization.  For a receipt, do not permit hidden claims.
        if approval.signature.header.not_omitted():
            raise LegacyChannelBlocked("unprotected header would be lost in compact form")

        complete = self.required_approvals == 1
        single = ApprovalJWS(payload=self.payload, signatures=(approval.signature,))
        try:
            compact = single.to_compact()
        except AssertionError as error:  # pragma: no cover - guarded above
            raise LegacyChannelBlocked("josepy rejected compact serialization") from error

        return LegacyReceipt(
            compact=compact,
            archive_id=str(header.archive_id),
            approval_id=str(header.approval_id),
            approval_version=str(header.approval_version),
            signer=str(header.signer),
            approval_set_sha256=str(header.approval_set_sha256),
            complete=complete,
        )

    def review(self, keyring: Mapping[str, jwk.JWK]) -> VersionReview:
        """Verify each signature independently, without merging by payload."""

        records = []
        for approval in self.approvals:
            reasons = []
            try:
                header = _protected_header(approval.signature)
            except DeliveryError as error:
                records.append(
                    ApprovalRecord(
                        approval_id=approval.request.approval_id,
                        approval_version=self.approval_version,
                        signer=approval.request.signer,
                        signature_valid=False,
                        claims_valid=False,
                        reasons=(str(error),),
                    )
                )
                continue

            claims_valid = True
            if header.required_approvals != self.required_approvals:
                claims_valid = False
                reasons.append("approval policy does not match archive")
            if header.approval_set_sha256 != self.approval_set_sha256:
                claims_valid = False
                reasons.append("approval-set digest does not match archive")
            if header.release_sha256 != payload_sha256(self.payload):
                claims_valid = False
                reasons.append("release digest does not match archive payload")
            if header.archive_id != self.archive_id:
                claims_valid = False
                reasons.append("archive id does not match")
            if header.approval_version != self.approval_version:
                claims_valid = False
                reasons.append("approval version does not match")
            if header.approval_id != approval.request.approval_id:
                claims_valid = False
                reasons.append("approval id does not match its declaration")
            if header.signer != approval.request.signer:
                claims_valid = False
                reasons.append("signer does not match its declaration")

            key = keyring.get(approval.request.signer)
            signature_valid = False
            if key is None:
                reasons.append("no public key for signer {0}".format(approval.request.signer))
            else:
                try:
                    signature_valid = approval.signature.verify(self.payload, key.public_key())
                except Exception as error:  # pragma: no cover - defensive
                    reasons.append("signature verification failed: {0}".format(error))
                if not signature_valid:
                    reasons.append("signature is invalid")

            records.append(
                ApprovalRecord(
                    approval_id=str(header.approval_id),
                    approval_version=str(header.approval_version),
                    signer=str(header.signer),
                    signature_valid=signature_valid,
                    claims_valid=claims_valid,
                    reasons=tuple(reasons),
                )
            )

        return VersionReview(
            archive_id=self.archive_id,
            approval_version=self.approval_version,
            required_approvals=self.required_approvals,
            records=tuple(records),
        )


def build_bundle(
    payload: bytes,
    keyring: Mapping[str, jwk.JWK],
    *,
    archive_id: str,
    approval_version: str,
    required_approvals: int,
    requests: Sequence[ApprovalRequest],
) -> ApprovalBundle:
    """Sign every requested approval and return one complete version bundle."""

    if len(requests) != required_approvals:
        raise DeliveryError(
            "declared {0} approval requests, policy requires {1}".format(
                len(requests), required_approvals
            )
        )
    signers = [request.signer for request in requests]
    if len(set(signers)) != len(signers):
        raise DeliveryError("independent approvals must use distinct signers")

    set_digest = approval_set_digest(archive_id, approval_version, required_approvals, requests)
    payload_digest = payload_sha256(payload)
    approvals = []
    for request in requests:
        key = keyring.get(request.signer)
        if key is None:
            raise DeliveryError("no signing key for signer {0}".format(request.signer))
        signature = ApprovalSignature.sign(
            payload=payload,
            key=key,
            alg=jwa.RS256,
            include_jwk=False,
            protect=REQUIRED_PROTECTED,
            archive_id=archive_id,
            approval_id=request.approval_id,
            approval_version=approval_version,
            signer=request.signer,
            required_approvals=required_approvals,
            release_sha256=payload_digest,
            approval_set_sha256=set_digest,
        )
        approvals.append(Approval(request=request, signature=signature))

    bundle = ApprovalBundle(
        archive_id=archive_id,
        approval_version=approval_version,
        required_approvals=required_approvals,
        payload=payload,
        approvals=tuple(approvals),
    )
    bundle.require_consistent_claims()
    return bundle


class ArchiveStore:
    """Version-keyed archive in the example.

    Version attribution is explicit: the key is ``(archive_id,
    approval_version)``.  The release payload digest is deliberately *not* a
    key, because the same payload may be re-approved under a later version.
    """

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ApprovalBundle] = {}

    def put(self, bundle: ApprovalBundle) -> None:
        key = (bundle.archive_id, bundle.approval_version)
        if key in self._records:
            raise DeliveryError("duplicate archive version {0}".format(key))
        self._records[key] = bundle

    def bundles(self) -> tuple[ApprovalBundle, ...]:
        return tuple(self._records[key] for key in sorted(self._records))

    def review(self, keyring: Mapping[str, jwk.JWK]) -> tuple[VersionReview, ...]:
        """Re-review every version independently, newest version per record."""

        return tuple(bundle.review(keyring) for bundle in self.bundles())


def plan_delivery(
    bundle: ApprovalBundle,
    *,
    archive_stored: bool,
    consumer_requires_complete: bool = False,
    new_channel_available: bool = False,
) -> DeliveryPlan:
    """Choose the delivery channel for one archived version.

    - One-approval releases may use a complete legacy compact receipt.
    - Multi-approval releases may use per-signer compact projections only when
      the archive JSON is stored and the consumer accepts a projection.
    - If the consumer needs complete conditions in the artifact, the legacy
      channel is insufficient.  Use the approved new channel, or wait.
    """

    if not archive_stored:
        return DeliveryPlan(
            mode=WAIT,
            archive_json=None,
            receipts=(),
            complete_conditions_channel="archive-json",
            reasons=("full JSON archive is not stored; receipts cannot trace it",),
        )

    archive_json = bundle.archive_json()
    if bundle.required_approvals == 1:
        receipt = bundle.legacy_receipt(bundle.approvals[0])
        return DeliveryPlan(
            mode=LEGACY_FULL,
            archive_json=archive_json,
            receipts=(receipt,),
            complete_conditions_channel="legacy-compact-and-archive-json",
            reasons=("one signature; compact preserves the protected receipt claims",),
        )

    if not consumer_requires_complete:
        receipts = tuple(
            bundle.legacy_receipt(approval, allow_projection=True) for approval in bundle.approvals
        )
        return DeliveryPlan(
            mode=LEGACY_PROJECTION,
            archive_json=archive_json,
            receipts=receipts,
            complete_conditions_channel="archive-json",
            reasons=(
                "compact carries one signature per legacy consumer",
                "complete approval conditions remain only in archive JSON",
            ),
        )

    if not new_channel_available:
        return DeliveryPlan(
            mode=WAIT,
            archive_json=archive_json,
            receipts=(),
            complete_conditions_channel="approved-new-channel",
            reasons=(
                "legacy compact cannot carry all {0} approvals".format(bundle.required_approvals),
                "wait for the approved new channel",
            ),
        )

    return DeliveryPlan(
        mode=NEW_CHANNEL,
        archive_json=archive_json,
        receipts=(),
        complete_conditions_channel="approved-new-channel",
        reasons=("complete conditions are delivered through the approved new channel",),
    )


def load_test_key(name: str) -> jwk.JWK:
    """Load one of the repository's local test keys."""

    return jwk.JWK.load((TESTDATA / name).read_bytes())


def demo() -> str:
    """Run the local one-signature, two-signature, and version-update checks."""

    keyring = {
        "approver-a": load_test_key("rsa1024_key.pem"),
        "approver-b": load_test_key("rsa2048_key.pem"),
    }
    payload = canonical_json({"release": "rel-2026-11", "artifact": "sha256:abc123"})

    # A release that requires one approval: the old compact convention is
    # lossless for the receipt because there is exactly one signature.
    one_request = (ApprovalRequest("approval-one", "approver-a"),)
    one = build_bundle(
        payload,
        keyring,
        archive_id="archive-rel-2026-11",
        approval_version="v1",
        required_approvals=1,
        requests=one_request,
    )
    one_plan = plan_delivery(one, archive_stored=True)
    assert one_plan.mode == LEGACY_FULL
    assert one_plan.receipts[0].complete is True
    compact_one = one_plan.receipts[0].compact
    assert compact_one.count(b".") == 2
    parsed_one = ApprovalJWS.from_compact(compact_one)
    assert parsed_one.verify(keyring["approver-a"].public_key())
    assert parsed_one.payload == payload
    parsed_header = ApprovalHeader.json_loads(parsed_one.signature.protected)
    assert parsed_header.approval_set_sha256 == one_plan.receipts[0].approval_set_sha256
    assert parsed_header.archive_id == one_plan.receipts[0].archive_id

    # Two independent approvals: each signature is valid, but compact can only
    # carry one.  The full archive retains both signatures and both protected
    # headers.
    two_requests = (
        ApprovalRequest("approval-two-a", "approver-a"),
        ApprovalRequest("approval-two-b", "approver-b"),
    )
    two = build_bundle(
        payload,
        keyring,
        archive_id="archive-rel-2026-11",
        approval_version="v2",
        required_approvals=2,
        requests=two_requests,
    )
    two_plan = plan_delivery(two, archive_stored=True)
    assert two_plan.mode == LEGACY_PROJECTION
    assert len(two_plan.receipts) == 2
    assert all(receipt.complete is False for receipt in two_plan.receipts)
    archive_two = ApprovalJWS.json_loads(two_plan.archive_json)
    assert len(archive_two.signatures) == 2
    # No JWK is embedded and no single key represents both approvers, so the
    # one-key convenience verifier cannot verify the whole archive.  Each
    # signature must be checked with its own signer's key (see review()).
    try:
        archive_two.verify()
    except josepy.Error:
        pass
    else:  # pragma: no cover
        raise AssertionError("multi-signature archive should require per-signer keys")
    two_review = two.review(keyring)
    assert two_review.complete is True
    assert len(two_review.records) == 2
    try:
        two.legacy_receipt(two.approvals[0])
    except LegacyChannelBlocked:
        pass
    else:  # pragma: no cover
        raise AssertionError("two-signature compact should be blocked")

    # If the consumer demands complete conditions, the legacy receipt is not
    # enough.  Without the approved new channel, the queue must wait.
    wait_plan = plan_delivery(two, archive_stored=True, consumer_requires_complete=True)
    assert wait_plan.mode == WAIT
    new_plan = plan_delivery(
        two,
        archive_stored=True,
        consumer_requires_complete=True,
        new_channel_available=True,
    )
    assert new_plan.mode == NEW_CHANNEL

    # Same payload, updated approval version.  The archive keys by version, not
    # by payload digest, so both version records remain available for review.
    updated_requests = (ApprovalRequest("approval-updated", "approver-a"),)
    updated = build_bundle(
        payload,
        keyring,
        archive_id="archive-rel-2026-11",
        approval_version="v3",
        required_approvals=1,
        requests=updated_requests,
    )
    store = ArchiveStore()
    for bundle in (one, two, updated):
        store.put(bundle)
    reviews = store.review(keyring)
    assert [review.approval_version for review in reviews] == ["v1", "v2", "v3"]
    assert all(review.complete for review in reviews)
    assert len({review.records[0].approval_id for review in reviews}) == 3

    return "\n".join(
        [
            "one-approval: {0} receipts, compact dots={1}, receipt.complete={2}".format(
                len(one_plan.receipts), compact_one.count(b"."), one_plan.receipts[0].complete
            ),
            "two-approval: archive signatures={0}, per-signer receipts={1}, complete={2}".format(
                len(archive_two.signatures), len(two_plan.receipts), two_review.complete
            ),
            "two-approval/consumer-needs-complete: {0}".format(wait_plan.mode),
            "same-payload versions: {0}".format(
                ", ".join(review.approval_version for review in reviews)
            ),
        ]
    )


def main() -> int:
    print(demo())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
