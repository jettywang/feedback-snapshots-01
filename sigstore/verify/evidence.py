# Copyright 2026 The Sigstore Authors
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
Evidence returned by artifact verification entry points.

The admission service consumes two kinds of verification inputs:

* artifact content read from a stream (or already buffered as bytes), and
* an artifact digest supplied by a separate, registered verification
  component.

Those inputs produce different evidence. A successful signature check over
a supplied digest says nothing about whether the artifact's bytes were ever
read, so two facts are recorded independently:

* `DigestClaim` records the digest and the scope its supplier *declared* it
  to cover.
* `ContentRead` records whether bytes were actually read, where reading
  started, how many bytes were consumed and whether the read reached the end
  of the stream.

`VerificationEvidence` binds the signature, subject, trust configuration and
content scope that belong to a single verification call. Evidence objects
are never cached or shared between calls: the digest, certificate, log
entry, trusted root and byte coverage in one object all come from the same
`Verifier` invocation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sigstore.hashes import Hashed


class AdmissionDecision(StrEnum):
    """
    The admission conclusion supported by a verification call.

    Downstream admission code must inspect this rather than only checking
    whether a signature verification succeeded: a successful signature check
    can be based on the complete artifact, only on a digest supplied by a
    registered component, or on a read that never completed.
    """

    FULL_ARTIFACT = "full-artifact"
    """
    Every byte of the artifact was read and the signature was verified over
    the digest of those bytes.

    The artifact's byte zero is the stream's byte zero only when the read
    started at offset zero; use `VerificationEvidence.full_artifact_verified`
    to require that. A read from a non-zero cursor can still cover the whole
    artifact when the caller declares that the artifact begins at the cursor.
    """

    DECLARED_DIGEST = "declared-digest"
    """
    The signature was verified over a digest supplied by the caller. The
    digest's supplier may have declared that it covers the whole artifact,
    but no artifact content was read by this verification.
    """

    INDETERMINATE = "indeterminate"
    """
    No admission decision can be made because artifact content could not be
    read completely. The evidence records how far the read progressed and
    why it stopped; no signature verification is attempted in this case.
    """


class ContentScope(StrEnum):
    """
    The range of artifact content to which evidence applies.

    The scope is recorded on the evidence and bound to the same verification
    as the signature and trust material. A declared digest scope is
    deliberately separate from `ContentReadStatus`: a supplier may declare
    that its digest covers the whole artifact while no byte was read here.
    """

    WHOLE = "whole"
    """Content read from byte zero through the end of the stream."""

    FROM_CURSOR = "from-cursor"
    """
    Content read from a non-zero cursor position through the end of the
    stream. Every byte from that cursor was read, but earlier bytes were not
    observed.
    """

    NONE = "none"
    """No content was read and no digest scope was declared."""

    INCOMPLETE = "incomplete"
    """The read stopped before the end of the stream."""


class ContentReadStatus(StrEnum):
    """The outcome of an attempt to read artifact content."""

    COMPLETE = "complete"
    """The read reached the end of the stream."""

    PARTIAL = "partial"
    """Some bytes were read, but the read stopped before end-of-stream."""

    FAILED = "failed"
    """The reader raised an error before end-of-stream."""

    NOT_ATTEMPTED = "not-attempted"
    """No content was read; the caller supplied a digest instead."""


class DigestSource(StrEnum):
    """Where the digest bound to a verification came from."""

    COMPUTED = "computed"
    """The digest was computed from bytes read during this verification."""

    COMPUTED_PARTIAL = "computed-partial"
    """
    The digest covers only bytes read before a failed read. It is diagnostic
    data, not a claim about the complete artifact.
    """

    EXTERNAL = "external"
    """
    The digest was supplied by the caller on behalf of a trusted, registered
    verification component.
    """


@dataclass(frozen=True)
class ByteCoverage:
    """
    The byte range a read operation covered.

    `start` and `end` are absolute stream offsets and `end` is exclusive. A
    `start` of zero means the read observed the beginning of the stream.
    """

    start: int
    """Absolute offset of the first byte read."""

    end: int
    """Absolute offset one past the last byte read."""

    length: int
    """Number of bytes read."""

    complete: bool
    """Whether the read reached end-of-stream."""

    @property
    def from_origin(self) -> bool:
        """Return whether this range starts at the beginning of the stream."""
        return self.start == 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "complete": self.complete,
            "from_origin": self.from_origin,
        }


@dataclass(frozen=True)
class ContentRead:
    """
    An independent record of whether artifact content was actually read.

    This record is intentionally independent from `DigestClaim`: a digest
    can be verified while `status` is `NOT_ATTEMPTED`, and a failed read can
    leave a partial digest without supporting any admission decision.
    """

    status: ContentReadStatus
    """The outcome of the read attempt."""

    bytes_read: int
    """Number of bytes consumed from the reader."""

    start_offset: int | None = None
    """Absolute offset at which reading started, or `None` if not attempted."""

    coverage: ByteCoverage | None = None
    """The byte range covered by the read, if any."""

    reached_eof: bool = False
    """Whether the read reached end-of-stream without an error."""

    error: str | None = None
    """The reader error, if the read failed."""

    @property
    def attempted(self) -> bool:
        """Return whether any read was attempted."""
        return self.status is not ContentReadStatus.NOT_ATTEMPTED

    @property
    def complete(self) -> bool:
        """Return whether the read completed to end-of-stream."""
        return self.status is ContentReadStatus.COMPLETE

    @property
    def failed(self) -> bool:
        """Return whether the reader raised an error."""
        return self.status is ContentReadStatus.FAILED

    @property
    def partial(self) -> bool:
        """Return whether only part of the stream was read."""
        return self.status is ContentReadStatus.PARTIAL

    @property
    def scope(self) -> ContentScope:
        """Return the content scope implied by this read."""
        if self.status is ContentReadStatus.NOT_ATTEMPTED:
            return ContentScope.NONE
        if not self.complete:
            return ContentScope.INCOMPLETE
        if self.start_offset == 0:
            return ContentScope.WHOLE
        return ContentScope.FROM_CURSOR

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "status": self.status.value,
            "bytes_read": self.bytes_read,
            "start_offset": self.start_offset,
            "coverage": self.coverage.to_dict() if self.coverage else None,
            "reached_eof": self.reached_eof,
            "error": self.error,
        }


@dataclass(frozen=True)
class DigestClaim:
    """
    The digest bound to a verification and the scope its supplier declared.

    `declared_scope` describes what the digest is *claimed* to cover. It is
    recorded independently of `ContentRead`; a digest declared to cover the
    whole artifact does not imply that this verifier read the artifact.
    """

    digest: Hashed
    """The digest value used for signature verification."""

    source: DigestSource
    """Where the digest came from."""

    declared_scope: ContentScope
    """The content scope the digest supplier declared."""

    @property
    def hashed(self) -> Hashed:
        """Return the underlying `Hashed` value."""
        return self.digest

    @property
    def hex(self) -> str:
        """Return the hexadecimal digest value."""
        return self.digest.digest.hex()

    @property
    def algorithm(self) -> str:
        """Return the digest algorithm's string value."""
        return self.digest.algorithm.value

    @property
    def declared_full_artifact(self) -> bool:
        """Return whether the supplier declared the whole artifact covered."""
        return self.declared_scope is ContentScope.WHOLE

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "algorithm": self.digest.algorithm.value,
            "digest": self.digest.digest.hex(),
            "source": self.source.value,
            "declared_scope": self.declared_scope.value,
        }


@dataclass(frozen=True)
class SignatureBinding:
    """Signature material bound to a single verification."""

    digest: str
    """SHA-256 of the signature bytes."""

    certificate_fingerprint: str
    """SHA-256 of the signing certificate's DER encoding."""

    certificate_subject: str
    """The RFC 4514 string of the signing certificate's subject."""

    verified: bool
    """Whether a signing-key verification call was made and succeeded."""

    bundle_fingerprint: str | None = None
    """SHA-256 of the canonical bundle JSON, when available."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "digest": self.digest,
            "certificate_fingerprint": self.certificate_fingerprint,
            "certificate_subject": self.certificate_subject,
            "verified": self.verified,
            "bundle_fingerprint": self.bundle_fingerprint,
        }


@dataclass(frozen=True)
class SubjectBinding:
    """The artifact subject digest bound to a single verification."""

    digest: Hashed
    """The digest that identifies the subject."""

    source: DigestSource
    """Where the digest came from."""

    declared_scope: ContentScope
    """The content scope the digest supplier declared."""

    matches_bundle_digest: bool | None = None
    """Whether the digest matched the bundle's documented digest, if any."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "algorithm": self.digest.algorithm.value,
            "digest": self.digest.digest.hex(),
            "source": self.source.value,
            "declared_scope": self.declared_scope.value,
            "matches_bundle_digest": self.matches_bundle_digest,
        }


@dataclass(frozen=True)
class TrustBinding:
    """Trust configuration bound to a single verification."""

    trusted_root_digest: str
    """SHA-256 of the trusted root JSON."""

    policy: str
    """The name of the `VerificationPolicy` applied."""

    log_id: str | None = None
    """The transparency log key ID used by the bundle, when available."""

    log_index: int | None = None
    """The transparency log entry index used by the bundle, when available."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "trusted_root_digest": self.trusted_root_digest,
            "policy": self.policy,
            "log_id": self.log_id,
            "log_index": self.log_index,
        }


@dataclass(frozen=True)
class VerificationBinding:
    """
    The signature, subject, trust configuration and content scope that belong
    to one verification call.
    """

    signature: SignatureBinding
    """The signature material."""

    subject: SubjectBinding
    """The subject digest."""

    trust: TrustBinding
    """The trust configuration and log entry."""

    content_scope: ContentScope
    """The actual content scope of this verification."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "signature": self.signature.to_dict(),
            "subject": self.subject.to_dict(),
            "trust": self.trust.to_dict(),
            "content_scope": self.content_scope.value,
        }


@dataclass(frozen=True)
class VerificationEvidence:
    """
    The evidence produced by one artifact verification call.

    Downstream admission code must inspect `decision`, not merely whether a
    signature check succeeded.
    """

    decision: AdmissionDecision
    """The admission conclusion supported by this call."""

    binding: VerificationBinding
    """Material bound to this call."""

    content_read: ContentRead
    """Whether, and how far, artifact content was read."""

    digest: DigestClaim
    """The digest verified by this call, with its declared scope."""

    signature_verifications: int = 0
    """The number of signing-key verification calls made."""

    failure: str | None = None
    """A read or verification failure description, when applicable."""

    @property
    def admission(self) -> AdmissionDecision:
        """Alias for `decision`."""
        return self.decision

    @property
    def content_scope(self) -> ContentScope:
        """Return the actual content scope bound to this call."""
        return self.binding.content_scope

    @property
    def digest_claim(self) -> DigestClaim:
        """Alias for `digest`."""
        return self.digest

    @property
    def verification_binding(self) -> VerificationBinding:
        """Alias for `binding`."""
        return self.binding

    @property
    def bytes_covered(self) -> int:
        """Return the number of artifact bytes read."""
        return self.content_read.bytes_read

    @property
    def signature_verify_calls(self) -> int:
        """Alias for `signature_verifications`."""
        return self.signature_verifications

    @property
    def content_read_complete(self) -> bool:
        """Return whether the artifact read reached end-of-stream."""
        return self.content_read.complete

    @property
    def full_artifact_verified(self) -> bool:
        """
        Return whether the complete artifact was verified.

        This requires a `FULL_ARTIFACT` decision and a read that started at
        byte zero. A non-zero cursor still covers every artifact byte from
        that cursor, but not the bytes preceding it.
        """
        return (
            self.decision is AdmissionDecision.FULL_ARTIFACT
            and self.content_read.complete
            and self.content_read.start_offset == 0
        )

    @property
    def artifact_verified(self) -> bool:
        """Return whether a `FULL_ARTIFACT` decision was reached."""
        return self.decision is AdmissionDecision.FULL_ARTIFACT

    @property
    def digest_only_verified(self) -> bool:
        """Return whether only a declared digest was verified."""
        return self.decision is AdmissionDecision.DECLARED_DIGEST

    @property
    def indeterminate(self) -> bool:
        """Return whether no admission decision could be made."""
        return self.decision is AdmissionDecision.INDETERMINATE

    @property
    def admitted(self) -> bool:
        """Return whether this evidence supports granting admission."""
        return self.decision is not AdmissionDecision.INDETERMINATE

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "decision": self.decision.value,
            "binding": self.binding.to_dict(),
            "content_read": self.content_read.to_dict(),
            "digest": self.digest.to_dict(),
            "signature_verifications": self.signature_verifications,
            "failure": self.failure,
            "full_artifact_verified": self.full_artifact_verified,
            "admitted": self.admitted,
        }

    def to_json(self) -> str:
        """Return a JSON representation of this evidence."""
        return json.dumps(self.to_dict(), sort_keys=True)
