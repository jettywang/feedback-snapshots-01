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
Long-term archival support for historical Sigstore bundles.

A bundle combines three kinds of material whose retention periods differ:

* the signing **certificate** (and any certificate chain);
* the **signature** itself (a message signature, or a DSSE envelope);
* the transparency-log **evidence** (the Rekor log entry with its inclusion
  proof/checkpoint).

This module provides a way to *split* a bundle into those three independently
stored parts, to *verify the split* against a manifest, and to *regroup* the
parts back into a verifiable bundle. Attribution of every part to the others
is established from the original bundle and the artifact identity (the
artifact digest), not from on-disk file layout, so parts may be re-encoded into
equivalent material without breaking attribution.

The high-level entry points on `Archive` are:

* `Archive.split` -- split a bundle into separately stored parts;
* `Archive.verify_split` -- verify that stored parts match the manifest;
* `Archive.regroup` -- rebuild the bundle from its parts, returning an audit
  record describing exactly which information was used.

The design deliberately establishes the relationship between parts through
*content identities* (cryptographic digests and the bindings recorded inside
the Rekor entry) rather than through file names, so that equivalent
re-encodings of the same material are accepted.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
from enum import StrEnum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import (
    Certificate,
    load_der_x509_certificate,
)
from pydantic import BaseModel, Field
from sigstore_models.bundle.v1 import Bundle as _Bundle
from sigstore_models.intoto import Envelope as _DsseEnvelope
from sigstore_models.rekor.v1 import (
    TransparencyLogEntry as _TransparencyLogEntry,
)

from sigstore.dsse import Envelope
from sigstore.errors import Error
from sigstore.models import Bundle, TransparencyLogEntry


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ArchiveError(Error):
    """Base class for archival (split/regroup) errors."""


class SplitVerificationError(ArchiveError):
    """
    Raised when stored archive parts do not match the manifest that was produced
    when the bundle was split.

    This indicates tampering, corruption, or that the wrong part file was placed
    under a given archive directory.
    """

    def diagnostics(self) -> str:
        return (
            "The split archive failed verification: one or more stored parts do "
            f"not match the archive manifest.\n\nAdditional context:\n\n{self}"
        )


class AttributionMismatch(ArchiveError):
    """
    Raised when a stored part cannot be attributed to the same signing event as
    the other parts (for example because it originates from a different bundle
    format version or a different artifact).
    """

    def diagnostics(self) -> str:
        return (
            "Archive parts could not be regrouped: their identities do not refer "
            f"to the same signing event.\n\nAdditional context:\n\n{self}"
        )


class MissingEvidenceError(ArchiveError):
    """
    Raised when a mature archive is missing its transparency-log evidence.

    The certificate and signature may still be inspected, but the original
    bundle cannot be reconstructed and therefore the signature cannot be
    re-verified through Sigstore without the log entry.
    """

    def diagnostics(self) -> str:
        return (
            "This archive is missing its transparency-log evidence. The "
            "certificate and signature material remains available for "
            "investigation, but the original bundle cannot be rebuilt and the "
            "signature cannot be re-verified without the missing evidence.\n\n"
            f"Additional context:\n\n{self}"
        )

#: Current on-disk format version for an archive manifest.
ARCHIVE_FORMAT_VERSION = "1.0"

#: File names used inside an archive directory.
MANIFEST_FILENAME = "manifest.json"
TEMPLATE_FILENAME = "bundle-template.json"
CERTIFICATE_FILENAME = "certificate.der"
CERTIFICATE_CHAIN_FILENAME = "certificate-chain.p7c"
SIGNATURE_FILENAME = "signature.bin"
DSSE_FILENAME = "dsse-envelope.json"
LOG_EVIDENCE_FILENAME = "log-evidence.json"
AUDIT_FILENAME = "regroup-audit.json"

_DIGEST_ALGORITHM = "sha256"


class PartType(StrEnum):
    """The three independently retained kinds of bundle material."""

    CERTIFICATE = "certificate"
    SIGNATURE = "signature"
    LOG_EVIDENCE = "log_evidence"


class AttributionStatus(StrEnum):
    """Outcome of attributing a part during a regroup operation."""

    #: The part was present and matched the manifest identity.
    MATCHED = "matched"
    #: The part was present as an equivalent re-encoding of the manifest material.
    EQUIVALENT = "equivalent"
    #: The part is absent on disk.
    MISSING = "missing"
    #: The part is present but its identity does not belong to this archive.
    MISMATCHED = "mismatched"


class PartIdentity(BaseModel):
    """
    The content identity of a single part.

    ``digest`` covers a canonical encoding of the material, so it is stable
    across equivalent re-encodings (for example a pretty-printed vs. compact
    JSON log entry). ``raw_digest`` covers the exact bytes that were written
    when the archive was split, allowing a strict byte-level check.
    """

    algorithm: str = _DIGEST_ALGORITHM
    digest: str
    raw_digest: str
    size: int


class PartRecord(BaseModel):
    """Manifest record describing one stored part."""

    part_type: PartType
    filename: str
    media_type: str
    identity: PartIdentity
    present: bool = True
    detail: str | None = None


class ArchiveManifest(BaseModel):
    """
    The manifest produced when a bundle is split.

    It records the artifact identity, the original bundle media type, and the
    content identity of every part. It is the anchor used to verify a split and
    to attribute parts back together during regrouping.
    """

    format_version: str = ARCHIVE_FORMAT_VERSION
    created_at: datetime.datetime
    archive_id: str
    bundle_media_type: str
    #: Artifact digest algorithm and hex digest, the artifact identity.
    artifact_digest_algorithm: str
    artifact_digest: str
    content_type: str
    parts: dict[PartType, PartRecord]

    def to_pretty_json(self) -> str:
        """Return a stable, human-readable JSON encoding of the manifest."""
        return json.dumps(self.model_dump(mode="json"), indent=2, sort_keys=True)

    @classmethod
    def from_json_file(cls, path: Path) -> ArchiveManifest:
        """Load a manifest from a JSON file."""
        return cls.model_validate_json(path.read_bytes())


class RegroupAudit(BaseModel):
    """
    An audit trail entry describing one regroup operation.

    It records, per part, the status of the attribution and the identity of the
    material that was *actually used*, so reviewers can tell whether an exact
    match, an equivalent re-encoding, or a substitute was employed.
    """

    regrouped_at: datetime.datetime
    archive_id: str
    artifact_digest_algorithm: str
    artifact_digest: str
    bundle_media_type: str
    re_verified: bool
    statuses: dict[PartType, AttributionStatus]
    used_identities: dict[PartType, PartIdentity]
    notes: list[str] = Field(default_factory=list)

    def to_pretty_json(self) -> str:
        """Return a stable, human-readable JSON encoding of the audit record."""
        return json.dumps(self.model_dump(mode="json"), indent=2, sort_keys=True)


class RegroupResult(BaseModel):
    """
    The result of a regroup operation.

    A result is returned even when the log evidence is missing: ``bundle`` is
    then ``None`` and ``re_verified`` is ``False``, while the certificate and
    signature that could be recovered are exposed for investigation.
    """

    model_config = {"arbitrary_types_allowed": True}

    bundle: Bundle | None
    audit: RegroupAudit
    certificate: Certificate | None = None
    signature: bytes | None = None
    dsse_envelope: Envelope | None = None
    re_verified: bool

    def write_audit(self, directory: Path) -> Path:
        """Persist the audit record into the given archive directory."""
        path = Path(directory) / AUDIT_FILENAME
        path.write_text(self.audit.to_pretty_json())
        return path


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _identity(raw_bytes: bytes, canonical_bytes: bytes) -> PartIdentity:
    return PartIdentity(
        algorithm=_DIGEST_ALGORITHM,
        digest=_sha256_hex(canonical_bytes),
        raw_digest=_sha256_hex(raw_bytes),
        size=len(canonical_bytes),
    )


def _canonical_json(value: Any) -> bytes:
    """Stable JSON encoding used for identity digests of JSON material."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _normalize_algorithm(name: str) -> str:
    """
    Normalize a digest algorithm name to the Rekor convention.

    The Sigstore enum ``SHA2_256`` and the OID-style name ``sha-256`` both
    normalize to the Rekor form ``sha256``.
    """
    flattened = name.lower().replace("_", "").replace("-", "")
    # ``SHA2_256`` flattens to ``sha2256``; collapse the doubled family marker.
    if flattened.startswith("sha2") and not flattened.startswith("sha256"):
        flattened = "sha" + flattened.removeprefix("sha2")
    return flattened


def _dsse_algorithm(name: str) -> str:
    # DSSE subject digests use the Rekor-style name (e.g. ``sha256``).
    return _normalize_algorithm(name)


class Archive:
    """
    Splits, verifies and regroups a historical Sigstore bundle.

    An archive lives in a single directory containing one manifest and up to
    three part files (certificate, signature, log evidence). Construct an
    `Archive` with the directory, then call `split`, `verify_split` or
    `regroup`.
    """

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    # ------------------------------------------------------------------ #
    # Helpers for extracting canonical material from a Bundle.
    # ------------------------------------------------------------------ #

    @staticmethod
    def _certificate_material(
        bundle: Bundle,
    ) -> tuple[bytes, bytes, str, Certificate, bytes | None]:
        """
        Return ``(raw_bytes, canonical_bytes, media_type, leaf, chain_bytes)``
        for the certificate material.

        The canonical identity is the DER encoding of the leaf certificate,
        regardless of whether the source bundle stored only a leaf (v3) or a
        full chain (v0.1/v0.2). Any additional chain certificates are stored
        alongside as supplementary material but do not participate in the
        leaf's identity.
        """
        inner = bundle._inner.verification_material
        leaf = bundle.signing_certificate
        leaf_der = leaf.public_bytes(Encoding.DER)

        chain_der: list[bytes] = []
        if inner.x509_certificate_chain:
            chain_der = [c.raw_bytes for c in inner.x509_certificate_chain.certificates]
            media_type = "application/x-x509-ca-cert-chain"
        else:
            media_type = "application/x-x509-ca-cert"

        chain_bytes = None
        if len(chain_der) > 1:
            chain_bytes = b"".join(chain_der)

        return leaf_der, leaf_der, media_type, leaf, chain_bytes

    @staticmethod
    def _signature_material(
        bundle: Bundle,
    ) -> tuple[bytes, bytes, str, bytes, Envelope | None]:
        """
        Return ``(raw_bytes, canonical_bytes, media_type, signature, envelope)``
        for the signature material.

        For a message signature the identity is the raw signature bytes. For a
        DSSE bundle the canonical identity is the canonicalized JSON of the
        envelope, making whitespace/key-order re-encodings equivalent.
        """
        envelope = bundle._dsse_envelope
        if envelope is not None:
            raw_bytes = envelope.to_json().encode()
            canonical = _canonical_json(envelope._inner.to_dict())
            return (
                raw_bytes,
                canonical,
                "application/vnd.in-toto+json",
                envelope.signature,
                envelope,
            )

        message_signature = bundle._inner.message_signature
        assert message_signature is not None
        raw_bytes = message_signature.signature
        return (
            raw_bytes,
            raw_bytes,
            "application/vnd.dev.sigstore.messagesignature.v1+json",
            raw_bytes,
            None,
        )

    @staticmethod
    def _log_evidence_material(
        bundle: Bundle,
    ) -> tuple[bytes, bytes, TransparencyLogEntry]:
        """Return raw/canonical bytes for the transparency-log entry."""
        entry = bundle.log_entry
        raw_bytes = entry._inner.to_json().encode()
        canonical = _canonical_json(entry._inner.to_dict())
        return raw_bytes, canonical, entry

    @staticmethod
    def _artifact_identity(bundle: Bundle) -> tuple[str, str, str]:
        """
        Derive the artifact identity from the bundle.

        For a hashedrekord bundle this is the ``messageSignature.messageDigest``.
        For a DSSE bundle it is the digest of the first envelope subject.
        """
        envelope = bundle._dsse_envelope
        if envelope is not None:
            statement = json.loads(envelope._inner.payload)
            subjects = statement.get("subject", [])
            if not subjects or "digest" not in subjects[0]:
                raise SplitVerificationError(
                    "DSSE envelope has no subject digest to use as artifact identity"
                )
            digest_field = subjects[0]["digest"]
            raw_algorithm = next(iter(digest_field))
            return (
                _dsse_algorithm(raw_algorithm),
                digest_field[raw_algorithm],
                "dsse",
            )

        message_signature = bundle._inner.message_signature
        assert message_signature is not None
        algorithm = _normalize_algorithm(
            message_signature.message_digest.algorithm.name
        )
        # Store the artifact identity in the Rekor convention (hex digest), so
        # it can be compared directly with the hashedrekord entry body.
        digest = message_signature.message_digest.digest.hex()
        return algorithm, digest, "hashedrekord"

    @staticmethod
    def _content_type(bundle: Bundle) -> str:
        return "dsse" if bundle._dsse_envelope is not None else "hashedrekord"

    # ------------------------------------------------------------------ #
    # split
    # ------------------------------------------------------------------ #

    def split(self, bundle: Bundle) -> ArchiveManifest:
        """
        Split ``bundle`` into certificate, signature and log-evidence parts and
        write them, together with a manifest, under this archive's directory.

        The manifest captures the content identity of every part along with the
        artifact identity and the original bundle media type, so that the split
        can later be verified and the parts regrouped.
        """
        self.directory.mkdir(parents=True, exist_ok=True)

        cert_raw, cert_canonical, cert_media, _leaf, chain = (
            self._certificate_material(bundle)
        )
        sig_raw, sig_canonical, sig_media, _sig, _env = self._signature_material(
            bundle
        )
        log_raw, log_canonical, _entry = self._log_evidence_material(bundle)
        artifact_alg, artifact_digest, _content = self._artifact_identity(bundle)

        cert_filename = CERTIFICATE_FILENAME
        (self.directory / cert_filename).write_bytes(cert_raw)
        if chain is not None:
            (self.directory / CERTIFICATE_CHAIN_FILENAME).write_bytes(chain)

        if bundle._dsse_envelope is not None:
            sig_filename = DSSE_FILENAME
        else:
            sig_filename = SIGNATURE_FILENAME
        (self.directory / sig_filename).write_bytes(sig_raw)

        (self.directory / LOG_EVIDENCE_FILENAME).write_bytes(log_raw)

        # Preserve the full original bundle as a reconstruction template. The
        # three parts above are the retention-managed material; the template
        # records everything else (media type, signed timestamps, envelope
        # layout) so regroup can faithfully restore an equivalent bundle even
        # when the parts have been re-encoded.
        (self.directory / TEMPLATE_FILENAME).write_text(bundle.to_json())

        parts = {
            PartType.CERTIFICATE: PartRecord(
                part_type=PartType.CERTIFICATE,
                filename=cert_filename,
                media_type=cert_media,
                identity=_identity(cert_raw, cert_canonical),
                detail="leaf signing certificate"
                + ("; chain stored separately" if chain is not None else ""),
            ),
            PartType.SIGNATURE: PartRecord(
                part_type=PartType.SIGNATURE,
                filename=sig_filename,
                media_type=sig_media,
                identity=_identity(sig_raw, sig_canonical),
            ),
            PartType.LOG_EVIDENCE: PartRecord(
                part_type=PartType.LOG_EVIDENCE,
                filename=LOG_EVIDENCE_FILENAME,
                media_type="application/vnd.dev.sigstore.rekor.v1.tlogentry+json",
                identity=_identity(log_raw, log_canonical),
            ),
        }

        manifest = ArchiveManifest(
            created_at=datetime.datetime.now(datetime.timezone.utc),
            archive_id=self._archive_id(artifact_alg, artifact_digest),
            bundle_media_type=bundle._inner.media_type,
            artifact_digest_algorithm=artifact_alg,
            artifact_digest=artifact_digest,
            content_type=self._content_type(bundle),
            parts=parts,
        )
        (self.directory / MANIFEST_FILENAME).write_text(manifest.to_pretty_json())
        return manifest

    @staticmethod
    def _archive_id(algorithm: str, digest: str) -> str:
        return f"{algorithm}-{digest[:16]}"

    # ------------------------------------------------------------------ #
    # verify_split
    # ------------------------------------------------------------------ #

    def verify_split(self) -> ArchiveManifest:
        """
        Verify that the stored parts match the manifest in this archive.

        Every part that the manifest marks as present must exist, and its
        canonical content identity must equal the identity recorded at split
        time. Equivalent re-encodings (same canonical identity, different raw
        bytes) are accepted; foreign or corrupted material raises
        `SplitVerificationError`.
        """
        manifest = self._load_manifest()
        problems: list[str] = []

        for part_type, record in manifest.parts.items():
            path = self.directory / record.filename
            if not path.is_file():
                if record.present:
                    problems.append(f"{part_type.value}: expected file is missing")
                continue

            raw_bytes = path.read_bytes()
            try:
                canonical = self._canonical_bytes(part_type, raw_bytes, manifest)
            except SplitVerificationError as exc:
                problems.append(f"{part_type.value}: {exc}")
                continue

            actual = _identity(raw_bytes, canonical)
            if actual.digest != record.identity.digest:
                problems.append(
                    f"{part_type.value}: content digest "
                    f"{actual.digest} != manifest {record.identity.digest}"
                )

        if problems:
            raise SplitVerificationError("; ".join(problems))
        return manifest

    def _load_manifest(self) -> ArchiveManifest:
        path = self.directory / MANIFEST_FILENAME
        if not path.is_file():
            raise SplitVerificationError(f"manifest not found at {path}")
        return ArchiveManifest.from_json_file(path)

    @staticmethod
    def _canonical_bytes(
        part_type: PartType, raw_bytes: bytes, manifest: ArchiveManifest
    ) -> bytes:
        """Compute the canonical identity encoding of a stored part."""
        if part_type is PartType.CERTIFICATE:
            try:
                return load_der_x509_certificate(raw_bytes).public_bytes(Encoding.DER)
            except ValueError as exc:
                raise SplitVerificationError(f"invalid DER certificate: {exc}") from exc

        if part_type is PartType.SIGNATURE:
            if manifest.content_type == "dsse":
                try:
                    parsed = json.loads(raw_bytes)
                except json.JSONDecodeError as exc:
                    raise SplitVerificationError(
                        f"invalid DSSE envelope JSON: {exc}"
                    ) from exc
                return _canonical_json(parsed)
            return raw_bytes

        if part_type is PartType.LOG_EVIDENCE:
            try:
                parsed = json.loads(raw_bytes)
            except json.JSONDecodeError as exc:
                raise SplitVerificationError(
                    f"invalid log-evidence JSON: {exc}"
                ) from exc
            return _canonical_json(parsed)

        raise SplitVerificationError(f"unknown part type: {part_type}")

    # ------------------------------------------------------------------ #
    # regroup
    # ------------------------------------------------------------------ #

    def regroup(self) -> RegroupResult:
        """
        Regroup the stored parts back into a bundle.

        Attribution of each part to the same signing event is confirmed against
        the manifest and, for the log evidence, against the artifact/cert/
        signature bindings recorded inside the Rekor entry. Equivalent
        re-encodings are accepted; a part from a different signing event or
        bundle format version raises `AttributionMismatch`. A missing log entry
        raises `MissingEvidenceError` after an audit record is written, making
        clear that the signature cannot be re-verified.
        """
        manifest = self._load_manifest()
        notes: list[str] = []
        statuses: dict[PartType, AttributionStatus] = {}
        used_identities: dict[PartType, PartIdentity] = {}

        certificate, cert_status, cert_identity = self._regroup_certificate(
            manifest
        )
        statuses[PartType.CERTIFICATE] = cert_status
        if cert_identity is not None:
            used_identities[PartType.CERTIFICATE] = cert_identity

        signature, envelope, sig_status, sig_identity = self._regroup_signature(
            manifest
        )
        statuses[PartType.SIGNATURE] = sig_status
        if sig_identity is not None:
            used_identities[PartType.SIGNATURE] = sig_identity

        entry, log_status, log_identity = self._regroup_log_evidence(
            manifest, certificate, signature, envelope
        )
        statuses[PartType.LOG_EVIDENCE] = log_status
        if log_identity is not None:
            used_identities[PartType.LOG_EVIDENCE] = log_identity

        audit = RegroupAudit(
            regrouped_at=datetime.datetime.now(datetime.timezone.utc),
            archive_id=manifest.archive_id,
            artifact_digest_algorithm=manifest.artifact_digest_algorithm,
            artifact_digest=manifest.artifact_digest,
            bundle_media_type=manifest.bundle_media_type,
            re_verified=False,
            statuses=statuses,
            used_identities=used_identities,
            notes=notes,
        )

        if cert_status in (AttributionStatus.MISSING, AttributionStatus.MISMATCHED):
            audit.notes.append(
                f"certificate part is {cert_status.value}: cannot rebuild bundle"
            )
            self._write_audit(audit)
            raise AttributionMismatch(
                "cannot regroup: the signing certificate is missing or does not "
                "match this archive's manifest"
            )
        if sig_status in (AttributionStatus.MISSING, AttributionStatus.MISMATCHED):
            audit.notes.append(
                f"signature part is {sig_status.value}: cannot rebuild bundle"
            )
            self._write_audit(audit)
            raise AttributionMismatch(
                "cannot regroup: the signature material is missing or does not "
                "match this archive's manifest"
            )

        if log_status is AttributionStatus.MISMATCHED:
            audit.notes.append(
                "log evidence belongs to a different signing event or bundle "
                "version: attribution cannot be confirmed"
            )
            self._write_audit(audit)
            raise AttributionMismatch(
                f"archive {manifest.archive_id}: stored log evidence does not "
                "belong to this bundle"
            )

        if log_status is AttributionStatus.MISSING:
            # Mature archive whose short-lived log evidence has been purged.
            audit.notes.append(
                "transparency-log evidence missing: bundle not rebuilt; signature "
                "cannot be re-verified through Sigstore"
            )
            self._write_audit(audit)
            raise MissingEvidenceError(
                f"archive {manifest.archive_id} has no log evidence "
                f"({LOG_EVIDENCE_FILENAME})"
            )

        bundle = self._rebuild_bundle(
            manifest, certificate, signature, envelope, entry
        )
        audit.re_verified = True
        audit.notes.append("bundle rebuilt and ready for Sigstore verification")
        self._write_audit(audit)

        return RegroupResult(
            bundle=bundle,
            audit=audit,
            certificate=certificate,
            signature=signature,
            dsse_envelope=envelope,
            re_verified=True,
        )

    def _write_audit(self, audit: RegroupAudit) -> Path:
        path = self.directory / AUDIT_FILENAME
        path.write_text(audit.to_pretty_json())
        return path

    def _regroup_certificate(
        self, manifest: ArchiveManifest
    ) -> tuple[Certificate | None, AttributionStatus, PartIdentity | None]:
        record = manifest.parts[PartType.CERTIFICATE]
        path = self.directory / record.filename
        if not path.is_file():
            return None, AttributionStatus.MISSING, None

        raw_bytes = path.read_bytes()
        try:
            canonical = self._canonical_bytes(PartType.CERTIFICATE, raw_bytes, manifest)
        except SplitVerificationError:
            return None, AttributionStatus.MISMATCHED, None

        identity = _identity(raw_bytes, canonical)
        if identity.digest != record.identity.digest:
            return None, AttributionStatus.MISMATCHED, identity
        status = (
            AttributionStatus.MATCHED
            if identity.raw_digest == record.identity.raw_digest
            else AttributionStatus.EQUIVALENT
        )
        return load_der_x509_certificate(canonical), status, identity

    def _regroup_signature(
        self, manifest: ArchiveManifest
    ) -> tuple[
        bytes | None,
        Envelope | None,
        AttributionStatus,
        PartIdentity | None,
    ]:
        record = manifest.parts[PartType.SIGNATURE]
        path = self.directory / record.filename
        if not path.is_file():
            return None, None, AttributionStatus.MISSING, None

        raw_bytes = path.read_bytes()
        try:
            canonical = self._canonical_bytes(PartType.SIGNATURE, raw_bytes, manifest)
        except SplitVerificationError:
            return None, None, AttributionStatus.MISMATCHED, None

        identity = _identity(raw_bytes, canonical)
        if identity.digest != record.identity.digest:
            return None, None, AttributionStatus.MISMATCHED, identity

        status = (
            AttributionStatus.MATCHED
            if identity.raw_digest == record.identity.raw_digest
            else AttributionStatus.EQUIVALENT
        )

        if manifest.content_type == "dsse":
            envelope = Envelope(_load_dsse(raw_bytes))
            return envelope.signature, envelope, status, identity
        return raw_bytes, None, status, identity

    def _regroup_log_evidence(
        self,
        manifest: ArchiveManifest,
        certificate: Certificate | None,
        signature: bytes | None,
        envelope: Envelope | None,
    ) -> tuple[
        TransparencyLogEntry | None, AttributionStatus, PartIdentity | None
    ]:
        record = manifest.parts[PartType.LOG_EVIDENCE]
        path = self.directory / record.filename
        if not path.is_file():
            return None, AttributionStatus.MISSING, None

        raw_bytes = path.read_bytes()
        try:
            canonical = self._canonical_bytes(
                PartType.LOG_EVIDENCE, raw_bytes, manifest
            )
        except SplitVerificationError:
            return None, AttributionStatus.MISMATCHED, None

        identity = _identity(raw_bytes, canonical)
        if identity.digest != record.identity.digest:
            # Foreign evidence: belongs to a different signing event/version.
            return None, AttributionStatus.MISMATCHED, identity

        status = (
            AttributionStatus.MATCHED
            if identity.raw_digest == record.identity.raw_digest
            else AttributionStatus.EQUIVALENT
        )
        entry = TransparencyLogEntry(
            _TransparencyLogEntry.from_json(raw_bytes)
        )

        self._check_log_bindings(manifest, entry, certificate, signature, envelope)
        return entry, status, identity

    @staticmethod
    def _check_log_bindings(
        manifest: ArchiveManifest,
        entry: TransparencyLogEntry,
        certificate: Certificate | None,
        signature: bytes | None,
        envelope: Envelope | None = None,
    ) -> None:
        """Confirm the Rekor entry binds the same artifact/cert/signature."""
        kind = entry._inner.kind_version
        if kind.kind != "hashedrekord":
            raise AttributionMismatch(
                f"unsupported log entry kind for regroup: {kind.kind}"
            )

        body = json.loads(entry._inner.canonicalized_body)

        if kind.version == "0.0.1":
            data = body["spec"]["data"]
            sig_field = body["spec"]["signature"]
            entry_algorithm = _normalize_algorithm(data["hash"]["algorithm"])
            # v0.0.1 records the digest as a hex string.
            entry_digest = data["hash"]["value"]
            entry_signature = base64.b64decode(sig_field["content"])
            from cryptography.x509 import load_pem_x509_certificate

            entry_cert = load_pem_x509_certificate(
                base64.b64decode(sig_field["publicKey"]["content"])
            )
        elif kind.version == "0.0.2":
            inner = body["spec"]["hashedRekordV002"]
            data = inner["data"]
            sig_field = inner["signature"]
            entry_algorithm = _normalize_algorithm(data["algorithm"])
            # v0.0.2 records the digest as base64.
            entry_digest = base64.b64decode(data["digest"]).hex()
            entry_signature = base64.b64decode(sig_field["content"])
            entry_cert = load_der_x509_certificate(
                base64.b64decode(
                    sig_field["verifier"]["x509Certificate"]["rawBytes"]
                )
            )
        else:
            raise AttributionMismatch(
                f"unsupported hashedrekord entry version: {kind.version}"
            )

        if entry_algorithm != manifest.artifact_digest_algorithm:
            raise AttributionMismatch(
                f"log evidence artifact algorithm {entry_algorithm} does not "
                f"match manifest {manifest.artifact_digest_algorithm}"
            )

        if envelope is not None and kind.version == "0.0.2":
            # A DSSE hashedrekord/0.0.2 entry binds Hash(PAE(...)) rather than
            # the envelope's subject digest.
            expected_digest = hashlib.new(
                manifest.artifact_digest_algorithm, envelope.pae()
            ).hexdigest()
        else:
            expected_digest = manifest.artifact_digest

        if entry_digest != expected_digest:
            raise AttributionMismatch(
                "log evidence refers to a different artifact than the manifest"
            )

        if signature is not None and entry_signature != signature:
            raise AttributionMismatch(
                "log evidence binds a different signature than the stored "
                "signature part"
            )

        if (
            certificate is not None
            and entry_cert.public_bytes(Encoding.DER)
            != certificate.public_bytes(Encoding.DER)
        ):
            raise AttributionMismatch(
                "log evidence binds a different signing certificate than the "
                "stored certificate part"
            )

    def _rebuild_bundle(
        self,
        manifest: ArchiveManifest,
        certificate: Certificate,
        signature: bytes | None,
        envelope: Envelope | None,
        entry: TransparencyLogEntry,
    ) -> Bundle:
        """
        Rebuild a bundle equivalent to the original by substituting the
        recovered parts into the preserved reconstruction template.

        Working from the template retains the original media type, certificate
        chain layout, DSSE envelope shape and any signed timestamps, while the
        parts themselves may be equivalent re-encodings.
        """
        template_path = self.directory / TEMPLATE_FILENAME
        inner = _Bundle.model_validate_json(template_path.read_bytes())
        material = inner.verification_material

        cert_der = certificate.public_bytes(Encoding.DER)
        if material.certificate is not None:
            material.certificate.raw_bytes = cert_der
        elif material.x509_certificate_chain is not None:
            # Keep the original chain, replacing only the leaf position.
            chain_certs = material.x509_certificate_chain.certificates
            chain_certs[0].raw_bytes = cert_der

        material.tlog_entries = [entry._inner]

        if envelope is not None:
            inner.dsse_envelope = envelope._inner
            inner.message_signature = None
        else:
            assert signature is not None
            assert inner.message_signature is not None
            inner.message_signature.signature = signature
            inner.dsse_envelope = None

        return Bundle(inner)


def _load_dsse(raw_bytes: bytes) -> _DsseEnvelope:
    return _DsseEnvelope.from_json(raw_bytes)
