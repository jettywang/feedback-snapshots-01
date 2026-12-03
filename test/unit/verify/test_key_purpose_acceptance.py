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
Acceptance suite for transparency-log key purpose isolation.

The audit platform presents the Certificate Transparency (CT) log and the
artifact transparency (Rekor) log under the same set of short names. These
acceptance tests drive the real `sigstore.verify.verifier.Verifier` entry
point with an entirely in-memory `TrustedRoot` and locally generated
certificate, SCT, Merkle log entry and checkpoint materials.

The two evidence classes are bound to distinct trust purposes:

* CT/SCT evidence is verified with the keys registered in
  `TrustedRoot._inner.ctlogs` and selected through
  `TrustedRoot.ct_keyring(KeyringPurpose.VERIFY)`;
* artifact-log evidence (Merkle inclusion proof, signed checkpoint and signed
  entry timestamp) is verified with the keys registered in
  `TrustedRoot._inner.tlogs` and selected through
  `TrustedRoot.rekor_keyring(KeyringPurpose.VERIFY)`.

For each purpose the suite covers the acceptance matrix requested by the
audit:

1. **success** -- locally generated material signed by the key approved for
   that purpose verifies end-to-end, and the fingerprint selected from the
   trusted root equals the fingerprint carried by the signing material;
2. **approval not applicable** -- material signed by a key approved for the
   *other* purpose (even when the audit view shows the same short name) is
   rejected by the purpose-specific keyring;
3. **input not provided** -- one evidence class being absent or unknown is
   reported without aborting the evaluation of the other class, whose result
   and detailed provenance remain queryable.

A final test class keeps exact assertions on the fingerprints of the
repository's checked-in real trusted roots and real fixtures, so the
generated-material scenario stays anchored to the actual Sigstore keys.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import json
import struct
from enum import StrEnum
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from sigstore_models.common import v1 as common_v1
from sigstore_models.intoto import Envelope as IntotoEnvelope
from sigstore_models.intoto import Signature as IntotoSignature
from sigstore_models.rekor import v1 as rekor_v1
from sigstore_models.trustroot import v1 as trustroot_v1

from sigstore._internal.merkle import _hash_leaf
from sigstore._internal.rekor import _hashedrekord_from_parts
from sigstore._internal.rekor.checkpoint import SignedCheckpoint
from sigstore._internal.sct import _pack_digitally_signed, verify_sct
from sigstore._internal.trust import KeyringPurpose
from sigstore._utils import (
    base64_encode_pem_cert,
    key_id,
    load_der_public_key,
    sha256_digest,
)
from sigstore.dsse import Envelope as DsseEnvelope
from sigstore.dsse import _pae
from sigstore.errors import VerificationError
from sigstore.hashes import Hashed
from sigstore.models import Bundle, TransparencyLogEntry, TrustedRoot
from sigstore.verify.verifier import Verifier

# The single short label the audit platform shows for both log families.
# The acceptance proves that sharing this abbreviation does not share trust:
# each purpose still selects and verifies against its own full fingerprint.
AUDIT_ABBREVIATION = "shared-transparency-log-short-name"

SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")

CT_PURPOSE = "certificate_transparency"
ARTIFACT_PURPOSE = "artifact_transparency"

# Exact SHA-256 (RFC 6962 key id, SHA-256 over the DER SubjectPublicKeyInfo)
# fingerprints of the keys shipped in the repository's real trusted-root
# fixtures. These pin the "real key fingerprint" assertions.
REAL_PRODUCTION_REKOR_FINGERPRINT = (
    "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"
)
REAL_PRODUCTION_CT_2022_FINGERPRINT = (
    "dd3d306ac6c7113263191e1c99673702a24a5eb8de3cadff878a72802f29ee8e"
)
REAL_PRODUCTION_CT_TEST_EXPIRED_FINGERPRINT = (
    "086092f02852ff6845d1d16b27849c456718ac163dc338d26de6bc2206366f72"
)
REAL_STAGING_CT_FINGERPRINT = (
    "1b7c142a4e992ba7df1e1fc5742454136c157a4cb31c4108a521b8b1abe7bf4c"
)
REAL_STAGING_REKOR_FINGERPRINT = (
    "d32f30a3c32d639c2b762205a21c7bb07788e68283a4ae6f42118723a1bea496"
)

_STAGING_TRUSTED_ROOT_ASSET = (
    "staging-tuf/targets/"
    "ed6a9cf4e7c2e3297a4b5974fce0d17132f03c63512029d7aa3a402b43acab49."
    "trusted_root.json"
)
_STAGING_FULCIO_INTERMEDIATE_ASSET = (
    "staging-tuf/targets/"
    "782868913fe13c385105ddf33e827191386f58da40a931f2075a7e27b1b6ac7b."
    "fulcio_intermediate.crt.pem"
)
_STAGING_FULCIO_ROOT_ASSET = (
    "staging-tuf/targets/"
    "0e6b0442485ad552bea5f62f11c29e2acfda35307d7538430b4cc1dbef49bff1."
    "fulcio.crt.pem"
)

_UNSET: Any = object()


class EvidenceStatus(StrEnum):
    """Evaluation state of one evidence class."""

    VERIFIED = "verified"
    REJECTED = "rejected"
    UNKNOWN = "unknown"
    NOT_PROVIDED = "not_provided"


@dataclasses.dataclass(frozen=True)
class ClassReport:
    """Per-class acceptance result with the selected key and provenance."""

    purpose: str
    status: EvidenceStatus
    approved_fingerprints: list[str]
    material_fingerprint: str | None
    sources: dict[str, str]
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "status": self.status.value,
            "approved_fingerprints": self.approved_fingerprints,
            "material_fingerprint": self.material_fingerprint,
            "sources": self.sources,
            "detail": self.detail,
        }


@dataclasses.dataclass
class AcceptanceReport:
    """Aggregated acceptance result; one class's state never hides another's."""

    abbreviation: str
    classes: dict[str, ClassReport]
    entry_status: str = "not_run"
    entry_error: str | None = None

    def __getitem__(self, purpose: str) -> ClassReport:
        return self.classes[purpose]

    def get(self, purpose: str) -> ClassReport:
        return self.classes[purpose]

    def sources_for(self, purpose: str) -> dict[str, str]:
        return self.classes[purpose].sources

    @property
    def verified_purposes(self) -> list[str]:
        return [
            purpose
            for purpose, report in self.classes.items()
            if report.status is EvidenceStatus.VERIFIED
        ]


@dataclasses.dataclass
class _GeneratedKey:
    private_key: ec.EllipticCurvePrivateKey
    public_key: ec.EllipticCurvePublicKey
    fingerprint: bytes

    @property
    def fingerprint_hex(self) -> str:
        return self.fingerprint.hex()


@dataclasses.dataclass
class KeyPurposeWorld:
    """A fully local acceptance world: trust root, materials and entry."""

    now: dt.datetime
    artifact: bytes
    ca_key: ec.EllipticCurvePrivateKey
    ca_cert: x509.Certificate
    ct_key: _GeneratedKey
    rekor_key: _GeneratedKey
    signer_key: _GeneratedKey
    trusted_root: TrustedRoot
    verifier: Verifier
    leaf_cert: x509.Certificate
    bundle: Bundle
    ct_fingerprint: bytes
    rekor_fingerprint: bytes
    sct_signer_fingerprint: bytes
    log_signer_fingerprint: bytes
    log_root_hash: bytes
    checkpoint_envelope: str
    integrated_time: int

    @property
    def ct_fingerprint_hex(self) -> str:
        return self.ct_fingerprint.hex()

    @property
    def rekor_fingerprint_hex(self) -> str:
        return self.rekor_fingerprint.hex()


class _AllowAllPolicy:
    """Duck-typed `VerificationPolicy` that accepts the generated profile."""

    def verify(self, certificate: x509.Certificate) -> None:
        return None


def _generate_key() -> _GeneratedKey:
    private_key = ec.generate_private_key(ec.SECP256R1())
    return _GeneratedKey(
        private_key=private_key,
        public_key=private_key.public_key(),
        fingerprint=key_id(private_key.public_key()),
    )


def _der_spki(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _b64(raw: bytes) -> bytes:
    return base64.b64encode(raw)


def _time_range(start: dt.datetime, end: dt.datetime | None) -> common_v1.TimeRange:
    return common_v1.TimeRange(start=start, end=end)


def _build_ca(now: dt.datetime) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "in-memory-acceptance-ca")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(0x58367_CA)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA384())
    )
    return ca_key, ca_cert


def _build_leaf_cert(
    *,
    now: dt.datetime,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    signer_public_key: ec.EllipticCurvePublicKey,
    sct_extension: x509.ExtensionType | None,
    serial: int,
) -> x509.Certificate:
    # Sigstore/Fulcio leaves carry an empty subject and a critical SAN; the
    # cryptography chain verifier enforces that combination.
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca_cert.subject)
        .public_key(signer_public_key)
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(hours=2))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("signer@acceptance.example")]),
            critical=True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if sct_extension is not None:
        builder = builder.add_extension(sct_extension, critical=False)
    return builder.sign(ca_key, hashes.SHA384())


def _der_octet_string(content: bytes) -> bytes:
    """DER encoding of an OCTET STRING wrapping `content`."""
    if len(content) < 128:
        return b"\x04" + bytes([len(content)]) + content
    return b"\x04\x82" + struct.pack("!H", len(content)) + content


def _encode_sct_wire(
    *, log_id: bytes, timestamp_ms: int, signature_der: bytes
) -> bytes:
    """Encode one RFC 6962 v1 SCT with ECDSA/SHA-256 signature."""
    wire = struct.pack("!B32sQ", 0, log_id, timestamp_ms)
    wire += struct.pack("!H", 0)  # empty CtExtensions
    wire += struct.pack("!BB", 4, 3)  # HashAlgorithm.sha256, SignatureAlgorithm.ecdsa
    wire += struct.pack("!H", len(signature_der)) + signature_der
    return wire


def _sct_list_extension(wires: list[bytes]) -> x509.UnrecognizedExtension:
    """Build the CT SCT-list extension with its two OCTET STRING layers."""
    entries = b"".join(struct.pack("!H", len(wire)) + wire for wire in wires)
    tls_list = struct.pack("!H", len(entries)) + entries
    return x509.UnrecognizedExtension(SCT_OID, _der_octet_string(tls_list))


def _issue_sct_leaf(
    *,
    now: dt.datetime,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    signer_key: _GeneratedKey,
    sct_signer: _GeneratedKey,
    sct_log_id: bytes,
    serial: int,
) -> tuple[x509.Certificate, bytes]:
    """
    Build the signing leaf with a real embedded SCT.

    The SCT is a precertificate entry whose signature covers the RFC 6962
    digitally-signed blob reconstructed by `sigstore._internal.sct` from the
    final certificate's `tbs_precertificate_bytes` (the TBS with the SCT
    extension stripped). A placeholder SCT pass obtains those exact bytes
    before the real signature is produced.
    """
    timestamp_ms = int(now.timestamp() * 1000)

    # Pass 1: a parseable placeholder SCT so cryptography exposes the exact
    # `tbs_precertificate_bytes` the verifier will reconstruct.
    placeholder_wire = _encode_sct_wire(
        log_id=sct_log_id,
        timestamp_ms=timestamp_ms,
        signature_der=b"\x30\x06\x02\x01\x01\x02\x01\x01",
    )
    placeholder_cert = _build_leaf_cert(
        now=now,
        ca_key=ca_key,
        ca_cert=ca_cert,
        signer_public_key=signer_key.public_key,
        sct_extension=_sct_list_extension([placeholder_wire]),
        serial=serial,
    )
    shape_cert = x509.load_der_x509_certificate(
        placeholder_cert.public_bytes(serialization.Encoding.DER)
    )
    placeholder_sct = shape_cert.extensions.get_extension_for_class(
        x509.PrecertificateSignedCertificateTimestamps
    ).value[0]

    issuer_key_id = key_id(ca_cert.public_key())
    signed_blob = _pack_digitally_signed(placeholder_sct, shape_cert, issuer_key_id)
    sct_signature = sct_signer.private_key.sign(signed_blob, ec.ECDSA(hashes.SHA256()))

    # Pass 2: embed the SCT carrying the real signature and reload so the
    # certificate exposes a native `SignedCertificateTimestamp` object.
    real_wire = _encode_sct_wire(
        log_id=sct_log_id,
        timestamp_ms=timestamp_ms,
        signature_der=sct_signature,
    )
    final_cert = _build_leaf_cert(
        now=now,
        ca_key=ca_key,
        ca_cert=ca_cert,
        signer_public_key=signer_key.public_key,
        sct_extension=_sct_list_extension([real_wire]),
        serial=serial,
    )
    leaf_cert = x509.load_der_x509_certificate(
        final_cert.public_bytes(serialization.Encoding.DER)
    )
    return leaf_cert, sct_signer.fingerprint


def _build_rekor_entry(
    *,
    now: dt.datetime,
    leaf_cert: x509.Certificate,
    artifact_signature: bytes,
    hashed_artifact: Hashed,
    log_signer: _GeneratedKey,
    log_id: bytes,
) -> tuple[TransparencyLogEntry, bytes, str, int]:
    """Build a valid hashedrekord/0.0.1 log entry for an artifact signature."""
    canonical_body = (
        _hashedrekord_from_parts(leaf_cert, artifact_signature, hashed_artifact)
        .model_dump_json(by_alias=True)
        .encode()
    )
    return _build_signed_log_entry(
        canonical_body,
        now=now,
        kind="hashedrekord",
        version="0.0.1",
        log_signer=log_signer,
        log_id=log_id,
    )


def _build_signed_log_entry(
    canonical_body: bytes,
    *,
    now: dt.datetime,
    kind: str,
    version: str,
    log_signer: _GeneratedKey,
    log_id: bytes,
) -> tuple[TransparencyLogEntry, bytes, str, int]:
    """
    Wrap a canonical Rekor entry body in a singleton Merkle tree, a signed
    checkpoint note and a signed entry timestamp, all signed by `log_signer`
    under the fingerprint `log_id`.
    """
    # Singleton tree: leaf at index 0 in a tree of size 1, so the inclusion
    # proof is empty and the root is the RFC 6962 leaf hash itself.
    root_hash = _hash_leaf(canonical_body)
    integrated_time = int(now.timestamp())

    origin = f"{AUDIT_ABBREVIATION} - 1"
    root_b64 = base64.b64encode(root_hash).decode()
    checkpoint_header = f"{origin}\n1\n{root_b64}\n"
    checkpoint_signature = log_signer.private_key.sign(
        checkpoint_header.encode(), ec.ECDSA(hashes.SHA256())
    )
    # Signed-note signature tokens carry the first four bytes of the key id
    # as the key-hint consumed by `SignedNote.verify`.
    signature_token = base64.b64encode(log_id[:4] + checkpoint_signature).decode()
    checkpoint_envelope = (
        f"{checkpoint_header}\n— {AUDIT_ABBREVIATION} {signature_token}\n"
    )

    entry_inner = rekor_v1.TransparencyLogEntry(
        log_index="0",
        log_id=common_v1.LogId(key_id=_b64(log_id)),
        kind_version=rekor_v1.KindVersion(kind=kind, version=version),
        integrated_time=str(integrated_time),
        inclusion_promise=rekor_v1.InclusionPromise(
            signed_entry_timestamp=_b64(b"placeholder-set")
        ),
        inclusion_proof=rekor_v1.InclusionProof(
            log_index="0",
            root_hash=_b64(root_hash),
            tree_size="1",
            hashes=[],
            checkpoint=rekor_v1.Checkpoint(envelope=checkpoint_envelope),
        ),
        canonicalized_body=_b64(canonical_body),
    )
    entry = TransparencyLogEntry(entry_inner)

    # Sign the exact canonical entry encoding the verifier reconstructs
    # (pydantic coerces integratedTime/logIndex to integers for JCS).
    canonical_entry = entry._encode_canonical()
    set_signature = log_signer.private_key.sign(
        canonical_entry, ec.ECDSA(hashes.SHA256())
    )
    entry._inner.inclusion_promise = rekor_v1.InclusionPromise(
        signed_entry_timestamp=_b64(set_signature)
    )

    return entry, root_hash, checkpoint_envelope, integrated_time


def _build_trusted_root(
    *,
    now: dt.datetime,
    ca_cert: x509.Certificate,
    ct_key: _GeneratedKey,
    rekor_key: _GeneratedKey,
) -> TrustedRoot:
    validity = _time_range(now - dt.timedelta(days=1), now + dt.timedelta(days=30))

    def _log_instance(
        *, base_url: str, key: _GeneratedKey, operator: str
    ) -> trustroot_v1.TransparencyLogInstance:
        return trustroot_v1.TransparencyLogInstance(
            base_url=base_url,
            hash_algorithm=trustroot_v1.HashAlgorithm.SHA2_256,
            public_key=common_v1.PublicKey(
                raw_bytes=_b64(_der_spki(key.public_key)),
                key_details=common_v1.PublicKeyDetails.PKIX_ECDSA_P256_SHA_256,
                valid_for=validity,
            ),
            log_id=common_v1.LogId(key_id=_b64(key.fingerprint)),
            operator=operator,
        )

    inner = trustroot_v1.TrustedRoot(
        media_type=TrustedRoot.TrustedRootType.TRUSTED_ROOT_0_1.value,
        tlogs=[
            _log_instance(
                base_url="http://rekor.in-memory.acceptance",
                key=rekor_key,
                operator=AUDIT_ABBREVIATION,
            )
        ],
        ctlogs=[
            _log_instance(
                base_url="http://ctfe.in-memory.acceptance",
                key=ct_key,
                operator=AUDIT_ABBREVIATION,
            )
        ],
        certificate_authorities=[
            trustroot_v1.CertificateAuthority(
                subject=common_v1.DistinguishedName(
                    organization="InMemoryAcceptance",
                    common_name="in-memory-acceptance-ca",
                ),
                uri="http://fulcio.in-memory.acceptance",
                cert_chain=common_v1.X509CertificateChain(
                    certificates=[
                        common_v1.X509Certificate(
                            raw_bytes=_b64(
                                ca_cert.public_bytes(
                                    encoding=serialization.Encoding.DER
                                )
                            )
                        )
                    ]
                ),
                valid_for=validity,
                operator="in-memory-fulcio",
            )
        ],
        timestamp_authorities=[],
    )
    return TrustedRoot(inner)


def build_world(
    *,
    sct_signer_purpose: str = CT_PURPOSE,
    sct_log_id_purpose: str = CT_PURPOSE,
    log_signer_purpose: str = ARTIFACT_PURPOSE,
    log_id_purpose: str = ARTIFACT_PURPOSE,
    sct_present: bool = True,
) -> KeyPurposeWorld:
    """
    Build a complete local acceptance world.

    The trusted root always approves `ct_key` for CT and `rekor_key` for the
    artifact log. The `*_signer_purpose` / `*_log_id_purpose` switches let a
    test point a piece of signing material at the key approved for the other
    purpose (the "approval not applicable" scenarios).
    """
    now = dt.datetime.now(dt.UTC)
    artifact = b"in-memory acceptance artifact \x00\x01\x02-payload"

    ca_key, ca_cert = _build_ca(now)
    ct_key = _generate_key()
    rekor_key = _generate_key()
    signer_key = _generate_key()

    purpose_keys = {
        CT_PURPOSE: ct_key,
        ARTIFACT_PURPOSE: rekor_key,
    }
    sct_signer = purpose_keys[sct_signer_purpose]
    sct_log_id = purpose_keys[sct_log_id_purpose].fingerprint
    log_signer = purpose_keys[log_signer_purpose]
    log_id = purpose_keys[log_id_purpose].fingerprint

    if sct_present:
        leaf_cert, sct_signer_fingerprint = _issue_sct_leaf(
            now=now,
            ca_key=ca_key,
            ca_cert=ca_cert,
            signer_key=signer_key,
            sct_signer=sct_signer,
            sct_log_id=sct_log_id,
            serial=0x58367_001,
        )
    else:
        leaf_cert = _build_leaf_cert(
            now=now,
            ca_key=ca_key,
            ca_cert=ca_cert,
            signer_public_key=signer_key.public_key,
            sct_extension=None,
            serial=0x58367_002,
        )
        sct_signer_fingerprint = sct_signer.fingerprint

    hashed_artifact = sha256_digest(artifact)
    artifact_signature = signer_key.private_key.sign(
        artifact, ec.ECDSA(hashes.SHA256())
    )

    entry, log_root_hash, checkpoint_envelope, integrated_time = _build_rekor_entry(
        now=now,
        leaf_cert=leaf_cert,
        artifact_signature=artifact_signature,
        hashed_artifact=hashed_artifact,
        log_signer=log_signer,
        log_id=log_id,
    )

    trusted_root = _build_trusted_root(
        now=now, ca_cert=ca_cert, ct_key=ct_key, rekor_key=rekor_key
    )
    verifier = Verifier(trusted_root=trusted_root)
    bundle = Bundle.from_parts(leaf_cert, artifact_signature, entry)

    return KeyPurposeWorld(
        now=now,
        artifact=artifact,
        ca_key=ca_key,
        ca_cert=ca_cert,
        ct_key=ct_key,
        rekor_key=rekor_key,
        signer_key=signer_key,
        trusted_root=trusted_root,
        verifier=verifier,
        leaf_cert=leaf_cert,
        bundle=bundle,
        ct_fingerprint=ct_key.fingerprint,
        rekor_fingerprint=rekor_key.fingerprint,
        sct_signer_fingerprint=sct_signer_fingerprint,
        log_signer_fingerprint=log_signer.fingerprint,
        log_root_hash=log_root_hash,
        checkpoint_envelope=checkpoint_envelope,
        integrated_time=integrated_time,
    )


DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
DSSE_PAYLOAD = json.dumps(
    {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "acceptance-artifact", "digest": {"sha256": "00" * 32}}],
        "predicateType": "https://example.com/key-purpose-acceptance/v1",
        "predicate": {"purpose": CT_PURPOSE + "+" + ARTIFACT_PURPOSE},
    },
    separators=(",", ":"),
).encode()


def build_dsse_world() -> KeyPurposeWorld:
    """
    Build a DSSE-enveloped acceptance world. The DSSE entry is recorded as a
    `dsse/0.0.1` transparency log entry, so `Verifier.verify_dsse` exercises
    the same CT/Rekor key-purpose checks through the second public entry.
    """
    now = dt.datetime.now(dt.UTC)
    ca_key, ca_cert = _build_ca(now)
    ct_key = _generate_key()
    rekor_key = _generate_key()
    signer_key = _generate_key()

    leaf_cert, sct_signer_fingerprint = _issue_sct_leaf(
        now=now,
        ca_key=ca_key,
        ca_cert=ca_cert,
        signer_key=signer_key,
        sct_signer=ct_key,
        sct_log_id=ct_key.fingerprint,
        serial=0x58367_003,
    )

    dsse_signature = signer_key.private_key.sign(
        _pae(DSSE_PAYLOAD_TYPE, DSSE_PAYLOAD), ec.ECDSA(hashes.SHA256())
    )
    envelope = DsseEnvelope(
        IntotoEnvelope(
            payload=base64.b64encode(DSSE_PAYLOAD),
            payload_type=DSSE_PAYLOAD_TYPE,
            signatures=[IntotoSignature(sig=base64.b64encode(dsse_signature))],
        )
    )

    # The dsse/0.0.1 entry body binds the payload hash and the envelope
    # signature/verifier certificate; `_validate_dsse_v001_entry_body`
    # re-checks exactly these fields.
    dsse_body = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "envelopeHash": {
                "algorithm": "sha256",
                "value": "00" * 32,
            },
            "payloadHash": {
                "algorithm": "sha256",
                "value": hashlib.sha256(DSSE_PAYLOAD).hexdigest(),
            },
            "signatures": [
                {
                    "signature": base64.b64encode(dsse_signature).decode(),
                    "verifier": base64_encode_pem_cert(leaf_cert),
                }
            ],
        },
    }
    canonical_body = json.dumps(dsse_body, separators=(",", ":")).encode()
    entry, log_root_hash, checkpoint_envelope, integrated_time = (
        _build_signed_log_entry(
            canonical_body,
            now=now,
            kind="dsse",
            version="0.0.1",
            log_signer=rekor_key,
            log_id=rekor_key.fingerprint,
        )
    )

    trusted_root = _build_trusted_root(
        now=now, ca_cert=ca_cert, ct_key=ct_key, rekor_key=rekor_key
    )
    verifier = Verifier(trusted_root=trusted_root)
    bundle = Bundle._from_parts(leaf_cert, envelope, entry)

    return KeyPurposeWorld(
        now=now,
        artifact=DSSE_PAYLOAD,
        ca_key=ca_key,
        ca_cert=ca_cert,
        ct_key=ct_key,
        rekor_key=rekor_key,
        signer_key=signer_key,
        trusted_root=trusted_root,
        verifier=verifier,
        leaf_cert=leaf_cert,
        bundle=bundle,
        ct_fingerprint=ct_key.fingerprint,
        rekor_fingerprint=rekor_key.fingerprint,
        sct_signer_fingerprint=sct_signer_fingerprint,
        log_signer_fingerprint=rekor_key.fingerprint,
        log_root_hash=log_root_hash,
        checkpoint_envelope=checkpoint_envelope,
        integrated_time=integrated_time,
    )


def _ct_ring_fingerprints(world: KeyPurposeWorld) -> list[str]:
    ring = world.trusted_root.ct_keyring(KeyringPurpose.VERIFY)
    return sorted(key.key_id.hex() for key in ring._keyring.values())


def _rekor_ring_fingerprints(world: KeyPurposeWorld) -> list[str]:
    ring = world.trusted_root.rekor_keyring(KeyringPurpose.VERIFY)
    return sorted(key.key_id.hex() for key in ring._keyring.values())


def _evaluate_ct(
    world: KeyPurposeWorld, ct_certificate: x509.Certificate | None
) -> ClassReport:
    approved = _ct_ring_fingerprints(world)
    root_instances = world.trusted_root._inner.ctlogs
    sources: dict[str, str] = {
        "trusted_root_ct_urls": ",".join(
            instance.base_url for instance in root_instances
        ),
        "audit_abbreviation": AUDIT_ABBREVIATION,
    }

    if ct_certificate is None:
        return ClassReport(
            purpose=CT_PURPOSE,
            status=EvidenceStatus.NOT_PROVIDED,
            approved_fingerprints=approved,
            material_fingerprint=None,
            sources=sources,
            detail="no certificate/SCT input was supplied for the CT evidence class",
        )

    try:
        sct = ct_certificate.extensions.get_extension_for_class(
            x509.PrecertificateSignedCertificateTimestamps
        ).value[0]
    except (x509.ExtensionNotFound, IndexError) as exc:
        return ClassReport(
            purpose=CT_PURPOSE,
            status=EvidenceStatus.UNKNOWN,
            approved_fingerprints=approved,
            material_fingerprint=None,
            sources={
                **sources,
                "certificate_subject": ct_certificate.subject.rfc4514_string(),
                "certificate_serial": str(ct_certificate.serial_number),
            },
            detail=f"certificate carries no verifiable SCT: {exc}",
        )

    material_fingerprint = sct.log_id.hex()
    sources.update(
        {
            "sct_log_id": material_fingerprint,
            "sct_timestamp_utc": sct.timestamp.isoformat(),
            "sct_entry_type": sct.entry_type.name,
            "sct_signature_algorithm": str(sct.signature_algorithm),
            "sct_hash_algorithm": sct.signature_hash_algorithm.name,
        }
    )

    try:
        verified_times = world.verifier._establish_time(world.bundle)
        if len(verified_times) < 1:
            raise VerificationError("not enough sources of verified time")
        chain = world.verifier._verify_chain_at_time(ct_certificate, verified_times[0])
        verify_sct(
            ct_certificate,
            chain,
            world.trusted_root.ct_keyring(KeyringPurpose.VERIFY),
        )
    except VerificationError as exc:
        return ClassReport(
            purpose=CT_PURPOSE,
            status=EvidenceStatus.REJECTED,
            approved_fingerprints=approved,
            material_fingerprint=material_fingerprint,
            sources=sources,
            detail=str(exc),
        )

    return ClassReport(
        purpose=CT_PURPOSE,
        status=EvidenceStatus.VERIFIED,
        approved_fingerprints=approved,
        material_fingerprint=material_fingerprint,
        sources=sources,
    )


def _evaluate_rekor(
    world: KeyPurposeWorld, entry: TransparencyLogEntry | None
) -> ClassReport:
    approved = _rekor_ring_fingerprints(world)
    sources: dict[str, str] = {
        "trusted_root_rekor_urls": ",".join(
            instance.base_url for instance in world.trusted_root._inner.tlogs
        ),
        "audit_abbreviation": AUDIT_ABBREVIATION,
    }

    if entry is None:
        return ClassReport(
            purpose=ARTIFACT_PURPOSE,
            status=EvidenceStatus.NOT_PROVIDED,
            approved_fingerprints=approved,
            material_fingerprint=None,
            sources=sources,
            detail="no artifact transparency log entry was supplied",
        )

    material_fingerprint = entry._inner.log_id.key_id.hex()
    proof = entry._inner.inclusion_proof
    try:
        signed_checkpoint = SignedCheckpoint.from_text(proof.checkpoint.envelope)
        sources.update(
            {
                "entry_log_id": material_fingerprint,
                "log_index": str(entry._inner.log_index),
                "integrated_time": str(entry._inner.integrated_time),
                "checkpoint_origin": signed_checkpoint.checkpoint.origin,
                "checkpoint_size": str(signed_checkpoint.checkpoint.log_size),
                "checkpoint_root_hash": signed_checkpoint.checkpoint.log_hash,
                "inclusion_root_hash": proof.root_hash.hex(),
                "checkpoint_key_hint": (
                    signed_checkpoint.signed_note.signatures[0].sig_hash.hex()
                ),
            }
        )
    except (VerificationError, IndexError) as exc:
        return ClassReport(
            purpose=ARTIFACT_PURPOSE,
            status=EvidenceStatus.UNKNOWN,
            approved_fingerprints=approved,
            material_fingerprint=material_fingerprint,
            sources=sources,
            detail=f"log entry checkpoint is not parseable: {exc}",
        )

    try:
        entry._verify(world.trusted_root.rekor_keyring(KeyringPurpose.VERIFY))
    except VerificationError as exc:
        return ClassReport(
            purpose=ARTIFACT_PURPOSE,
            status=EvidenceStatus.REJECTED,
            approved_fingerprints=approved,
            material_fingerprint=material_fingerprint,
            sources=sources,
            detail=str(exc),
        )

    return ClassReport(
        purpose=ARTIFACT_PURPOSE,
        status=EvidenceStatus.VERIFIED,
        approved_fingerprints=approved,
        material_fingerprint=material_fingerprint,
        sources=sources,
    )


def evaluate_key_purposes(
    world: KeyPurposeWorld,
    *,
    ct_certificate: Any = _UNSET,
    rekor_entry: Any = _UNSET,
) -> AcceptanceReport:
    """
    Evaluate the two evidence classes independently.

    Each class's verification failure or missing input is captured as a
    `ClassReport`; it never prevents the other class from being evaluated and
    reported with its selected fingerprints and sources.
    """
    ct_input = world.leaf_cert if ct_certificate is _UNSET else ct_certificate
    rekor_input = world.bundle.log_entry if rekor_entry is _UNSET else rekor_entry

    return AcceptanceReport(
        abbreviation=AUDIT_ABBREVIATION,
        classes={
            CT_PURPOSE: _evaluate_ct(world, ct_input),
            ARTIFACT_PURPOSE: _evaluate_rekor(world, rekor_input),
        },
    )


def run_acceptance(
    world: KeyPurposeWorld, *, artifact_input: bytes | None
) -> AcceptanceReport:
    """
    Acceptance entry point used by the audit scenario.

    The two log-key classes are always evaluated independently. The end-to-end
    `Verifier.verify_artifact` entry is only exercised when the artifact input
    is actually supplied; a missing input is recorded as
    `input_not_provided` rather than raising or discarding the log evidence.
    """
    report = evaluate_key_purposes(world)
    if artifact_input is None:
        report.entry_status = "input_not_provided"
        return report

    try:
        world.verifier.verify_artifact(artifact_input, world.bundle, _AllowAllPolicy())
    except VerificationError as exc:
        report.entry_status = "rejected"
        report.entry_error = str(exc)
    else:
        report.entry_status = "verified"
    return report


@pytest.fixture
def world_factory():
    def _factory(**overrides: Any) -> KeyPurposeWorld:
        return build_world(**overrides)

    return _factory


class TestKeyPurposeAcceptanceMatrix:
    """
    Two purposes x (success / approval-not-applicable / input-not-provided).
    """

    def test_success_each_purpose_uses_its_approved_fingerprint(
        self, world_factory, null_policy
    ) -> None:
        world = world_factory()

        # The real verification entry accepts the in-memory trust config and
        # locally generated materials end to end.
        world.verifier.verify_artifact(world.artifact, world.bundle, null_policy)

        report = evaluate_key_purposes(world)
        ct_report = report[CT_PURPOSE]
        rekor_report = report[ARTIFACT_PURPOSE]

        assert ct_report.status is EvidenceStatus.VERIFIED
        assert rekor_report.status is EvidenceStatus.VERIFIED

        # The fingerprints selected from the trusted root are the ones
        # registered for each purpose.
        assert ct_report.approved_fingerprints == [world.ct_fingerprint_hex]
        assert rekor_report.approved_fingerprints == [world.rekor_fingerprint_hex]

        # The signing material carries exactly the approved fingerprint.
        assert ct_report.material_fingerprint == world.ct_fingerprint_hex
        assert rekor_report.material_fingerprint == world.rekor_fingerprint_hex
        assert world.sct_signer_fingerprint == world.ct_fingerprint
        assert world.log_signer_fingerprint == world.rekor_fingerprint

        # The audit platform shows one shared abbreviation for both families,
        # but the underlying key fingerprints are distinct and purpose-bound.
        assert report.abbreviation == AUDIT_ABBREVIATION
        assert world.ct_fingerprint != world.rekor_fingerprint
        assert (
            ct_report.sources["audit_abbreviation"]
            == rekor_report.sources["audit_abbreviation"]
            == AUDIT_ABBREVIATION
        )

        # Detailed sources are recorded and queryable.
        assert ct_report.sources["sct_log_id"] == world.ct_fingerprint_hex
        assert ct_report.sources["sct_entry_type"] == "PRE_CERTIFICATE"
        assert rekor_report.sources["entry_log_id"] == world.rekor_fingerprint_hex
        assert rekor_report.sources["checkpoint_origin"] == (
            f"{AUDIT_ABBREVIATION} - 1"
        )
        assert rekor_report.sources["checkpoint_root_hash"] == (
            world.log_root_hash.hex()
        )
        assert rekor_report.sources["checkpoint_key_hint"] == (
            world.rekor_fingerprint[:4].hex()
        )

        acceptance = run_acceptance(world, artifact_input=world.artifact)
        assert acceptance.entry_status == "verified"
        assert acceptance.verified_purposes == [CT_PURPOSE, ARTIFACT_PURPOSE]

    @pytest.mark.parametrize(
        "sct_log_id_purpose",
        [CT_PURPOSE, ARTIFACT_PURPOSE],
        ids=["approved-fingerprint-foreign-signature", "foreign-log-id"],
    )
    def test_ct_approval_not_applicable_for_artifact_log_key(
        self, world_factory, null_policy, sct_log_id_purpose: str
    ) -> None:
        # The SCT is signed by the Rekor-approved key (the other purpose),
        # while the trusted root only approves the CT key for SCT verification.
        world = world_factory(
            sct_signer_purpose=ARTIFACT_PURPOSE,
            sct_log_id_purpose=sct_log_id_purpose,
        )

        with pytest.raises(VerificationError, match="failed to verify SCT"):
            world.verifier.verify_artifact(world.artifact, world.bundle, null_policy)

        report = evaluate_key_purposes(world)
        ct_report = report[CT_PURPOSE]
        rekor_report = report[ARTIFACT_PURPOSE]

        assert ct_report.status is EvidenceStatus.REJECTED
        assert "SCT verify failed" in (ct_report.detail or "")
        assert "invalid signature" in (ct_report.detail or "")
        # The CT ring still selects only the CT-approved fingerprint.
        assert ct_report.approved_fingerprints == [world.ct_fingerprint_hex]
        if sct_log_id_purpose == CT_PURPOSE:
            # The material claims the approved CT id but was signed by the
            # Rekor key: exact key selection still rejects the signature.
            assert ct_report.material_fingerprint == world.ct_fingerprint_hex
        else:
            # The material presents the other log's fingerprint; the CT
            # keyring has no such id and falls back to its only CT key.
            assert ct_report.material_fingerprint == world.rekor_fingerprint_hex

        # The artifact-transparency class is independent and remains valid:
        # its own checkpoint/SET are still signed by the approved Rekor key.
        assert rekor_report.status is EvidenceStatus.VERIFIED
        assert rekor_report.material_fingerprint == world.rekor_fingerprint_hex
        assert rekor_report.sources["checkpoint_origin"]
        assert rekor_report.sources["checkpoint_root_hash"]

        acceptance = run_acceptance(world, artifact_input=world.artifact)
        assert acceptance.entry_status == "rejected"
        assert CT_PURPOSE not in acceptance.verified_purposes
        assert ARTIFACT_PURPOSE in acceptance.verified_purposes

    def test_rekor_approval_not_applicable_for_ct_log_key(
        self, world_factory, null_policy
    ) -> None:
        # The artifact log entry's checkpoint/SET are signed by the CT-approved
        # key and carry that key's fingerprint as the entry log id.
        world = world_factory(
            log_signer_purpose=CT_PURPOSE,
            log_id_purpose=CT_PURPOSE,
        )

        with pytest.raises(VerificationError, match="invalid log entry"):
            world.verifier.verify_artifact(world.artifact, world.bundle, null_policy)

        report = evaluate_key_purposes(world)
        rekor_report = report[ARTIFACT_PURPOSE]
        ct_report = report[CT_PURPOSE]

        assert rekor_report.status is EvidenceStatus.REJECTED
        assert "checkpoint" in (rekor_report.detail or "").lower()
        # The Rekor ring selects only the Rekor-approved fingerprint.
        assert rekor_report.approved_fingerprints == [world.rekor_fingerprint_hex]
        assert rekor_report.material_fingerprint == world.ct_fingerprint_hex

        # The CT class is unaffected: its SCT is still signed by the
        # CT-approved key and verifies against the CT keyring.
        assert ct_report.status is EvidenceStatus.VERIFIED
        assert ct_report.material_fingerprint == world.ct_fingerprint_hex
        assert ct_report.sources["sct_log_id"] == world.ct_fingerprint_hex

        acceptance = run_acceptance(world, artifact_input=world.artifact)
        assert acceptance.entry_status == "rejected"
        assert ARTIFACT_PURPOSE not in acceptance.verified_purposes
        assert CT_PURPOSE in acceptance.verified_purposes

    def test_artifact_input_not_provided_keeps_log_evidence_queryable(
        self, world_factory
    ) -> None:
        world = world_factory()

        acceptance = run_acceptance(world, artifact_input=None)

        # Missing artifact input is an explicit state, not an exception that
        # discards the transparency evidence.
        assert acceptance.entry_status == "input_not_provided"
        assert acceptance.entry_error is None
        assert acceptance.verified_purposes == [CT_PURPOSE, ARTIFACT_PURPOSE]

        ct_report = acceptance[CT_PURPOSE]
        rekor_report = acceptance[ARTIFACT_PURPOSE]
        assert ct_report.status is EvidenceStatus.VERIFIED
        assert rekor_report.status is EvidenceStatus.VERIFIED
        assert ct_report.sources["sct_log_id"] == world.ct_fingerprint_hex
        assert rekor_report.sources["entry_log_id"] == (world.rekor_fingerprint_hex)
        # Detailed sources remain available through the report accessor.
        assert acceptance.sources_for(CT_PURPOSE)["sct_timestamp_utc"]
        assert acceptance.sources_for(ARTIFACT_PURPOSE)["checkpoint_origin"]

    def test_ct_input_unknown_leaves_rekor_result_and_sources(
        self, world_factory
    ) -> None:
        world = world_factory()

        report = evaluate_key_purposes(world, ct_certificate=None)
        ct_report = report[CT_PURPOSE]
        rekor_report = report[ARTIFACT_PURPOSE]

        assert ct_report.status is EvidenceStatus.NOT_PROVIDED
        assert ct_report.approved_fingerprints == [world.ct_fingerprint_hex]
        assert rekor_report.status is EvidenceStatus.VERIFIED
        assert rekor_report.material_fingerprint == world.rekor_fingerprint_hex
        assert rekor_report.sources["checkpoint_root_hash"] == (
            world.log_root_hash.hex()
        )

    def test_rekor_input_unknown_leaves_ct_result_and_sources(
        self, world_factory
    ) -> None:
        world = world_factory()

        report = evaluate_key_purposes(world, rekor_entry=None)
        ct_report = report[CT_PURPOSE]
        rekor_report = report[ARTIFACT_PURPOSE]

        assert rekor_report.status is EvidenceStatus.NOT_PROVIDED
        assert rekor_report.approved_fingerprints == [world.rekor_fingerprint_hex]
        assert ct_report.status is EvidenceStatus.VERIFIED
        assert ct_report.material_fingerprint == world.ct_fingerprint_hex
        assert ct_report.sources["sct_signature_algorithm"]

    def test_ct_material_without_sct_is_unknown_but_rekor_verifies(
        self, world_factory
    ) -> None:
        world = world_factory(sct_present=False)

        # The real entry cannot verify an SCT-less certificate.
        with pytest.raises(VerificationError, match="SCT"):
            world.verifier.verify_artifact(
                world.artifact, world.bundle, _AllowAllPolicy()
            )

        report = evaluate_key_purposes(world)
        ct_report = report[CT_PURPOSE]
        rekor_report = report[ARTIFACT_PURPOSE]

        assert ct_report.status is EvidenceStatus.UNKNOWN
        assert "no verifiable SCT" in (ct_report.detail or "")
        assert rekor_report.status is EvidenceStatus.VERIFIED
        assert rekor_report.sources["checkpoint_origin"]


class TestDsseVerificationEntryKeyPurpose:
    """
    `Verifier.verify_dsse` runs the same shared certificate/SCT and log-entry
    key-purpose checks as `verify_artifact`; a locally generated DSSE
    envelope backed by a dsse/0.0.1 entry must therefore bind the same
    CT and Rekor fingerprints.
    """

    def test_dsse_success_binds_ct_and_rekor_approved_fingerprints(
        self, null_policy
    ) -> None:
        world = build_dsse_world()

        payload_type, payload = world.verifier.verify_dsse(world.bundle, null_policy)

        assert payload_type == DSSE_PAYLOAD_TYPE
        assert payload == DSSE_PAYLOAD

        report = evaluate_key_purposes(world)
        assert report[CT_PURPOSE].status is EvidenceStatus.VERIFIED
        assert report[ARTIFACT_PURPOSE].status is EvidenceStatus.VERIFIED
        assert report[CT_PURPOSE].material_fingerprint == (world.ct_fingerprint_hex)
        assert report[ARTIFACT_PURPOSE].material_fingerprint == (
            world.rekor_fingerprint_hex
        )
        assert world.sct_signer_fingerprint == world.ct_fingerprint
        assert world.log_signer_fingerprint == world.rekor_fingerprint


class TestRealKeyFingerprintAnchors:
    """
    Preserve exact fingerprint assertions against the repository's real
    trusted-root fixtures and checked-in evidence. These tests need no network
    or TUF cache: the trusted roots are loaded from the test assets and the
    real verification mechanisms are exercised directly.
    """

    def test_production_root_keeps_ct_and_rekor_fingerprints_separate(
        self, asset
    ) -> None:
        root = TrustedRoot.from_file(str(asset("trusted_root/trustedroot.v1.json")))

        ct_ids = {
            key.key_id.hex()
            for key in root.ct_keyring(KeyringPurpose.VERIFY)._keyring.values()
        }
        rekor_ids = {
            key.key_id.hex()
            for key in root.rekor_keyring(KeyringPurpose.VERIFY)._keyring.values()
        }

        assert REAL_PRODUCTION_REKOR_FINGERPRINT in rekor_ids
        assert REAL_PRODUCTION_CT_2022_FINGERPRINT in ct_ids
        # Verification keyrings retain expired CT keys (allow_expired=True).
        assert REAL_PRODUCTION_CT_TEST_EXPIRED_FINGERPRINT in ct_ids
        assert ct_ids.isdisjoint(rekor_ids)

        # Every registered log id is exactly the SHA-256 SPKI fingerprint of
        # the public key carried by that same trusted-root instance.
        for instance in (*root._inner.tlogs, *root._inner.ctlogs):
            public_key = load_der_public_key(instance.public_key.raw_bytes)
            assert key_id(public_key) == instance.log_id.key_id

    def test_real_staging_sct_was_signed_by_approved_ct_fingerprint(
        self, asset
    ) -> None:
        root = TrustedRoot.from_file(str(asset(_STAGING_TRUSTED_ROOT_ASSET)))
        ct_ring = root.ct_keyring(KeyringPurpose.VERIFY)
        ct_ids = {key.key_id.hex() for key in ct_ring._keyring.values()}

        certificate = x509.load_pem_x509_certificate(asset("a.txt.crt").read_bytes())
        sct = certificate.extensions.get_extension_for_class(
            x509.PrecertificateSignedCertificateTimestamps
        ).value[0]

        assert sct.log_id.hex() == REAL_STAGING_CT_FINGERPRINT
        assert REAL_STAGING_CT_FINGERPRINT in ct_ids

        intermediate = x509.load_pem_x509_certificate(
            asset(_STAGING_FULCIO_INTERMEDIATE_ASSET).read_bytes()
        )
        fulcio_root = x509.load_pem_x509_certificate(
            asset(_STAGING_FULCIO_ROOT_ASSET).read_bytes()
        )

        # Exercises the real SCT reconstruction and CT keyring verification.
        verify_sct(certificate, [intermediate, fulcio_root], ct_ring)

    def test_real_staging_rekor_entry_was_signed_by_approved_rekor_fingerprint(
        self, asset
    ) -> None:
        root = TrustedRoot.from_file(str(asset(_STAGING_TRUSTED_ROOT_ASSET)))
        rekor_ring = root.rekor_keyring(KeyringPurpose.VERIFY)
        rekor_ids = {key.key_id.hex() for key in rekor_ring._keyring.values()}

        bundle = Bundle.from_json(asset("bundle.txt.sigstore").read_bytes())
        entry = bundle.log_entry

        assert entry._inner.log_id.key_id.hex() == REAL_STAGING_REKOR_FINGERPRINT
        assert REAL_STAGING_REKOR_FINGERPRINT in rekor_ids

        # Merkle inclusion proof, signed checkpoint and SET all verify against
        # the purpose-specific Rekor keyring from the checked-in root.
        entry._verify(rekor_ring)
