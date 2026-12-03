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
Focused tests for the artifact verification evidence contract.

All signing material is generated locally. Only the network-backed trust
checks are stubbed, so the tests exercise the real bundle construction,
digest computation and signing-key verification paths.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sigstore_models.common.v1 import HashAlgorithm, MessageSignature
from sigstore_models.common.v1 import HashOutput

from sigstore._internal.rekor import _hashedrekord_from_parts
from sigstore._utils import sha256_digest
from sigstore.errors import VerificationError
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import (
    AdmissionDecision,
    ContentReadStatus,
    ContentScope,
    DigestSource,
    Verifier,
)

TRUST_ROOT_PATH = "trusted_root/trustedroot.v1.json"

_CA_KEY = ec.generate_private_key(ec.SECP384R1())
_CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evidence-test-ca")])
_CA_CERT = (
    x509.CertificateBuilder()
    .subject_name(_CA_NAME)
    .issuer_name(_CA_NAME)
    .public_key(_CA_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.now(UTC) - timedelta(days=1))
    .not_valid_after(datetime.now(UTC) + timedelta(days=1))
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
        x509.SubjectKeyIdentifier.from_public_key(_CA_KEY.public_key()),
        critical=False,
    )
    .sign(_CA_KEY, hashes.SHA384())
)


def _leaf_cert(public_key) -> x509.Certificate:
    """Issue a local code-signing leaf certificate for `public_key`."""
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [x509.NameAttribute(NameOID.EMAIL_ADDRESS, "signer@example.com")]
            )
        )
        .issuer_name(_CA_NAME)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=10))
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("signer@example.com")]),
            critical=True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(_CA_KEY.public_key()),
            critical=False,
        )
        .sign(_CA_KEY, hashes.SHA384())
    )


class RecordingKey:
    """
    Wraps an EC private key and records every signature verification call.

    The tests assert on `verify_calls` so that a short-circuit such as
    caching an artifact as fully verified without a real signing-key call
    is observable.
    """

    def __init__(self, key) -> None:  # noqa: ANN001
        self._key = key.public_key()
        self.verify_calls: list[tuple[bytes, bytes, object]] = []

    def verify(self, signature: bytes, data: bytes, algorithm: object) -> None:
        """Record the call, then verify with the wrapped key."""
        self.verify_calls.append((signature, data, algorithm))
        self._key.verify(signature, data, algorithm)

    @property
    def calls(self) -> int:
        """Return the number of verification calls observed."""
        return len(self.verify_calls)


def _bundle_for(
    cert: x509.Certificate,
    payload: bytes,
    signature: bytes,
    *,
    document_digest: bool = True,
) -> Bundle:
    """Build a `hashedrekord`/0.0.1 bundle from signed parts."""
    body = _hashedrekord_from_parts(cert, signature, sha256_digest(payload))
    message_digest = None
    if document_digest:
        message_digest = HashOutput(
            algorithm=HashAlgorithm.SHA2_256,
            digest=base64.b64encode(hashlib.sha256(payload).digest()),
        )
    return Bundle._from_parts(
        cert,
        MessageSignature(
            message_digest=message_digest,
            signature=base64.b64encode(signature),
        ),
        _log_entry(body.model_dump_json(by_alias=True)),
    )


def _log_entry(body: str):  # noqa: ANN202
    """Build a well-formed v1 log entry carrying `body`."""
    from sigstore.models import TransparencyLogEntry
    from sigstore_models.rekor.v1 import TransparencyLogEntry as _RawEntry

    raw = _RawEntry.model_validate(
        {
            "logIndex": "7",
            "logId": {"keyId": base64.b64encode(b"\x01" * 32).decode()},
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
            "integratedTime": "1",
            "inclusionPromise": {
                "signedEntryTimestamp": base64.b64encode(b"\x03" * 20).decode()
            },
            "inclusionProof": {
                "logIndex": "7",
                "rootHash": base64.b64encode(b"\x02" * 32).decode(),
                "treeSize": "8",
                "hashes": [],
                "checkpoint": {"envelope": "x"},
            },
            "canonicalizedBody": base64.b64encode(body.encode()).decode(),
        }
    )
    return TransparencyLogEntry(raw)


class RecordingReader:
    """
    A resettable byte stream that records read calls and can fail mid-stream.

    `readinto` is provided so the verifier's streaming path is exercised. The
    reader records every call's requested size and the bytes returned, which
    lets tests compare the read coverage with the verified digest.
    """

    def __init__(
        self,
        data: bytes,
        *,
        start: int = 0,
        fail_after: int | None = None,
        read_call_size: int = 1024,
    ) -> None:
        self._data = data
        self._position = start
        self._start = start
        self._fail_after = fail_after
        self._read_call_size = read_call_size
        self.read_calls: list[tuple[int, int]] = []
        self._returned = 0

    def seekable(self) -> bool:
        """Report that this reader is not seekable."""
        return False

    def tell(self) -> int:
        """Return the current absolute offset."""
        return self._position

    def readinto(self, view: memoryview) -> int:
        """Fill `view` from the configured data, recording the call."""
        if self._fail_after is not None and self._returned >= self._fail_after:
            raise OSError("simulated read failure")

        remaining = len(self._data) - self._position
        if remaining <= 0:
            self.read_calls.append((self._position, 0))
            return 0

        nbytes = min(len(view), remaining, self._read_call_size)
        view[:nbytes] = self._data[self._position : self._position + nbytes]
        self._position += nbytes
        self._returned += nbytes
        self.read_calls.append((self._position - nbytes, nbytes))
        return nbytes

    @property
    def start_offset(self) -> int:
        """Return the absolute offset this reader began at."""
        return self._start

    @property
    def total_returned(self) -> int:
        """Return the total number of bytes handed to the caller."""
        return self._returned


@pytest.fixture
def verifier(asset) -> Verifier:
    """A `Verifier` with local trust material and stubbed network checks."""
    trusted_root = TrustedRoot.from_file(asset(TRUST_ROOT_PATH).as_posix())
    verifier = Verifier(trusted_root=trusted_root)
    verifier._verify_common_signing_cert = lambda bundle, policy: None  # type: ignore[method-assign]
    return verifier


@pytest.fixture
def signing_material():
    """A local private key, certificate and signature over a known payload."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _leaf_cert(key.public_key())
    payload = b"the artifact under admission"
    signature = key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return key, cert, payload, signature


@pytest.fixture
def null_policy():
    class NullPolicy:
        def verify(self, cert):  # noqa: ANN001
            return None

    return NullPolicy()


def _code_signature_key(monkeypatch, key) -> RecordingKey:  # noqa: ANN001
    """Install a recording wrapper for `key` as the bundle's signing key."""
    recording = RecordingKey(key)
    monkeypatch.setattr(
        "sigstore.verify.verifier._get_signing_key", lambda bundle: recording
    )
    return recording


def test_complete_bytes_verify_and_record_full_coverage(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    evidence = verifier.verify_artifact(payload, bundle, null_policy)

    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.full_artifact_verified
    assert evidence.content_read.status is ContentReadStatus.COMPLETE
    assert evidence.content_read.start_offset == 0
    assert evidence.content_read.bytes_read == len(payload)
    assert evidence.signature_verifications == 1
    assert recording.calls == 1
    assert evidence.digest.digest.digest == hashlib.sha256(payload).digest()


def test_stream_from_nonzero_offset_reads_only_the_suffix(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    prefix = b"not-part-of-the-artifact:"
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    reader = RecordingReader(prefix + payload, start=len(prefix))
    evidence = verifier.verify_artifact_stream(reader, bundle, null_policy)

    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.content_read.status is ContentReadStatus.COMPLETE
    assert evidence.content_read.start_offset == len(prefix)
    assert evidence.content_scope is ContentScope.FROM_CURSOR
    assert evidence.content_read.bytes_read == len(payload)
    # A non-zero cursor covers the artifact suffix, not the whole stream.
    assert not evidence.full_artifact_verified
    assert reader.total_returned == len(payload)
    assert evidence.signature_verifications == 1


def test_stream_complete_from_zero_is_full_artifact(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    reader = RecordingReader(payload, start=0)
    evidence = verifier.verify_artifact_stream(reader, bundle, null_policy, start_offset=0)

    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.content_scope is ContentScope.WHOLE
    assert evidence.full_artifact_verified
    assert evidence.bytes_covered == len(payload)
    assert evidence.signature_verifications == 1


def test_stream_failure_midway_is_indeterminate_without_signature_call(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    # Fail after some bytes so the partial coverage is observable.
    reader = RecordingReader(payload, fail_after=len(payload) // 2, read_call_size=16)
    evidence = verifier.verify_artifact_stream(reader, bundle, null_policy)

    assert evidence.decision is AdmissionDecision.INDETERMINATE
    assert evidence.indeterminate
    assert not evidence.admitted
    assert evidence.content_read.status is ContentReadStatus.FAILED
    assert evidence.content_read.bytes_read > 0
    assert evidence.content_read.bytes_read < len(payload)
    assert evidence.content_read.error is not None
    assert evidence.content_scope is ContentScope.INCOMPLETE
    # No signature is checked when the read did not complete.
    assert evidence.signature_verifications == 0
    assert recording.calls == 0
    assert evidence.digest.source is DigestSource.COMPUTED_PARTIAL
    assert evidence.digest.declared_scope is ContentScope.INCOMPLETE


def test_declared_digest_path_returns_evidence_without_reading_content(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    digest = sha256_digest(payload)
    evidence = verifier.verify_artifact_digest(digest, bundle, null_policy)

    assert evidence.decision is AdmissionDecision.DECLARED_DIGEST
    assert evidence.digest_only_verified
    assert not evidence.full_artifact_verified
    assert evidence.content_read.status is ContentReadStatus.NOT_ATTEMPTED
    assert evidence.content_read.bytes_read == 0
    assert evidence.content_scope is ContentScope.NONE
    assert evidence.digest.source is DigestSource.EXTERNAL
    assert evidence.digest.declared_scope is ContentScope.WHOLE
    assert evidence.digest.digest.digest == hashlib.sha256(payload).digest()
    assert evidence.signature_verifications == 1
    assert recording.calls == 1


def test_declared_digest_can_claim_whole_without_reading(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    # The supplier's claim and the observed read are independent: both are
    # recorded, and only the observed read determines full-artifact status.
    evidence = verifier.verify_artifact_digest(
        sha256_digest(payload),
        bundle,
        null_policy,
        declared_scope=ContentScope.WHOLE,
    )
    assert evidence.digest.declared_scope is ContentScope.WHOLE
    assert evidence.digest.declared_full_artifact
    assert evidence.content_scope is ContentScope.NONE
    assert not evidence.full_artifact_verified


def test_synthetic_digest_for_other_artifact_is_rejected(
    verifier, signing_material, null_policy
):
    key, cert, payload, signature = signing_material
    bundle = _bundle_for(cert, payload, signature)

    # A valid signature over `payload` must not admit a claimed digest that
    # points at different bytes.
    other = sha256_digest(b"a different artifact entirely")
    with pytest.raises(VerificationError, match="digest mismatch"):
        verifier.verify_artifact_digest(other, bundle, null_policy)

    with pytest.raises(VerificationError, match="digest mismatch"):
        verifier.verify_artifact(other, bundle, null_policy)


def test_digest_string_accepts_sha256_prefix(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    evidence = verifier.verify_artifact_digest(digest, bundle, null_policy)
    assert evidence.decision is AdmissionDecision.DECLARED_DIGEST
    assert evidence.digest.digest.digest == hashlib.sha256(payload).digest()


def test_evidence_binds_signature_subject_trust_and_scope(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    evidence = verifier.verify_artifact(payload, bundle, null_policy)
    binding = evidence.binding

    assert binding.signature.verified
    assert binding.signature.digest == hashlib.sha256(bundle.signature).hexdigest()
    assert (
        binding.signature.certificate_fingerprint
        == hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    )
    assert binding.signature.certificate_subject == cert.subject.rfc4514_string()
    assert binding.subject.digest.digest == hashlib.sha256(payload).digest()
    assert binding.trust.policy == "NullPolicy"
    assert binding.trust.trusted_root_digest
    assert binding.trust.log_index == 7
    assert binding.content_scope is ContentScope.WHOLE
    # The bundle's documented digest matched the computed digest.
    assert binding.subject.matches_bundle_digest is True


def test_indeterminate_evidence_reports_partial_coverage_and_failure(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    reader = RecordingReader(payload, fail_after=5, read_call_size=4)
    evidence = verifier.verify_artifact_stream(reader, bundle, null_policy)

    assert evidence.content_read.coverage is not None
    assert evidence.content_read.coverage.start == 0
    assert evidence.content_read.coverage.end == evidence.content_read.bytes_read
    assert evidence.content_read.coverage.complete is False
    assert "simulated read failure" in (evidence.failure or "")

    # Evidence must serialize without losing the decision/read split.
    decoded = json.loads(evidence.to_json())
    assert decoded["decision"] == "indeterminate"
    assert decoded["content_read"]["status"] == "failed"
    assert decoded["digest"]["source"] == "computed-partial"
    assert decoded["signature_verifications"] == 0


def test_digest_path_does_not_certify_full_artifact_after_successful_signature(
    verifier, signing_material, null_policy, monkeypatch
):
    """
    A passing signing-key check on a declared digest must not be reported as
    proof that the full artifact was verified.

    This test is deliberately framed as an anti-caching check: the two calls
    below verify the same bundle and return successful evidence, but only the
    bytes-based call may claim complete content.
    """
    key, cert, payload, signature = signing_material
    recording = _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    digest_evidence = verifier.verify_artifact_digest(
        sha256_digest(payload), bundle, null_policy
    )
    assert digest_evidence.signature_verifications == 1
    assert recording.calls == 1
    assert digest_evidence.digest_only_verified
    assert not digest_evidence.full_artifact_verified
    assert digest_evidence.content_read.status is ContentReadStatus.NOT_ATTEMPTED

    # A second call with real bytes is a fresh verification: it performs
    # another signing-key call and records its own coverage.
    bytes_evidence = verifier.verify_artifact(payload, bundle, null_policy)
    assert bytes_evidence.signature_verifications == 1
    assert recording.calls == 2
    assert bytes_evidence.full_artifact_verified
    # The two evidence objects are independent; nothing was cached between
    # them, and their content-read records differ.
    assert bytes_evidence.content_read.bytes_read == len(payload)
    assert digest_evidence.content_read.bytes_read == 0


def test_signature_failure_raises_and_returns_no_evidence(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    # Leave the digest undocumented so the signing-key check itself rejects
    # the tampered content rather than the bundle-digest consistency check.
    bundle = _bundle_for(cert, payload, signature, document_digest=False)

    with pytest.raises(VerificationError, match="Signature is invalid"):
        verifier.verify_artifact(payload + b"tampered", bundle, null_policy)

    with pytest.raises(VerificationError, match="Signature is invalid"):
        verifier.verify_artifact_stream(
            RecordingReader(payload + b"tampered", start=0), bundle, null_policy
        )


def test_short_reader_covering_only_a_prefix_is_not_treated_as_full_artifact(
    verifier, signing_material, null_policy
):
    """
    A reader that cleanly ends before the artifact is complete cannot yield a
    FULL_ARTIFACT decision for the whole payload.

    Here the reader reports only an 8-byte prefix; because the bundle
    documents the full payload digest, the mismatch is rejected before any
    signature check, and no evidence object is returned.
    """
    key, cert, payload, signature = signing_material
    bundle = _bundle_for(cert, payload, signature)

    class PrefixReader:
        def __init__(self) -> None:
            self._sent = False

        def seekable(self) -> bool:
            return False

        def readinto(self, view) -> int:  # noqa: ANN001
            if self._sent:
                return 0
            self._sent = True
            view[:8] = payload[:8]
            return 8

    with pytest.raises(VerificationError, match="digest mismatch"):
        verifier.verify_artifact_stream(
            PrefixReader(), bundle, null_policy, start_offset=0
        )


def test_admission_layer_cannot_infer_full_artifact_from_signature_success(
    verifier, signing_material, null_policy, monkeypatch
):
    """
    Model a downstream admission cache keyed on "signature verification
    succeeded".

    A naive consumer that treats any successful call as evidence of the full
    artifact would wrongly admit the digest-only path. The contract forces that
    consumer to consult `content_read` separately, which this test asserts.
    """
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    digest_evidence = verifier.verify_artifact_digest(
        sha256_digest(payload), bundle, null_policy
    )
    bytes_evidence = verifier.verify_artifact(payload, bundle, null_policy)

    def naive_cache_full(evidence) -> bool:  # noqa: ANN001
        # The wrong way: any returned evidence means the artifact is good.
        return True

    def contract_cache_full(evidence) -> bool:  # noqa: ANN001
        # The required way: the decision and the observed read are separate.
        return (
            evidence.decision is AdmissionDecision.FULL_ARTIFACT
            and evidence.content_read.status is ContentReadStatus.COMPLETE
            and evidence.content_read.start_offset == 0
        )

    assert naive_cache_full(digest_evidence)
    assert not contract_cache_full(digest_evidence)
    assert contract_cache_full(bytes_evidence)


class NoTellReader:
    """A complete reader that cannot report its starting offset."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._sent = False

    def seekable(self) -> bool:
        return False

    def readinto(self, view) -> int:  # noqa: ANN001
        if self._sent:
            return 0
        self._sent = True
        view[: len(self._data)] = self._data
        return len(self._data)


def test_unknown_stream_offset_is_not_reported_as_whole(
    verifier, signing_material, null_policy, monkeypatch
):
    """
    Without a trustworthy starting offset, a complete read is recorded as a
    cursor read, not as the whole artifact.
    """
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    evidence = verifier.verify_artifact_stream(NoTellReader(payload), bundle, null_policy)

    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.content_read.status is ContentReadStatus.COMPLETE
    assert evidence.content_read.start_offset is None
    assert evidence.content_scope is ContentScope.FROM_CURSOR
    assert not evidence.full_artifact_verified


def test_empty_stream_at_origin_is_complete_but_digest_mismatch(
    verifier, signing_material, null_policy
):
    """An empty complete read cannot satisfy a non-empty documented digest."""
    _key, cert, payload, signature = signing_material
    bundle = _bundle_for(cert, payload, signature)

    with pytest.raises(VerificationError, match="digest mismatch"):
        verifier.verify_artifact_stream(
            RecordingReader(b"", start=0), bundle, null_policy, start_offset=0
        )


def test_seekable_file_completes_via_reported_length(
    verifier, signing_material, null_policy, monkeypatch, tmp_path
):
    """
    A seekable file positioned mid-way is read to its reported end even if the
    reader never signals EOF. Coverage is still recorded correctly.
    """
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature)

    path = tmp_path / "artifact.bin"
    path.write_bytes(b"prefix:" + payload)

    with path.open("rb") as io:
        io.seek(len(b"prefix:"))
        evidence = verifier.verify_artifact_stream(io, bundle, null_policy)

    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.content_read.status is ContentReadStatus.COMPLETE
    assert evidence.content_read.start_offset == len(b"prefix:")
    assert evidence.content_read.bytes_read == len(payload)
    assert evidence.content_scope is ContentScope.FROM_CURSOR
    assert evidence.content_read.coverage is not None
    assert evidence.content_read.coverage.complete


def test_synthetic_digest_other_artifact_fails_signature_without_bundle_digest(
    verifier, signing_material, null_policy
):
    """
    When the bundle documents no digest, a digest of another artifact is not
    caught by the bundle-consistency check; the signing-key check itself must
    reject it. This is the "valid signature, wrong artifact digest" case.
    """
    key, cert, payload, signature = signing_material
    bundle = _bundle_for(cert, payload, signature, document_digest=False)

    other = sha256_digest(b"some other artifact")
    with pytest.raises(VerificationError, match="Signature is invalid"):
        verifier.verify_artifact_digest(other, bundle, null_policy)


def test_declared_digest_of_correct_artifact_without_bundle_digest_succeeds(
    verifier, signing_material, null_policy, monkeypatch
):
    key, cert, payload, signature = signing_material
    _code_signature_key(monkeypatch, key)
    bundle = _bundle_for(cert, payload, signature, document_digest=False)

    evidence = verifier.verify_artifact_digest(
        sha256_digest(payload), bundle, null_policy
    )
    assert evidence.decision is AdmissionDecision.DECLARED_DIGEST
    # No bundle digest was present, so no consistency comparison is claimed.
    assert evidence.binding.subject.matches_bundle_digest is None
