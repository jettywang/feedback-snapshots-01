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
Offline acceptance tests for versioned, batch admission of DSSE envelopes.

These tests generate real, locally-signed DSSE envelopes and run them through
Sigstore's real `Verifier.verify_dsse` and `sigstore.verify.policy.Identity`
entry points. Only the network/TUF-dependent shared certificate steps
(establishing verified time, chain, SCT and transparency-log validation) are
stubbed, mirroring `TestSigningKeyTypes` in `test_verifier.py`; the DSSE
cryptographic check, log-entry consistency check and identity policy are all
exercised for real.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pretend
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sigstore_models.intoto import Envelope as _Envelope
from sigstore_models.intoto import Signature as _Signature

from sigstore._utils import base64_encode_pem_cert
from sigstore.dsse import Envelope, StatementBuilder, Subject
from sigstore.verify.batch import (
    AdmissionOutcome,
    BatchItem,
    BatchReport,
    BatchVerifier,
    IdentityRegistry,
    RegisteredIdentity,
)
from sigstore.verify.verifier import Verifier

_ISSUER_OID = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
_ISSUER = "https://token.example.test"
_ALICE = "alice@example.test"
_BOB = "bob@example.test"

_CA_KEY = ec.generate_private_key(ec.SECP384R1())
_CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
_NOW = datetime.now(UTC)
_CA_CERT = (
    x509.CertificateBuilder()
    .subject_name(_CA_NAME)
    .issuer_name(_CA_NAME)
    .public_key(_CA_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_NOW - timedelta(days=1))
    .not_valid_after(_NOW + timedelta(days=1))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(_CA_KEY, hashes.SHA384())
)


def _leaf_cert(identity: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Issue a code-signing leaf cert carrying `identity` as its SAN."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(_CA_NAME)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(minutes=1))
        .not_valid_after(_NOW + timedelta(days=1))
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
            x509.SubjectAlternativeName([x509.RFC822Name(identity)]), critical=True
        )
        .add_extension(
            x509.UnrecognizedExtension(_ISSUER_OID, _ISSUER.encode()), critical=False
        )
        .sign(_CA_KEY, hashes.SHA384())
    )
    return key, cert


def _statement(label: str):
    return (
        StatementBuilder()
        .subjects(
            [
                Subject(
                    name="artifact",
                    digest={"sha256": hashlib.sha256(b"artifact").hexdigest()},
                )
            ]
        )
        .predicate_type("https://example.test/predicate/v1")
        .predicate({"label": label})
        .build()
    )


def _dsse_bundle(identity: str, label: str, *, tampered: bool = False):
    """Build a real, locally-signed DSSE bundle for `identity`."""
    key, cert = _leaf_cert(identity)
    statement = _statement(label)
    signature = key.sign(statement._pae(), ec.ECDSA(hashes.SHA256()))

    # A tampered payload keeps the original, now-invalid signature.
    payload = statement._contents + (b" " if tampered else b"")
    envelope = Envelope(
        _Envelope(
            payload=base64.b64encode(payload),
            payload_type=Envelope._TYPE,
            signatures=[_Signature(sig=base64.b64encode(signature))],
        )
    )

    body = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "envelopeHash": {"algorithm": "sha256", "value": "00" * 32},
            "payloadHash": {
                "algorithm": "sha256",
                "value": hashlib.sha256(payload).hexdigest(),
            },
            "signatures": [
                {
                    "signature": base64.b64encode(signature).decode(),
                    "verifier": base64_encode_pem_cert(cert),
                }
            ],
        },
    }
    log_entry = pretend.stub(
        _verify=pretend.call_recorder(lambda keyring: None),
        _inner=pretend.stub(
            kind_version=pretend.stub(kind="dsse", version="0.0.1"),
            canonicalized_body=json.dumps(body).encode(),
        ),
    )
    bundle = pretend.stub(
        signing_certificate=cert,
        _dsse_envelope=envelope,
        log_entry=log_entry,
    )
    return bundle


@pytest.fixture
def verifier(monkeypatch) -> Verifier:
    """A real offline Verifier whose DSSE path runs cryptographically."""
    verifier = Verifier.staging(offline=True)
    verifier._fulcio_certificate_chain = [_CA_CERT]
    # Steps (0)-(6) need live time, chain, SCT and log services; stub them so
    # the DSSE signature (7) and log-body consistency (8) checks run for real.
    monkeypatch.setattr(
        verifier, "_verify_common_signing_cert", lambda bundle, policy: None
    )
    return verifier


def _outcomes(report: BatchReport) -> dict[str, AdmissionOutcome]:
    return {result.name: result.outcome for result in report.results}


def test_batch_admission_versioning_and_failure_reasons(verifier: Verifier) -> None:
    # Two legitimate envelopes, each signed by a different registered identity.
    alice_bundle = _dsse_bundle(_ALICE, "a")
    bob_bundle = _dsse_bundle(_BOB, "b")
    # A plain test input that cannot verify but claims the same identity as
    # the first (alice) envelope.
    alice_tampered = _dsse_bundle(_ALICE, "a", tampered=True)

    items = [
        BatchItem(name="envelope-a", bundle=alice_bundle, claimed_identity=_ALICE),
        BatchItem(name="envelope-b", bundle=bob_bundle, claimed_identity=_BOB),
        BatchItem(
            name="plain-input-x", bundle=alice_tampered, claimed_identity=_ALICE
        ),
    ]

    # Policy version 0 admits both alice and bob.
    registry = IdentityRegistry(
        [
            RegisteredIdentity(identity=_ALICE, issuer=_ISSUER),
            RegisteredIdentity(identity=_BOB, issuer=_ISSUER),
        ]
    )
    assert registry.version == 0

    batch_verifier = BatchVerifier(verifier, registry)

    # Batch 1 starts and pins policy version 0.
    pinned = registry.snapshot()
    assert pinned.version == 0

    # The first envelope is verified before the on-call update happens.
    first = batch_verifier.verify_item(items[0], pinned)
    assert first.outcome is AdmissionOutcome.ALLOWED
    assert first.policy_version == 0
    assert first.presented_identity == _ALICE

    # On-call updates the next shift's list while the batch is in flight:
    # bob is removed, bumping the registry to version 1.
    updated = registry.update([RegisteredIdentity(identity=_ALICE, issuer=_ISSUER)])
    assert updated.version == 1
    # The already-pinned snapshot is immutable and stays on version 0.
    assert pinned.version == 0
    assert _BOB in pinned

    # The same batch completes against its original version-0 snapshot.
    rest = [batch_verifier.verify_item(item, pinned) for item in items[1:]]
    report_one = BatchReport(
        batch_id="batch-1",
        policy_version=pinned.version,
        results=(first, *rest),
    )

    assert report_one.policy_version == 0
    outcomes_one = _outcomes(report_one)
    # bob was still admitted because the in-flight batch kept policy v0.
    assert outcomes_one == {
        "envelope-a": AdmissionOutcome.ALLOWED,
        "envelope-b": AdmissionOutcome.ALLOWED,
        # The tampered input fails envelope verification, even though alice is
        # a registered identity; it is never evaluated against the identity list.
        "plain-input-x": AdmissionOutcome.ENVELOPE_FAILED,
    }
    tampered_result = next(
        result for result in report_one.results if result.name == "plain-input-x"
    )
    assert tampered_result.presented_identity == _ALICE
    assert tampered_result.claimed_identity == _ALICE
    assert tampered_result.detail == "DSSE: invalid signature"
    assert {result.policy_version for result in report_one.results} == {0}

    # A newly started batch picks up the updated, version-1 policy.
    report_two = batch_verifier.run_batch("batch-2", items)
    assert report_two.policy_version == 1
    outcomes_two = _outcomes(report_two)
    assert outcomes_two == {
        "envelope-a": AdmissionOutcome.ALLOWED,
        # bob is no longer on the list: a valid envelope but identity not
        # allowed -- a distinct reason from the tampered input's failure.
        "envelope-b": AdmissionOutcome.IDENTITY_NOT_ALLOWED,
        "plain-input-x": AdmissionOutcome.ENVELOPE_FAILED,
    }
    assert {result.policy_version for result in report_two.results} == {1}

    # The two rejection reasons are reported separately.
    envelope_failures = report_two.by_outcome(AdmissionOutcome.ENVELOPE_FAILED)
    assert [(result.name, result.detail) for result in envelope_failures] == [
        ("plain-input-x", "DSSE: invalid signature")
    ]

    bob_result = next(
        result for result in report_two.results if result.name == "envelope-b"
    )
    assert bob_result.outcome is AdmissionOutcome.IDENTITY_NOT_ALLOWED
    assert bob_result.presented_identity == _BOB
    assert "is not in the identity policy" in (bob_result.detail or "")

    assert len(report_two.allowed) == 1
    assert len(report_two.rejected) == 2


def test_valid_envelope_but_unregistered_identity(verifier: Verifier) -> None:
    # A perfectly valid envelope whose signer was never registered.
    carol_bundle = _dsse_bundle("carol@example.test", "c")
    registry = IdentityRegistry(
        [RegisteredIdentity(identity=_ALICE, issuer=_ISSUER)]
    )
    report = BatchVerifier(verifier, registry).run_batch(
        "batch",
        [
            BatchItem(
                name="envelope-c",
                bundle=carol_bundle,
                claimed_identity="carol@example.test",
            )
        ],
    )

    (result,) = report.results
    assert result.outcome is AdmissionOutcome.IDENTITY_NOT_ALLOWED
    assert result.presented_identity == "carol@example.test"
    assert result.policy_version == 0
