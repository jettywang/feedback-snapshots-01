import hashlib
import json
import os
from collections.abc import Iterator
from typing import Any

import pytest

from jwt import decode, encode
from jwt.algorithms import (
    ECAlgorithm,
    HMACAlgorithm,
    RSAAlgorithm,
    has_crypto,
)
from jwt.api_jwk import PyJWK, PyJWKSet
from jwt.exceptions import InvalidSignatureError, KeyInventoryError, PyJWKError
from jwt.key_inventory import (
    PURPOSE_INTERNAL,
    PURPOSE_VERIFY,
    KeyInventory,
    inspect_claims,
)
from jwt.types import JWKDict

from .utils import crypto_required

if has_crypto:
    from cryptography.hazmat.primitives.asymmetric.ec import (
        SECP256R1,
        EllipticCurvePrivateKey,
        generate_private_key,
    )
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        RSAPrivateKey,
        generate_private_key as generate_rsa_private_key,
    )

# JWK members that must never appear in an inventory report or provenance.
SECRET_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "k")


def _rsa_key() -> RSAPrivateKey:
    return generate_rsa_private_key(public_exponent=65537, key_size=2048)


def _ec_private_key() -> EllipticCurvePrivateKey:
    return generate_private_key(SECP256R1())


def _rsa_jwk(kid: str, **overrides: Any) -> JWKDict:
    jwk: JWKDict = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(
        _rsa_key().public_key(), as_dict=True
    )
    jwk.update({"alg": "RS256", "kid": kid})
    jwk.update(overrides)
    return jwk


def _ec_jwk(kid: str, **overrides: Any) -> JWKDict:
    jwk: JWKDict = ECAlgorithm(ECAlgorithm.SHA256).to_jwk(
        _ec_private_key().public_key(), as_dict=True
    )
    jwk.update({"alg": "ES256", "kid": kid})
    jwk.update(overrides)
    return jwk


def _hmac_jwk(kid: str, **overrides: Any) -> JWKDict:
    jwk: JWKDict = json.loads(HMACAlgorithm(hashlib.sha256).to_jwk(os.urandom(32)))
    jwk.update({"alg": "HS256", "kid": kid})
    jwk.update(overrides)
    return jwk


def _walk_values(obj: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, value
            yield from _walk_values(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_values(item)


class TestInspectClaims:
    def test_sig_use_allows_verification(self) -> None:
        report = inspect_claims({"kty": "RSA", "use": "sig"})
        assert report.allows_verify is True
        assert report.public_key_use == "sig"

    def test_absent_use_defaults_to_allowed(self) -> None:
        report = inspect_claims({"kty": "RSA"})
        assert report.allows_verify is True
        assert any("no use claim" in reason for reason in report.reasons)

    def test_enc_use_blocks_verification(self) -> None:
        report = inspect_claims({"kty": "RSA", "use": "enc"})
        assert report.allows_verify is False

    def test_unknown_use_blocks_verification(self) -> None:
        report = inspect_claims({"kty": "RSA", "use": "wrapKey"})
        assert report.allows_verify is False

    @pytest.mark.parametrize(
        "ops,allowed",
        [
            (["verify"], True),
            (["verifyMac"], True),
            (["sign"], True),
            (["signMac"], True),
            (["encrypt", "decrypt"], False),
        ],
    )
    def test_key_ops_verification_operations(
        self, ops: list[str], allowed: bool
    ) -> None:
        assert inspect_claims({"kty": "oct", "key_ops": ops}).allows_verify is allowed

    def test_key_ops_must_be_strings(self) -> None:
        report = inspect_claims({"kty": "oct", "key_ops": ["verify", 4]})
        assert report.allows_verify is False

    def test_duplicate_key_ops_rejected(self) -> None:
        report = inspect_claims({"kty": "oct", "key_ops": ["verify", "verify"]})
        assert report.allows_verify is False

    def test_inconsistent_use_and_key_ops_rejected(self) -> None:
        report = inspect_claims(
            {"kty": "oct", "use": "sig", "key_ops": ["encrypt"]}
        )
        assert report.allows_verify is False
        assert any("inconsistent" in reason for reason in report.reasons)

    def test_private_material_detection(self) -> None:
        assert inspect_claims(
            {"kty": "oct", "k": "secret"}
        ).contains_private_material
        assert not inspect_claims(
            {"kty": "RSA", "n": "x", "e": "AQAB"}
        ).contains_private_material


@crypto_required
class TestSingleAndSetReads:
    def test_same_named_material_read_as_single_key(self) -> None:
        material = _rsa_jwk("shared-kid")
        inventory = KeyInventory(
            approvals={("team-a", "shared-kid"): {PURPOSE_VERIFY}}
        )

        entry = inventory.register_jwk("team-a", material)

        assert entry.provenance.material_type == "single"
        assert entry.status == "adopted"
        assert isinstance(entry.jwk, PyJWK)

    def test_same_named_material_read_as_set(self) -> None:
        material = _rsa_jwk("shared-kid")
        inventory = KeyInventory(
            approvals={("team-a", "shared-kid"): {PURPOSE_VERIFY}}
        )

        entries = inventory.register_jwk_set("team-a", {"keys": [material]})

        assert len(entries) == 1
        assert entries[0].provenance.material_type == "set"
        assert entries[0].status == "adopted"

    def test_register_json_detects_set_versus_single(self) -> None:
        material = _rsa_jwk("shared-kid")

        from_set = KeyInventory(
            approvals={("team-a", "shared-kid"): {PURPOSE_VERIFY}}
        )
        from_set.register_json("team-a", json.dumps({"keys": [material]}))
        assert from_set.entries()[0].provenance.material_type == "set"

        single = KeyInventory(
            approvals={("team-a", "shared-kid"): {PURPOSE_VERIFY}}
        )
        single.register_json("team-a", json.dumps(material))
        assert single.entries()[0].provenance.material_type == "single"

    def test_traditional_pyjwk_and_pyjwkset_entries_remain_usable(self) -> None:
        material = _rsa_jwk("legacy-kid")
        # The classic single-key and set entry points still construct normally.
        legacy_single = PyJWK.from_dict(material)
        keyset = PyJWKSet.from_dict({"keys": [material]})
        assert legacy_single.key_id == "legacy-kid"
        assert keyset["legacy-kid"].key_id == "legacy-kid"

        inventory = KeyInventory(
            approvals={("legacy", "legacy-kid"): {PURPOSE_VERIFY}}
        )
        inventory.register_jwk_set("legacy", keyset)
        assert inventory.get_verification_candidate("legacy-kid").eligible is True

    def test_register_jwk_set_accepts_parsed_pyjwkset(self) -> None:
        material = _rsa_jwk("parsed-kid")
        keyset = PyJWKSet.from_dict({"keys": [material]})
        inventory = KeyInventory(
            approvals={("src", "parsed-kid"): {PURPOSE_VERIFY}}
        )
        entries = inventory.register_jwk_set("src", keyset)
        assert entries[0].status == "adopted"


@crypto_required
class TestDuplicateKid:
    def test_first_registration_wins_across_sources(self) -> None:
        first = _rsa_jwk("dup-kid")
        second = _ec_jwk("dup-kid")
        inventory = KeyInventory()
        inventory.approve("team-a", "dup-kid", PURPOSE_VERIFY)
        inventory.approve("team-b", "dup-kid", PURPOSE_VERIFY)

        inventory.register_jwk("team-a", first)
        duplicate = inventory.register_jwk("team-b", second)

        assert duplicate.status == "duplicate"
        assert duplicate.eligible is False
        assert duplicate.duplicate_of is not None
        assert duplicate.duplicate_of.source == "team-a"

        candidate = inventory.get_verification_candidate("dup-kid")
        assert candidate.provenance.source == "team-a"
        assert candidate.jwk is not None
        assert candidate.jwk.key_type == "RSA"

    def test_duplicate_never_offered_as_candidate(self) -> None:
        first = _rsa_jwk("dup-kid")
        second = _rsa_jwk("dup-kid")
        inventory = KeyInventory()
        inventory.approve("team-a", "dup-kid", PURPOSE_VERIFY)
        inventory.approve("team-b", "dup-kid", PURPOSE_VERIFY)

        inventory.register_jwk("team-a", first)
        inventory.register_jwk("team-b", second)

        candidates = inventory.verification_candidates()
        assert len(candidates) == 1
        assert candidates[0].provenance.source == "team-a"


@crypto_required
class TestLocalApprovals:
    def test_internal_only_approval_blocks_verification(self) -> None:
        material = _rsa_jwk("internal-kid")
        inventory = KeyInventory(
            approvals={("ops", "internal-kid"): {PURPOSE_INTERNAL}}
        )

        entry = inventory.register_jwk("ops", material)

        assert entry.status == "not_approved"
        assert entry.eligible is False
        assert entry.approved_purposes == (PURPOSE_INTERNAL,)
        with pytest.raises(KeyInventoryError):
            inventory.get_verification_candidate("internal-kid")

    def test_later_approval_adopts_a_fresh_registration(self) -> None:
        # Before any local approval, a signature-capable key is held back.
        pending = KeyInventory()
        assert pending.register_jwk("team-a", _rsa_jwk("gated-kid")).status == (
            "not_approved"
        )

        # Once the operator approves the purpose, the same key is adopted.
        approved = KeyInventory(
            approvals={("team-a", "gated-kid"): {PURPOSE_VERIFY}}
        )
        assert approved.register_jwk("team-a", _rsa_jwk("gated-kid")).status == (
            "adopted"
        )

    def test_approve_is_additive(self) -> None:
        inventory = KeyInventory()
        inventory.approve("src", "kid", PURPOSE_INTERNAL)
        inventory.approve("src", "kid", PURPOSE_VERIFY)
        assert list(inventory.approved_purposes("src", "kid")) == [
            PURPOSE_INTERNAL,
            PURPOSE_VERIFY,
        ]

    def test_enc_key_remains_restricted_even_when_approved(self) -> None:
        material = _rsa_jwk("enc-kid", use="enc")
        inventory = KeyInventory(
            approvals={("team-a", "enc-kid"): {PURPOSE_VERIFY}}
        )

        entry = inventory.register_jwk("team-a", material)

        assert entry.status == "use_restricted"
        assert entry.eligible is False

    def test_key_without_kid_is_not_selectable(self) -> None:
        material = _rsa_jwk("kid-to-remove")
        del material["kid"]
        inventory = KeyInventory()

        entry = inventory.register_jwk("team-a", material)

        assert entry.status == "missing_kid"
        assert entry.eligible is False

    def test_malformed_key_recorded_as_unusable(self) -> None:
        inventory = KeyInventory()
        entry = inventory.register_jwk(
            "team-a", {"kty": "RSA", "alg": "RS256", "n": 1, "e": "AQAB"}
        )
        assert entry.status == "unusable"
        assert entry.jwk is None
        assert entry.eligible is False


@crypto_required
class TestVerificationEntryPoint:
    def test_candidate_verifies_a_real_jwt_rsa(self) -> None:
        private = _rsa_key()
        jwk = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(
            private.public_key(), as_dict=True
        )
        jwk.update({"alg": "RS256", "kid": "rsa-verify"})

        inventory = KeyInventory(
            approvals={("team-a", "rsa-verify"): {PURPOSE_VERIFY}}
        )
        inventory.register_jwk("team-a", jwk)

        candidate = inventory.get_verification_candidate("rsa-verify")
        assert candidate.jwk is not None
        token = encode({"sub": "alice"}, private, algorithm="RS256")

        payload = decode(token, candidate.jwk, algorithms=["RS256"])
        assert payload["sub"] == "alice"

    def test_candidate_verifies_a_real_jwt_hmac(self) -> None:
        secret = os.urandom(32)
        jwk = json.loads(HMACAlgorithm(hashlib.sha256).to_jwk(secret))
        jwk.update({"alg": "HS256", "kid": "hmac-verify"})

        inventory = KeyInventory(
            approvals={("team-c", "hmac-verify"): {PURPOSE_VERIFY}}
        )
        inventory.register_jwk("team-c", jwk)

        candidate = inventory.get_verification_candidate("hmac-verify")
        assert candidate.jwk is not None
        token = encode({"sub": "bob"}, secret, algorithm="HS256")

        assert decode(token, candidate.jwk, algorithms=["HS256"])["sub"] == "bob"

    def test_tampered_token_fails_verification(self) -> None:
        private = _rsa_key()
        jwk = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(
            private.public_key(), as_dict=True
        )
        jwk.update({"alg": "RS256", "kid": "rsa-tamper"})
        inventory = KeyInventory(
            approvals={("team-a", "rsa-tamper"): {PURPOSE_VERIFY}}
        )
        inventory.register_jwk("team-a", jwk)
        candidate = inventory.get_verification_candidate("rsa-tamper")
        assert candidate.jwk is not None

        token = encode({"sub": "alice"}, private, algorithm="RS256")
        header, payload, signature = token.split(".")
        tampered = f"{header}.{payload}AAAA.{signature}"

        with pytest.raises(InvalidSignatureError):
            decode(tampered, candidate.jwk, algorithms=["RS256"])

    def test_unknown_kid_raises_inventory_error(self) -> None:
        inventory = KeyInventory()
        with pytest.raises(KeyInventoryError):
            inventory.get_verification_candidate("nope")

    def test_key_inventory_error_is_a_pyjwt_error(self) -> None:
        assert issubclass(KeyInventoryError, PyJWKError)


@crypto_required
class TestReportRedaction:
    def test_report_never_contains_secret_material(self) -> None:
        inventory = KeyInventory()
        inventory.approve("team-c", "hmac-secret", PURPOSE_VERIFY)
        inventory.register_jwk("team-c", _hmac_jwk("hmac-secret"))

        # An RSA private JWK carries d/p/q/dp/dq/qi.
        private = _rsa_key()
        private_jwk = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(
            private, as_dict=True
        )
        private_jwk.update({"alg": "RS256", "kid": "rsa-private"})
        inventory.approve("team-a", "rsa-private", PURPOSE_VERIFY)
        inventory.register_jwk("team-a", private_jwk)

        report = inventory.report()
        decoded = json.loads(inventory.report_json())

        # Check actual JSON keys, not substrings ("d" appears inside words).
        report_keys = {key for key, _ in _walk_values(decoded)}
        for member in SECRET_MEMBERS:
            assert member not in report_keys
            for item in report:
                assert member not in {key for key, _ in _walk_values(item)}

    def test_report_explains_every_entry_status(self) -> None:
        inventory = KeyInventory()
        inventory.approve("team-a", "sig-kid", PURPOSE_VERIFY)
        inventory.approve("team-b", "internal-kid", PURPOSE_INTERNAL)

        inventory.register_jwk("team-a", _rsa_jwk("sig-kid"))
        inventory.register_jwk("team-b", _rsa_jwk("internal-kid"))
        inventory.register_jwk("team-b", _rsa_jwk("sig-kid", use="enc"))

        by_key = {
            (item["source"], item["kid"]): item for item in inventory.report()
        }

        assert by_key[("team-a", "sig-kid")]["status"] == "adopted"
        assert by_key[("team-b", "internal-kid")]["status"] == "not_approved"
        duplicate = by_key[("team-b", "sig-kid")]
        assert duplicate["status"] == "duplicate"
        assert duplicate["duplicate_of"] == {
            "source": "team-a",
            "kid": "sig-kid",
        }
        for item in inventory.report():
            assert item["reason"]
            assert "claims" in item
            assert isinstance(item["public_jwk"], dict)

    def test_provenance_records_origin_per_candidate(self) -> None:
        inventory = KeyInventory(
            approvals={
                ("team-a", "rsa-kid"): {PURPOSE_VERIFY},
                ("team-c", "hmac-kid"): {PURPOSE_VERIFY},
            }
        )
        inventory.register_jwk("team-a", _rsa_jwk("rsa-kid"))
        inventory.register_jwk("team-c", _hmac_jwk("hmac-kid"))

        origins = {
            entry.provenance.key_id: (
                entry.provenance.source,
                entry.provenance.material_type,
            )
            for entry in inventory.verification_candidates()
        }
        assert origins == {
            "rsa-kid": ("team-a", "single"),
            "hmac-kid": ("team-c", "single"),
        }
