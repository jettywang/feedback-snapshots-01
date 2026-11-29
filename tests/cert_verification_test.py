"""Tests for josepy.cert_verification and the certificate-aware JWS flow."""

import datetime
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from josepy import cert_verification as cv
from josepy import jwa, jwk
from josepy.jws import JWS


PAYLOAD = b"cert-signer-test-payload"


def _rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(key):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = _name("Test Root CA")
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )


def _make_leaf(leaf_key, ca_key, ca_cert, cn="signer.example", expired=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = now - datetime.timedelta(days=1) if expired else now + datetime.timedelta(days=365)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )


@pytest.fixture
def pki():
    ca_key = _rsa_key()
    ca_cert = _make_ca(ca_key)
    other_ca_cert = _make_ca(_rsa_key())
    leaf_key = _rsa_key()
    leaf_cert = _make_leaf(leaf_key, ca_key, ca_cert)
    other_key = _rsa_key()
    return {
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "other_ca_cert": other_ca_cert,
        "leaf_key": leaf_key,
        "leaf_cert": leaf_cert,
        "leaf_jwk": jwk.JWKRSA(key=leaf_key),
        "other_jwk": jwk.JWKRSA(key=other_key),
    }


class TestStubChainVerifier:
    def test_empty_chain_is_insufficient(self):
        result = cv.StubChainVerifier().verify_chain(())
        assert result.status is cv.ChainStatus.INSUFFICIENT_MATERIAL
        assert result.reason

    def test_approved_leaf_is_valid(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        result = verifier.verify_chain((pki["leaf_cert"],))
        assert result.status is cv.ChainStatus.VALID
        assert result.reason is None

    def test_unapproved_leaf_is_insufficient(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=())
        result = verifier.verify_chain((pki["leaf_cert"],))
        assert result.status is cv.ChainStatus.INSUFFICIENT_MATERIAL

    def test_forced_status(self, pki):
        verifier = cv.StubChainVerifier(
            status=cv.ChainStatus.UNTRUSTED, reason="revoked"
        )
        result = verifier.verify_chain((pki["leaf_cert"],))
        assert result.status is cv.ChainStatus.UNTRUSTED
        assert result.reason == "revoked"


class TestWebPKIChainVerifier:
    def test_requires_anchor(self):
        with pytest.raises(ValueError):
            cv.WebPKIChainVerifier(trust_anchors=())

    def test_empty_chain_is_insufficient(self, pki):
        verifier = cv.WebPKIChainVerifier(trust_anchors=(pki["ca_cert"],))
        result = verifier.verify_chain(())
        assert result.status is cv.ChainStatus.INSUFFICIENT_MATERIAL

    def test_valid_chain(self, pki):
        verifier = cv.WebPKIChainVerifier(trust_anchors=(pki["ca_cert"],))
        result = verifier.verify_chain((pki["leaf_cert"],))
        assert result.status is cv.ChainStatus.VALID

    def test_untrusted_chain_is_insufficient_material(self, pki):
        # The trust store holds a different CA than the one that signed the
        # leaf, so no path to an approved anchor can be built.
        verifier = cv.WebPKIChainVerifier(trust_anchors=(pki["other_ca_cert"],))
        result = verifier.verify_chain((pki["leaf_cert"],))
        assert result.status is cv.ChainStatus.INSUFFICIENT_MATERIAL
        assert result.reason

    def test_expired_chain_is_untrusted(self, pki):
        expired = _make_leaf(
            pki["leaf_key"], pki["ca_key"], pki["ca_cert"], expired=True
        )
        verifier = cv.WebPKIChainVerifier(trust_anchors=(pki["ca_cert"],))
        result = verifier.verify_chain((expired,))
        assert result.status is cv.ChainStatus.UNTRUSTED
        assert result.reason


class TestKeyBinding:
    def test_match(self, pki):
        result = cv.verify_key_binding(pki["leaf_jwk"], pki["leaf_cert"])
        assert result.status is cv.BindingStatus.MATCH
        assert result.reason is None

    def test_mismatch(self, pki):
        result = cv.verify_key_binding(pki["other_jwk"], pki["leaf_cert"])
        assert result.status is cv.BindingStatus.MISMATCH
        assert result.reason

    def test_undetermined_without_leaf(self, pki):
        result = cv.verify_key_binding(pki["leaf_jwk"], None)
        assert result.status is cv.BindingStatus.UNDETERMINED
        assert result.reason

    def test_ec_key_binding_is_algorithm_agnostic(self, pki):
        from cryptography.hazmat.primitives.asymmetric import ec

        ec_private = ec.generate_private_key(ec.SECP256R1())
        ec_jwk = jwk.JWKEC(key=ec_private)
        ec_cert = _make_leaf(ec_private, pki["ca_key"], pki["ca_cert"], cn="ec.example")
        other_ec = jwk.JWKEC(key=ec.generate_private_key(ec.SECP256R1()))

        assert cv.verify_key_binding(ec_jwk, ec_cert).status is cv.BindingStatus.MATCH
        assert cv.verify_key_binding(other_ec, ec_cert).status is cv.BindingStatus.MISMATCH


class TestVerifySigner:
    def _verifier(self, pki):
        return cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))

    def test_approved(self, pki):
        result = cv.verify_signer(
            pki["leaf_jwk"], (pki["leaf_cert"],), self._verifier(pki)
        )
        assert result.chain.status is cv.ChainStatus.VALID
        assert result.binding.status is cv.BindingStatus.MATCH
        assert result.signature_valid is True
        assert result.approved is True

    def test_insufficient_material(self, pki):
        result = cv.verify_signer(pki["leaf_jwk"], (), self._verifier(pki))
        assert result.chain.status is cv.ChainStatus.INSUFFICIENT_MATERIAL
        assert result.binding.status is cv.BindingStatus.UNDETERMINED
        assert result.approved is False

    def test_binding_mismatch(self, pki):
        result = cv.verify_signer(
            pki["other_jwk"], (pki["leaf_cert"],), self._verifier(pki)
        )
        assert result.chain.status is cv.ChainStatus.VALID
        assert result.binding.status is cv.BindingStatus.MISMATCH
        assert result.approved is False

    def test_untrusted_chain_is_independent_of_binding(self, pki):
        verifier = cv.StubChainVerifier(
            status=cv.ChainStatus.UNTRUSTED, reason="certificate revoked"
        )
        result = cv.verify_signer(
            pki["leaf_jwk"], (pki["leaf_cert"],), verifier
        )
        assert result.chain.status is cv.ChainStatus.UNTRUSTED
        assert result.binding.status is cv.BindingStatus.MATCH
        assert result.approved is False

    def test_invalid_signature_is_not_approved(self, pki):
        result = cv.verify_signer(
            pki["leaf_jwk"],
            (pki["leaf_cert"],),
            self._verifier(pki),
            signature_valid=False,
        )
        assert result.binding.status is cv.BindingStatus.MATCH
        assert result.signature_valid is False
        assert result.approved is False

    def test_result_is_value_object(self, pki):
        first = cv.verify_signer(
            pki["leaf_jwk"], (pki["leaf_cert"],), self._verifier(pki)
        )
        second = cv.verify_signer(
            pki["leaf_jwk"], (pki["leaf_cert"],), self._verifier(pki)
        )
        assert first == second
        assert hash(first) == hash(second)


class TestJWSSignerIntegration:
    def _jws(self, pki, signing_jwk=None, include_chain=True):
        signing_jwk = signing_jwk or pki["leaf_jwk"]
        kwargs = {"payload": PAYLOAD, "key": signing_jwk, "alg": jwa.RS256}
        if include_chain:
            kwargs["x5c"] = (pki["leaf_cert"],)
        return JWS.sign(**kwargs)

    def test_legacy_pure_pubkey_mode_unchanged(self, pki):
        jws_obj = JWS.sign(payload=PAYLOAD, key=pki["leaf_jwk"], alg=jwa.RS256)
        assert jws_obj.verify() is True

    def test_approved_signer(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        result = self._jws(pki).verify_signer(verifier)
        assert result.chain.status is cv.ChainStatus.VALID
        assert result.binding.status is cv.BindingStatus.MATCH
        assert result.signature_valid is True
        assert result.approved is True

    def test_missing_certificate_material(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        result = self._jws(pki, include_chain=False).verify_signer(verifier)
        assert result.chain.status is cv.ChainStatus.INSUFFICIENT_MATERIAL
        assert result.binding.status is cv.BindingStatus.UNDETERMINED
        assert result.approved is False

    def test_binding_mismatch(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        # Valid approved chain, but a different key produced the signature.
        result = self._jws(pki, signing_jwk=pki["other_jwk"]).verify_signer(verifier)
        assert result.chain.status is cv.ChainStatus.VALID
        assert result.binding.status is cv.BindingStatus.MISMATCH
        assert result.approved is False

    def test_explicit_verification_key(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        jws_obj = self._jws(pki)
        result = jws_obj.verify_signer(verifier, key=pki["leaf_jwk"].public_key())
        assert result.approved is True

    def test_round_trip_through_json(self, pki):
        verifier = cv.StubChainVerifier(approved_leaves=(pki["leaf_cert"],))
        jws_obj = self._jws(pki)
        restored = JWS.json_loads(jws_obj.json_dumps())
        result = restored.verify_signer(verifier)
        assert result.approved is True


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
