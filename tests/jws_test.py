"""Tests for josepy.jws."""

import base64
import sys
import unittest
from unittest import mock

import pytest
import test_util
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from josepy import errors, json_util, jwa, jwk
from josepy.jws import Header, HeaderCoverageDecision

CERT = test_util.load_cert("cert.pem")
KEY = jwk.JWKRSA.load(test_util.load_vector("rsa512_key.pem"))


class MediaTypeTest(unittest.TestCase):
    """Tests for josepy.jws.MediaType."""

    def test_decode(self) -> None:
        from josepy.jws import MediaType

        assert "application/app" == MediaType.decode("application/app")
        assert "application/app" == MediaType.decode("app")
        with pytest.raises(errors.DeserializationError):
            MediaType.decode("app;foo")

    def test_encode(self) -> None:
        from josepy.jws import MediaType

        assert "app" == MediaType.encode("application/app")
        assert "application/app;foo" == MediaType.encode("application/app;foo")


class HeaderTest(unittest.TestCase):
    """Tests for josepy.jws.Header."""

    def setUp(self) -> None:
        from josepy.jws import Header

        self.header1 = Header(jwk="foo")
        self.header2 = Header(jwk="bar")
        self.crit = Header(crit=("a", "b"))
        self.empty = Header()

    def test_add_non_empty(self) -> None:
        from josepy.jws import Header

        assert Header(jwk="foo", crit=("a", "b")) == self.header1 + self.crit

    def test_add_empty(self) -> None:
        assert self.header1 == self.header1 + self.empty
        assert self.header1 == self.empty + self.header1

    def test_add_overlapping_error(self) -> None:
        with pytest.raises(TypeError):
            self.header1.__add__(self.header2)

    def test_add_wrong_type_error(self) -> None:
        with pytest.raises(TypeError):
            self.header1.__add__("xxx")

    def test_crit_decode_always_errors(self) -> None:
        from josepy.jws import Header

        with pytest.raises(errors.DeserializationError):
            Header.from_json({"crit": ["a", "b"]})

    def test_x5c_decoding(self) -> None:
        from josepy.jws import Header

        header = Header(x5c=(CERT, CERT))
        jobj = header.to_partial_json()
        assert isinstance(CERT, x509.Certificate)
        cert_asn1 = CERT.public_bytes(Encoding.DER)
        cert_b64 = base64.b64encode(cert_asn1)
        assert jobj == {"x5c": [cert_b64, cert_b64]}
        assert header == Header.from_json(jobj)
        jobj["x5c"][0] = base64.b64encode(b"xxx" + cert_asn1)
        with pytest.raises(errors.DeserializationError):
            Header.from_json(jobj)

    def test_find_key(self) -> None:
        assert "foo" == self.header1.find_key()
        assert "bar" == self.header2.find_key()
        with pytest.raises(errors.Error):
            self.crit.find_key()


class SignatureTest(unittest.TestCase):
    """Tests for josepy.jws.Signature."""

    def test_from_json(self) -> None:
        from josepy.jws import Header, Signature

        assert Signature(signature=b"foo", header=Header(alg=jwa.RS256)) == Signature.from_json(
            {"signature": "Zm9v", "header": {"alg": "RS256"}}
        )

    def test_from_json_no_alg_error(self) -> None:
        from josepy.jws import Signature

        with pytest.raises(errors.DeserializationError):
            Signature.from_json({"signature": "foo"})


class JWSTest(unittest.TestCase):
    """Tests for josepy.jws.JWS."""

    def setUp(self) -> None:
        self.privkey = KEY
        self.pubkey = self.privkey.public_key()

        from josepy.jws import JWS

        self.unprotected = JWS.sign(payload=b"foo", key=self.privkey, alg=jwa.RS256)
        self.protected = JWS.sign(
            payload=b"foo", key=self.privkey, alg=jwa.RS256, protect=frozenset(["jwk", "alg"])
        )
        self.mixed = JWS.sign(
            payload=b"foo", key=self.privkey, alg=jwa.RS256, protect=frozenset(["alg"])
        )

    def test_pubkey_jwk(self) -> None:
        assert self.unprotected.signature.combined.jwk == self.pubkey
        assert self.protected.signature.combined.jwk == self.pubkey
        assert self.mixed.signature.combined.jwk == self.pubkey

    def test_sign_unprotected(self) -> None:
        assert self.unprotected.verify() is True

    def test_sign_protected(self) -> None:
        assert self.protected.verify() is True

    def test_sign_mixed(self) -> None:
        assert self.mixed.verify() is True

    def test_compact_lost_unprotected(self) -> None:
        compact = self.mixed.to_compact()
        assert (
            b"eyJhbGciOiAiUlMyNTYifQ.Zm9v.OHdxFVj73l5LpxbFp1AmYX4yJM0Pyb"
            b"_893n1zQjpim_eLS5J1F61lkvrCrCDErTEJnBGOGesJ72M7b6Ve1cAJA" == compact
        )

        from josepy.jws import JWS

        mixed = JWS.from_compact(compact)

        assert self.mixed != mixed
        assert {"alg"} == set(mixed.signature.combined.not_omitted())

    def test_from_compact_missing_components(self) -> None:
        from josepy.jws import JWS

        with pytest.raises(errors.DeserializationError):
            JWS.from_compact(b".")

    def test_json_omitempty(self) -> None:
        protected_jobj = self.protected.to_partial_json(flat=True)
        unprotected_jobj = self.unprotected.to_partial_json(flat=True)

        assert "protected" not in unprotected_jobj
        assert "header" not in protected_jobj

        unprotected_jobj["header"] = unprotected_jobj["header"].to_json()

        from josepy.jws import JWS

        assert JWS.from_json(protected_jobj) == self.protected
        assert JWS.from_json(unprotected_jobj) == self.unprotected

    def test_json_flat(self) -> None:
        jobj_to = {
            "signature": json_util.encode_b64jose(self.mixed.signature.signature),
            "payload": json_util.encode_b64jose(b"foo"),
            "header": self.mixed.signature.header,
            "protected": json_util.encode_b64jose(self.mixed.signature.protected.encode("utf-8")),
        }

        from josepy.jws import Header

        jobj_from = jobj_to.copy()
        header = jobj_from["header"]
        assert isinstance(header, Header)
        jobj_from["header"] = header.to_json()

        assert self.mixed.to_partial_json(flat=True) == jobj_to
        from josepy.jws import JWS

        assert self.mixed == JWS.from_json(jobj_from)

    def test_json_not_flat(self) -> None:
        jobj_to = {
            "signatures": (self.mixed.signature,),
            "payload": json_util.encode_b64jose(b"foo"),
        }
        jobj_from = jobj_to.copy()
        signature = jobj_to["signatures"][0]
        from josepy.jws import Signature

        assert isinstance(signature, Signature)
        jobj_from["signatures"] = [signature.to_json()]

        assert self.mixed.to_partial_json(flat=False) == jobj_to
        from josepy.jws import JWS

        assert self.mixed == JWS.from_json(jobj_from)

    def test_from_json_mixed_flat(self) -> None:
        from josepy.jws import JWS

        with pytest.raises(errors.DeserializationError):
            JWS.from_json({"signatures": (), "signature": "foo"})

    def test_from_json_hashable(self) -> None:
        from josepy.jws import JWS

        hash(JWS.from_json(self.mixed.to_json()))


class HeaderCoverageTest(unittest.TestCase):
    """Tests for declarative JWS header coverage policies."""

    def setUp(self) -> None:
        from josepy.jws import HeaderPolicy, JWS

        self.privkey = KEY
        self.pubkey = KEY.public_key()
        self.policy = HeaderPolicy(required=["alg", "kid"])
        self.jws = JWS.sign(
            payload=b"admin",
            key=self.privkey,
            alg=jwa.RS256,
            protect=frozenset(["alg", "kid"]),
            kid="approver-1",
            cty="application/json",
        )

    def test_compact_and_json_agree(self) -> None:
        from josepy.jws import JWS

        compact = JWS.from_compact(self.jws.to_compact())
        json_flat = JWS.from_json(self.jws.to_json())

        # Compact carries only protected headers.
        for representation in (self.jws, compact):
            decision = representation.coverage(self.policy)
            assert decision.verify(self.pubkey) is True
            assert decision.approved is True
            assert decision.status.value == "approved"
            assert decision.coverages["alg"].source.value == "protected"
            assert decision.coverages["kid"].source.value == "protected"

        assert "cty" not in compact.coverage(self.policy).coverages

        # JSON keeps the display-only field, but it is not approval evidence.
        decision = json_flat.coverage(self.policy)
        assert decision.verify(self.pubkey) is True
        assert decision.approved is True
        assert decision.coverages["cty"].source.value == "unprotected"
        assert {c.name for c in decision.display_only} == {"jwk", "cty"}

    def test_json_general_form(self) -> None:
        from josepy.jws import JWS

        general = {
            "payload": json_util.encode_b64jose(self.jws.payload),
            "signatures": [sig.to_json() for sig in self.jws.signatures],
        }
        parsed = JWS.from_json(general)
        decision = parsed.decide(self.policy, self.pubkey)[0]
        assert decision.approved is True
        assert set(decision.approval_fields) == {
            decision.coverages["alg"],
            decision.coverages["kid"],
        }

    def test_unprotected_required_rejected_with_field(self) -> None:
        from josepy.jws import JWS

        # Legitimately signed, but "kid" was left in the unprotected header.
        moved = JWS.sign(
            payload=b"admin",
            key=self.privkey,
            alg=jwa.RS256,
            protect=frozenset(["alg"]),
            kid="approver-1",
            cty="application/json",
        )
        decision = moved.coverage(self.policy)
        assert decision.verify(self.pubkey) is True
        assert decision.approved is False
        assert decision.status.value == "rejected"
        assert "kid" in " ".join(decision.failures)
        assert decision.coverages["kid"].source.value == "unprotected"
        with pytest.raises(errors.HeaderCoverageError) as error:
            decision.raise_for_errors()
        assert error.value.policy == self.policy.name
        assert error.value.fields == ("kid",)

    def test_display_only_field_is_not_approval(self) -> None:
        decision = HeaderCoverageDecision(self.policy, self.jws.signature, b"admin")
        assert decision.verify(self.pubkey) is True
        display = decision.coverages["cty"]
        assert display.covered is False
        assert display.approves is False
        assert display in decision.display_only
        assert display not in decision.approval_fields

    def test_bad_signature_is_invalid(self) -> None:
        from josepy.jws import JWS

        json_flat = JWS.from_json(self.jws.to_json())
        broken = JWS(
            payload=json_flat.payload,
            signatures=(json_flat.signature.update(signature=b"not-a-signature"),),
        )
        decision = broken.coverage(self.policy)
        assert decision.verify(self.pubkey) is False
        assert decision.status.value == "invalid_signature"

    def test_admit(self) -> None:
        from josepy.jws import HeaderPolicy, JWS

        compact = JWS.from_compact(self.jws.to_compact())
        assert compact.admit(self.policy, self.pubkey) is True
        assert compact.admit(HeaderPolicy(required=["cty"]), self.pubkey) is False

    def test_no_protected_header_covers_nothing(self) -> None:
        from josepy.jws import HeaderPolicy, JWS

        unprotected = JWS.sign(payload=b"x", key=self.privkey, alg=jwa.RS256, kid="k")
        assert unprotected.signature.protected_names == frozenset()
        decision = unprotected.coverage(HeaderPolicy(required=["alg"]))
        assert decision.verify(self.pubkey) is True
        assert decision.approved is False

    def test_header_source(self) -> None:
        from josepy.jws import HeaderSource

        assert self.jws.signature.header_source("kid") is HeaderSource.PROTECTED
        assert self.jws.signature.header_source("cty") is HeaderSource.UNPROTECTED
        assert self.jws.signature.header_source("x5tS256") is None
        assert self.jws.signature.header_source("x5t#S256") is None

    def test_pending_until_verified(self) -> None:
        decision = self.jws.coverage(self.policy)
        assert decision.status.value == "pending"
        assert decision.approved is False
        with pytest.raises(errors.HeaderCoverageError) as error:
            decision.raise_for_errors()
        assert "signature not verified" in str(error.value)
        assert decision.verify(self.pubkey) is True
        assert decision.status.value == "approved"

    def test_failure_reason_names_missing_field_and_policy(self) -> None:
        from josepy.jws import HeaderPolicy

        policy = HeaderPolicy(required=["alg", "x5t"])
        decision = self.jws.coverage(policy)
        assert decision.verify(self.pubkey) is True
        assert decision.approved is False
        assert len(decision.failures) == 1
        assert "x5t" in decision.failures[0]
        assert "absent" in decision.failures[0]
        assert policy.name in decision.failures[0]

    def test_policy_accepts_attribute_names(self) -> None:
        from josepy.jws import HeaderPolicy

        assert HeaderPolicy(required=["x5tS256"]).required == frozenset(["x5t#S256"])

    def test_to_dict(self) -> None:
        decision = self.jws.coverage(self.policy)
        decision.verify(self.pubkey)
        summary = decision.to_dict()
        assert summary["approved"] is True
        assert summary["status"] == "approved"
        assert summary["signature_valid"] is True
        assert summary["policy"] == ["alg", "kid"]
        assert summary["fields"]["cty"] == {
            "source": "unprotected",
            "required": False,
            "covered": False,
            "approves": False,
        }
        assert summary["fields"]["kid"]["approves"] is True

    def test_protected_display_field_still_not_approval(self) -> None:
        from josepy.jws import HeaderPolicy, JWS

        signed = JWS.sign(
            payload=b"admin",
            key=self.privkey,
            alg=jwa.RS256,
            protect=frozenset(["alg", "kid", "cty"]),
            kid="approver-1",
            cty="application/json",
        )
        decision = signed.coverage(HeaderPolicy(required=["alg", "kid"]))
        decision.verify(self.pubkey)
        assert decision.approved is True
        assert decision.coverages["cty"].covered is True
        assert decision.coverages["cty"].approves is False
        assert decision.coverages["cty"] in decision.display_only


class CLITest(unittest.TestCase):
    def setUp(self) -> None:
        self.key_path = test_util.vector_path("rsa512_key.pem")

    def test_unverified(self) -> None:
        from josepy.jws import CLI

        with mock.patch("sys.stdin") as sin:
            sin.read.return_value = '{"payload": "foo", "signature": "xxx"}'
            with mock.patch("sys.stdout"):
                assert CLI.run(["verify"]) is False

    def test_json(self) -> None:
        from josepy.jws import CLI

        with mock.patch("sys.stdin") as sin:
            sin.read.return_value = "foo"
            with mock.patch("sys.stdout") as sout:
                CLI.run(["sign", "-k", self.key_path, "-a", "RS256", "-p", "jwk"])
                sin.read.return_value = sout.write.mock_calls[0][1][0]
                assert 0 == CLI.run(["verify"])

    def test_compact(self) -> None:
        from josepy.jws import CLI

        with mock.patch("sys.stdin") as sin:
            sin.read.return_value = "foo"
            with mock.patch("sys.stdout") as sout:
                CLI.run(["--compact", "sign", "-k", self.key_path])
                sin.read.return_value = sout.write.mock_calls[0][1][0]
                assert 0 == CLI.run(["--compact", "verify", "--kty", "RSA", "-k", self.key_path])

    def test_coverage_compact(self) -> None:
        from josepy.jws import CLI

        with mock.patch("sys.stdin") as sin:
            sin.read.return_value = "foo"
            with mock.patch("sys.stdout") as sout:
                CLI.run(["--compact", "sign", "-k", self.key_path])
                sin.read.return_value = sout.write.mock_calls[0][1][0]
                assert 0 == CLI.run(
                    ["--compact", "coverage", "--kty", "RSA", "-k", self.key_path, "-r", "alg"]
                )
                summary = __import__("json").loads(
                    "".join(str(call.args[0]) for call in sout.write.mock_calls[-2:])
                )
                assert summary["approved"] is True
                assert summary["fields"]["alg"] == {
                    "value": "RS256",
                    "source": "protected",
                    "required": True,
                    "covered": True,
                    "approves": True,
                }


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
