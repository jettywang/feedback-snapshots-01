"""Tests for josepy.jwkset."""

import json
import unittest

import pytest
import test_util

from josepy import errors, jwa, jwk, jwkset


def _load(name):
    return jwk.JWKRSA.load(test_util.load_vector(name))


class JWKSetTest(unittest.TestCase):
    """Rotation, export and verification of a JWK directory."""

    def setUp(self):
        self.first = _load("rsa512_key.pem")
        self.second = _load("rsa1024_key.pem")
        self.first_kid = jwkset.derive_kid(self.first)
        self.second_kid = jwkset.derive_kid(self.second)

        # A result issued before the rotation.
        self.old_signature = jwkset.JWKSet().add(self.first).sign(b"old document", jwa.RS256)

    def test_add_uses_thumbprint_kid(self):
        directory = jwkset.JWKSet().add(self.first)
        assert len(directory) == 1
        assert directory.get(self.first_kid).jwk is self.first
        assert directory.current[0].status is jwkset.KeyStatus.CURRENT

    def test_duplicate_kid_rejected(self):
        directory = jwkset.JWKSet().add(self.first)
        with pytest.raises(ValueError):
            directory.add(self.second, kid=self.first_kid)
        with pytest.raises(ValueError):
            jwkset.JWKSet((directory.entries[0], directory.entries[0]))

    def test_unknown_retire_and_sign(self):
        with pytest.raises(errors.Error):
            jwkset.JWKSet().retire("missing")
        with pytest.raises(errors.Error):
            jwkset.JWKSet().sign(b"x", jwa.RS256)

    def test_rotation_export(self):
        first_export = jwkset.JWKSet().add(self.first).export()

        rotated = jwkset.JWKSet().add(self.first).add(self.second).retire(self.first_kid)
        second_export = rotated.export()

        # New external material can look up current and retired approval.
        assert second_export.status(self.first_kid) is jwkset.KeyStatus.RETIRED
        assert second_export.status(self.second_kid) is jwkset.KeyStatus.CURRENT
        assert second_export.approved(self.first_kid) is True
        assert second_export.approved(self.second_kid) is True
        assert second_export.status("missing") is None
        assert second_export.approved("missing") is False

        # The old directory keeps verifying results issued with its key.
        assert first_export.verify(self.old_signature) is True

        # The new directory verifies both the old and a newly issued signature.
        new_signature = rotated.sign(b"new document", jwa.RS256)
        assert new_signature.signature.combined.kid == self.second_kid
        assert second_export.verify(self.old_signature) is True
        assert second_export.verify(new_signature) is True

        # The old directory cannot verify a signature made by the new key.
        assert first_export.verify(new_signature) is False

        # Retired keys can no longer sign.
        with pytest.raises(errors.Error):
            rotated.sign(b"x", jwa.RS256, kid=self.first_kid)

    def test_imported_public_key_is_verify_only(self):
        verify_only = self.second.public_key()
        directory = jwkset.JWKSet().add(self.first).add(verify_only)
        assert jwkset.is_private_key(verify_only) is False
        with pytest.raises(errors.Error):
            directory.sign(b"x", jwa.RS256, kid=self.second_kid)

        # It still verifies signatures made elsewhere with the matching key.
        signature = jwkset.JWKSet().add(self.second).sign(b"remote", jwa.RS256)
        assert directory.export().verify(signature) is True

    def test_export_is_public_only(self):
        directory = jwkset.JWKSet().add(self.first).add(self.second)
        exported = directory.export()

        dumped = json.loads(exported.json_dumps())
        assert set(dumped) == {"keys"}
        for entry in dumped["keys"]:
            assert set(entry) == {"kty", "e", "n", "kid", "status"}
            assert not jwkset.PRIVATE_MEMBERS.intersection(entry)

        # A parsed public directory round-trips and still verifies.
        parsed = jwkset.PublicJWKSet.from_json(dumped)
        assert parsed.verify(self.old_signature) is True
        assert parsed.get(self.first_kid).jwk == self.first.public_key()

    def test_export_does_not_mutate_internal_state(self):
        directory = jwkset.JWKSet().add(self.first)
        stored = directory.get(self.first_kid)
        snapshot = directory.export()
        snapshot_json = snapshot.json_dumps()

        # The internal entry is unchanged and still holds private material.
        assert directory.get(self.first_kid) is stored
        assert stored.jwk is self.first
        assert jwkset.is_private_key(stored.jwk)

        # Later rotation does not rewrite an earlier snapshot.
        rotated = directory.add(self.second).retire(self.first_kid)
        assert snapshot.json_dumps() == snapshot_json
        assert rotated.export().json_dumps() != snapshot_json

    def test_export_rejects_symmetric_key(self):
        with pytest.raises(errors.SerializationError):
            jwkset.JWKSet().add(jwk.JWKOct(key=b"secret")).export()

    def test_public_entry_rejects_private_material(self):
        with pytest.raises(errors.SerializationError):
            jwkset.PublicDirectoryKey(kid="k", jwk=self.first)

        private_json = dict(self.first.to_json(), kid="k", status="current")
        with pytest.raises(errors.DeserializationError):
            jwkset.PublicDirectoryKey.from_json(private_json)

    def test_status_is_recorded_in_export(self):
        exported = jwkset.JWKSet().add(self.first).retire(self.first_kid).export()
        entry = exported.to_json()["keys"][0]
        assert entry["status"] == "retired"
        assert entry["kid"] == self.first_kid

    def test_verify_requires_known_kid(self):
        directory = jwkset.JWKSet().add(self.first).export()
        signed = jwkset.JWKSet().add(self.first).sign(b"x", jwa.RS256)
        assert directory.verify(signed, kid="missing") is False

        # An explicit kid must match the key that made the signature.
        assert directory.verify(signed, kid=self.first_kid) is True
        other = jwkset.JWKSet().add(self.second).export()
        assert other.verify(signed, kid=self.second_kid) is False
