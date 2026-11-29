"""Tests for josepy.evidence."""

import json
import os
import sys
import tempfile
import unittest
from typing import Any, Tuple

import pytest
import test_util

from josepy import json_util, jwa, jwk
from josepy.evidence import (
    EvidenceStatus,
    KeyDirectory,
    ReportStatus,
    collect_evidence,
)
from josepy.jws import Signature

PAYLOAD = b"release: 2026-11-30, approvers: alice, bob"


def _sign(kid: str, key_name: str) -> Tuple[jwk.JWK, Signature]:
    private = jwk.JWKRSA.load(test_util.load_vector(key_name))
    signature = Signature.sign(
        payload=PAYLOAD,
        key=private,
        alg=jwa.RS256,
        include_jwk=False,
        protect=frozenset(["alg", "kid"]),
        kid=kid,
    )
    return private, signature


def _key_set(*pairs: Tuple[str, jwk.JWK]) -> Any:
    return {
        "keys": [dict(private.public_key().to_partial_json(), kid=kid) for kid, private in pairs]
    }


def _container(*signatures: Signature, payload: bytes = PAYLOAD) -> str:
    return json.dumps(
        {
            "payload": json_util.encode_b64jose(payload),
            "signatures": [signature.to_json() for signature in signatures],
        },
        indent=2,
    )


class EvidenceTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.alice, self.alice_sig = _sign("alice", "rsa512_key.pem")
        self.bob, self.bob_sig = _sign("bob", "rsa1024_key.pem")
        self.primary = KeyDirectory("primary", _key_set(("alice", self.alice), ("bob", self.bob)))
        self.backup = KeyDirectory("backup", _key_set(("alice", self.alice)))


class CollectEvidenceTest(EvidenceTestBase):
    def test_keeps_original_container(self) -> None:
        container = _container(self.alice_sig, self.bob_sig)
        report = collect_evidence(container, [self.primary])

        assert report.container == container
        assert (
            report.container_sha256 == __import__("hashlib").sha256(container.encode()).hexdigest()
        )
        assert report.layout == "general"
        assert [entry.pointer for entry in report.entries] == [
            "/signatures/0",
            "/signatures/1",
        ]

    def test_entries_are_independent(self) -> None:
        report = collect_evidence(_container(self.alice_sig, self.bob_sig), [self.primary])

        alice_entry, bob_entry = report.entries
        assert alice_entry.signature_id != bob_entry.signature_id
        assert alice_entry.kid == "alice"
        assert bob_entry.kid == "bob"
        # Neither entry's key can stand in for the other.
        assert alice_entry.verify_with(self.alice.public_key())
        assert not alice_entry.verify_with(self.bob.public_key())
        assert bob_entry.verify_with(self.bob.public_key())
        assert not bob_entry.verify_with(self.alice.public_key())

    def test_reordered_signatures_keep_entry_identity(self) -> None:
        forward = collect_evidence(_container(self.alice_sig, self.bob_sig), [self.primary])
        backward = collect_evidence(_container(self.bob_sig, self.alice_sig), [self.primary])

        forward_ids = {entry.kid: entry.signature_id for entry in forward.entries}
        backward_ids = {entry.kid: entry.signature_id for entry in backward.entries}
        assert forward_ids == backward_ids
        assert [entry.pointer for entry in backward.entries] == [
            "/signatures/0",
            "/signatures/1",
        ]
        assert [entry.kid for entry in backward.entries] == ["bob", "alice"]
        assert forward.status == backward.status == ReportStatus.COMPLETE

    def test_missing_key_in_one_backup_yields_partial_evidence(self) -> None:
        report = collect_evidence(_container(self.alice_sig, self.bob_sig), [self.backup])

        assert report.status == ReportStatus.PARTIAL
        alice_entry, bob_entry = report.entries
        assert alice_entry.status == EvidenceStatus.VERIFIED
        assert alice_entry.key_source is not None
        assert alice_entry.key_source.directory == "backup"
        assert bob_entry.status == EvidenceStatus.KEY_MISSING
        assert bob_entry.missing_from == ("backup",)
        assert "bob" in bob_entry.detail
        assert "backup" in bob_entry.explain()

    def test_backup_missing_key_is_named_even_when_primary_has_it(self) -> None:
        report = collect_evidence(
            _container(self.alice_sig, self.bob_sig), [self.primary, self.backup]
        )

        alice_entry, bob_entry = report.entries
        assert alice_entry.status == EvidenceStatus.VERIFIED
        assert bob_entry.status == EvidenceStatus.VERIFIED
        assert bob_entry.key_source is not None
        assert bob_entry.key_source.directory == "primary"
        # The gap in the backup snapshot is still visible on the entry.
        assert bob_entry.missing_from == ("backup",)
        assert "backup" in bob_entry.detail

    def test_key_only_in_second_directory_is_found(self) -> None:
        report = collect_evidence(
            _container(self.alice_sig, self.bob_sig), [self.backup, self.primary]
        )

        assert report.status == ReportStatus.COMPLETE
        assert report.entries[1].key_source is not None
        assert report.entries[1].key_source.directory == "primary"

    def test_missing_key_from_every_directory(self) -> None:
        report = collect_evidence(_container(self.bob_sig), [self.backup])

        assert report.status == ReportStatus.UNVERIFIED
        assert report.entries[0].status == EvidenceStatus.KEY_MISSING
        assert report.missing_entries == report.entries

    def test_same_key_under_other_kid_does_not_substitute(self) -> None:
        # A directory entry for bob that carries alice's key must not be
        # accepted: only the entry's own signing key verifies it.
        impostor = KeyDirectory("primary", _key_set(("alice", self.alice), ("bob", self.alice)))
        report = collect_evidence(_container(self.alice_sig, self.bob_sig), [impostor])

        assert report.entries[0].status == EvidenceStatus.VERIFIED
        assert report.entries[1].status == EvidenceStatus.INVALID_SIGNATURE
        assert report.status == ReportStatus.PARTIAL

    def test_tampered_signature_is_invalid(self) -> None:
        raw = json.loads(_container(self.alice_sig))
        raw["signatures"][0]["signature"] = "AAAA" + raw["signatures"][0]["signature"][4:]

        report = collect_evidence(json.dumps(raw), [self.primary])
        assert report.entries[0].status == EvidenceStatus.INVALID_SIGNATURE

    def test_unprotected_alg_is_not_accepted(self) -> None:
        raw = json.loads(_container(self.alice_sig))
        signature = raw["signatures"][0]
        signature["header"] = {"alg": "RS256", "kid": "alice"}
        raw["signatures"][0] = {
            key: value for key, value in signature.items() if key != "protected"
        }
        raw["signatures"][0]["signature"] = "Zm9v"

        report = collect_evidence(json.dumps(raw), [self.primary])
        assert report.entries[0].status == EvidenceStatus.MALFORMED
        assert "protected" in report.entries[0].detail

    def test_embedded_jwk(self) -> None:
        signature = Signature.sign(
            payload=PAYLOAD,
            key=self.alice,
            alg=jwa.RS256,
            include_jwk=True,
            protect=frozenset(["alg", "jwk"]),
        )
        report = collect_evidence(_container(signature), [])

        entry = report.entries[0]
        assert entry.status == EvidenceStatus.VERIFIED
        assert entry.key_source is not None
        assert entry.key_source.embedded is True

    def test_signature_without_kid_tries_all_keys(self) -> None:
        signature = Signature.sign(
            payload=PAYLOAD,
            key=self.bob,
            alg=jwa.RS256,
            include_jwk=False,
            protect=frozenset(["alg"]),
        )
        report = collect_evidence(_container(signature), [self.primary])

        assert report.entries[0].kid is None
        assert report.entries[0].status == EvidenceStatus.VERIFIED
        assert report.entries[0].key_source is not None
        assert report.entries[0].key_source.kid == "bob"

    def test_signature_without_any_key(self) -> None:
        report = collect_evidence(_container(self.bob_sig), [])

        assert report.entries[0].status == EvidenceStatus.KEY_MISSING
        assert "names no key" not in report.entries[0].detail  # it does have a kid
        assert report.status == ReportStatus.UNVERIFIED

    def test_unknown_algorithm_and_flat_layout(self) -> None:
        raw = self.alice_sig.to_json()
        raw["protected"] = json_util.encode_b64jose(b'{"alg": "none"}')
        container = json.dumps({"payload": json_util.encode_b64jose(PAYLOAD), **raw})
        report = collect_evidence(container, [self.primary])

        assert report.layout == "flat"
        assert report.entries[0].pointer == ""
        assert report.entries[0].status == EvidenceStatus.UNSUPPORTED_ALGORITHM

    def test_malformed_container(self) -> None:
        from josepy import errors

        with pytest.raises(errors.DeserializationError):
            collect_evidence("not json", [])
        with pytest.raises(errors.DeserializationError):
            collect_evidence(json.dumps({"signatures": []}), [])

    def test_directory_shorthands(self) -> None:
        from josepy.jwk import JWKSet

        key_set = JWKSet.from_json(_key_set(("alice", self.alice), ("bob", self.bob)))
        container = _container(self.alice_sig, self.bob_sig)

        for directories in (
            key_set,
            _key_set(("alice", self.alice), ("bob", self.bob)),
            ("snapshot", _key_set(("alice", self.alice), ("bob", self.bob))),
            [("snapshot", _key_set(("alice", self.alice), ("bob", self.bob)))],
        ):
            report = collect_evidence(container, directories)
            assert report.status == ReportStatus.COMPLETE

    def test_report_json_round_trip(self) -> None:
        report = collect_evidence(_container(self.alice_sig, self.bob_sig), [self.backup])
        document = json.loads(report.to_json())

        assert document["schema"] == "josepy-evidence/1"
        assert document["status"] == ReportStatus.PARTIAL
        assert document["summary"] == {"entries": 2, "verified": 1, "key_missing": 1}
        assert document["container"] == report.container
        # Each entry points at its own signature.
        assert [entry["pointer"] for entry in document["entries"]] == [
            "/signatures/0",
            "/signatures/1",
        ]
        assert "Verify signature" in document["entries"][0]["recheck"]["instruction"]
        assert "bob" in document["entries"][1]["recheck"]["instruction"]
        assert document["directories"] == [{"label": "backup", "entries": 1, "usable": 1}]


class CLITest(unittest.TestCase):
    def test_explain_cli(self) -> None:
        from josepy.evidence import CLI

        alice, alice_sig = _sign("alice", "rsa512_key.pem")
        bob, bob_sig = _sign("bob", "rsa1024_key.pem")
        container = _container(alice_sig, bob_sig)
        keys = _key_set(("alice", alice))

        with tempfile.TemporaryDirectory() as directory:
            container_path = os.path.join(directory, "approval.json")
            keys_path = os.path.join(directory, "keys.json")
            with open(container_path, "w", encoding="utf-8") as handle:
                handle.write(container)
            with open(keys_path, "w", encoding="utf-8") as handle:
                json.dump(keys, handle)

            assert CLI.run([container_path, "-k", "backup=" + keys_path, "--explain"]) == 1
            assert CLI.run([container_path, "-k", keys_path]) == 1

    def test_complete_cli(self) -> None:
        from josepy.evidence import CLI

        alice, alice_sig = _sign("alice", "rsa512_key.pem")
        keys = _key_set(("alice", alice))

        with tempfile.TemporaryDirectory() as directory:
            container_path = os.path.join(directory, "approval.json")
            keys_path = os.path.join(directory, "keys.json")
            used_path = os.path.join(directory, "used.json")
            with open(container_path, "w", encoding="utf-8") as handle:
                handle.write(_container(alice_sig))
            with open(keys_path, "w", encoding="utf-8") as handle:
                json.dump(keys, handle)

            assert (
                CLI.run([container_path, "-k", "backup=" + keys_path, "--write-keys", used_path])
                == 0
            )
            with open(used_path, encoding="utf-8") as handle:
                used = json.load(handle)
            assert [key["kid"] for key in used["keys"]] == ["alice"]

            # The exported key set is enough to reproduce the result.
            assert CLI.run([container_path, "-k", used_path]) == 0


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
