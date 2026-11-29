"""Tests for josepy.quorum.

All keys are generated locally and deterministically derived material is not
reused across cases, so the tests need no network access or fixtures.
"""

import sys
import unittest
from typing import Optional, Sequence

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from josepy import b64, jwa, jwk
from josepy.jws import JWS, Signature
from josepy.quorum import (
    FindingReason,
    KeyStatus,
    QuorumRoster,
    RetiredReceipt,
    RosterEntry,
    verify_quorum,
)


def _rsa_key() -> jwk.JWKRSA:
    return jwk.JWKRSA(key=rsa.generate_private_key(public_exponent=65537, key_size=2048))


def _ec_key() -> jwk.JWKEC:
    return jwk.JWKEC(key=ec.generate_private_key(ec.SECP256R1()))


def _signature(
    payload: bytes,
    key: jwk.JWK,
    alg: jwa.JWASignature = jwa.RS256,
    *,
    kid: Optional[str] = None,
    protect: Sequence[str] = ("alg",),
    include_jwk: bool = True,
    header_extra: Optional[dict] = None,
) -> Signature:
    kwargs = dict(kid=kid) if kid is not None else {}
    if header_extra:
        kwargs.update(header_extra)
    return Signature.sign(
        payload=payload,
        key=key,
        alg=alg,
        include_jwk=include_jwk,
        protect=frozenset(protect),
        **kwargs,
    )


def _jws(payload: bytes, signatures: Sequence[Signature]) -> JWS:
    return JWS(payload=payload, signatures=tuple(signatures))


class RosterValidationTest(unittest.TestCase):
    def test_duplicate_name_rejected(self) -> None:
        key = _rsa_key()
        with pytest.raises(ValueError):
            QuorumRoster(
                entries=(
                    RosterEntry("alice", key.public_key()),
                    RosterEntry("alice", key.public_key()),
                ),
                threshold=1,
            )

    def test_bad_threshold(self) -> None:
        key = _rsa_key()
        entries = (RosterEntry("alice", key.public_key()),)
        for bad in (0, -1):
            with pytest.raises(ValueError):
                QuorumRoster(entries=entries, threshold=bad)
        with pytest.raises(TypeError):
            QuorumRoster(entries=entries, threshold=True)  # type: ignore[arg-type]

    def test_entry_requires_jwk(self) -> None:
        with pytest.raises(TypeError):
            RosterEntry("alice", "not-a-key")  # type: ignore[arg-type]

    def test_entry_name_required(self) -> None:
        with pytest.raises(ValueError):
            RosterEntry("", _rsa_key())

    def test_verify_quorum_rejects_non_roster(self) -> None:
        jws = _jws(b"payload", ())
        with pytest.raises(TypeError):
            verify_quorum(jws, {"threshold": 1})  # type: ignore[arg-type]

    def test_threshold_override_validation(self) -> None:
        key = _rsa_key()
        jws = _jws(b"payload", (_signature(b"payload", key),))
        roster = QuorumRoster(entries=(RosterEntry("alice", key.public_key()),), threshold=1)
        with pytest.raises(ValueError):
            verify_quorum(jws, roster, threshold=0)
        with pytest.raises(TypeError):
            verify_quorum(jws, roster, threshold="2")  # type: ignore[arg-type]


class AliasAndDedupeTest(unittest.TestCase):
    """One physical key under two registered names counts once."""

    def setUp(self) -> None:
        self.alice = _rsa_key()
        self.bob = _rsa_key()
        self.payload = b"release checklist"
        self.roster = QuorumRoster(
            entries=(
                RosterEntry("alice-2025", self.alice.public_key()),
                RosterEntry("alice-2026", self.alice.public_key()),
                RosterEntry("bob", self.bob.public_key()),
            ),
            threshold=2,
        )

    def test_same_key_two_names_is_one_authorization(self) -> None:
        signatures = (
            _signature(self.payload, self.alice, kid="alice-2025"),
            _signature(self.payload, self.alice, kid="alice-2026"),
            _signature(self.payload, self.bob, kid="bob"),
        )
        result = self.roster.verify(_jws(self.payload, signatures))

        assert result.satisfied
        assert result.signature_count == 3
        assert result.valid_signature_count == 3
        assert result.independent_count == 2
        assert len(result.counted_findings) == 2
        assert result.counted_names == ("alice-2025", "bob")

        first, second, third = result.findings
        assert first.reason is FindingReason.COUNTED
        assert second.reason is FindingReason.DUPLICATE_KEY
        assert second.signature_valid is True
        assert second.registered_names == ("alice-2025", "alice-2026")
        assert third.reason is FindingReason.COUNTED
        assert third.signature_valid is True

    def test_duplicate_signature_without_kid_still_deduped(self) -> None:
        signatures = (
            _signature(self.payload, self.alice),
            _signature(self.payload, self.alice),
        )
        result = self.roster.verify(_jws(self.payload, signatures), threshold=2)
        assert result.independent_count == 1
        assert not result.satisfied
        assert result.missing == 1
        assert [finding.reason for finding in result.findings] == [
            FindingReason.COUNTED,
            FindingReason.DUPLICATE_KEY,
        ]

    def test_duplicate_across_algorithm_and_name(self) -> None:
        signatures = (
            _signature(self.payload, self.alice),
            _signature(self.payload, self.alice, jwa.PS256),
        )
        result = self.roster.verify(_jws(self.payload, signatures), threshold=2)
        assert result.independent_count == 1
        assert result.findings[1].reason is FindingReason.DUPLICATE_KEY

    def test_all_names_of_counted_key_reported(self) -> None:
        signatures = (_signature(self.payload, self.alice, kid="alice-2026"),)
        result = self.roster.verify(_jws(self.payload, signatures))
        finding = result.findings[0]
        assert finding.identity == "alice-2025"
        assert finding.registered_names == ("alice-2025", "alice-2026")
        assert finding.key_thumbprint_b64 == b64.b64encode(
            self.alice.public_key().thumbprint()
        ).decode("ascii")

    def test_bystander_signature_does_not_satisfy_second_slot(self) -> None:
        outsider = _rsa_key()
        signatures = (
            _signature(self.payload, self.alice, kid="alice-2025"),
            _signature(self.payload, outsider, kid="mallory"),
        )
        result = self.roster.verify(_jws(self.payload, signatures))
        assert not result.satisfied
        assert result.independent_count == 1
        assert result.findings[1].reason is FindingReason.UNREGISTERED_KEY
        assert result.findings[1].signature_valid is True
        assert result.findings[1].key_thumbprint == outsider.public_key().thumbprint()
        assert result.findings[1].identity is None


class TransitionTest(unittest.TestCase):
    """Transitional material counts; retired material only leaves receipts."""

    def setUp(self) -> None:
        self.old = _rsa_key()
        self.new = _rsa_key()
        self.other = _ec_key()
        self.payload = b"two custodians must sign"
        self.roster = QuorumRoster(
            entries=(
                RosterEntry("old-key", self.old.public_key(), KeyStatus.TRANSITIONAL),
                RosterEntry("new-key", self.new.public_key(), KeyStatus.ACTIVE),
                RosterEntry("ec-key", self.other.public_key(), KeyStatus.ACTIVE),
            ),
            threshold=2,
        )

    def test_transitional_signature_counts(self) -> None:
        signatures = (
            _signature(self.payload, self.old, kid="old-key"),
            _signature(self.payload, self.other, jwa.ES256, kid="ec-key"),
        )
        result = self.roster.verify(_jws(self.payload, signatures))
        assert result.satisfied
        assert result.independent_count == 2
        assert result.findings[0].key_status is KeyStatus.TRANSITIONAL
        assert result.findings[0].counted is True

    def test_retired_signature_leaves_receipt_only(self) -> None:
        retired = QuorumRoster(
            entries=(
                RosterEntry("old-key", self.old.public_key(), KeyStatus.RETIRED),
                RosterEntry("new-key", self.new.public_key(), KeyStatus.ACTIVE),
                RosterEntry("ec-key", self.other.public_key(), KeyStatus.ACTIVE),
            ),
            threshold=2,
        )
        signatures = (
            _signature(self.payload, self.old, kid="old-key"),
            _signature(self.payload, self.other, jwa.ES256, kid="ec-key"),
        )
        result = retired.verify(_jws(self.payload, signatures))

        assert not result.satisfied
        assert result.independent_count == 1
        finding = result.findings[0]
        assert finding.signature_valid is True
        assert finding.counted is False
        assert finding.reason is FindingReason.RETIRED_KEY
        assert finding.key_status is KeyStatus.RETIRED

        assert len(result.retired_receipts) == 1
        receipt = result.retired_receipts[0]
        assert isinstance(receipt, RetiredReceipt)
        assert receipt.key_thumbprint == self.old.public_key().thumbprint()
        assert receipt.registered_names == ("old-key",)
        assert receipt.key_id == "old-key"
        assert receipt.algorithm == "RS256"
        assert receipt.payload_sha256 == result.payload_sha256

    def test_retired_key_does_not_silently_fill_slot(self) -> None:
        retired = QuorumRoster(
            entries=(
                RosterEntry("retired", self.old.public_key(), KeyStatus.RETIRED),
                RosterEntry("new", self.new.public_key(), KeyStatus.ACTIVE),
            ),
            threshold=2,
        )
        signatures = (
            _signature(self.payload, self.old, kid="retired"),
            _signature(self.payload, self.new, kid="new"),
        )
        result = retired.verify(_jws(self.payload, signatures))
        assert result.independent_count == 1
        assert not result.satisfied
        assert result.missing == 1
        assert result.findings[0].reason is FindingReason.RETIRED_KEY
        assert result.findings[1].reason is FindingReason.COUNTED

    def test_transitional_alias_of_retired_name_limits_within_key(self) -> None:
        # The same key appears under an old retired name and a new transitional
        # name.  The key itself is still usable, but only once.
        roster = QuorumRoster(
            entries=(
                RosterEntry("k-old", self.old.public_key(), KeyStatus.TRANSITIONAL),
                RosterEntry("k-retired", self.old.public_key(), KeyStatus.RETIRED),
                RosterEntry("new", self.new.public_key(), KeyStatus.ACTIVE),
            ),
            threshold=2,
        )
        signatures = (
            _signature(self.payload, self.old, kid="k-old"),
            _signature(self.payload, self.old, kid="k-retired"),
            _signature(self.payload, self.new, kid="new"),
        )
        result = roster.verify(_jws(self.payload, signatures))
        assert result.independent_count == 2
        assert result.satisfied
        assert [finding.reason for finding in result.findings] == [
            FindingReason.COUNTED,
            FindingReason.DUPLICATE_KEY,
            FindingReason.COUNTED,
        ]


class IdentityMismatchTest(unittest.TestCase):
    """The verifying key decides identity; a header kid cannot lend authority."""

    def setUp(self) -> None:
        self.alice = _rsa_key()
        self.bob = _rsa_key()
        self.payload = b"do not trust the label"
        self.roster = QuorumRoster(
            entries=(
                RosterEntry("alice", self.alice.public_key()),
                RosterEntry("bob", self.bob.public_key()),
            ),
            threshold=2,
        )

    def test_kid_claiming_another_signer_is_not_counted(self) -> None:
        # bob's key signs but the header claims alice's registered name.
        signatures = (
            _signature(self.payload, self.bob, kid="alice"),
            _signature(self.payload, self.bob, kid="bob"),
        )
        result = self.roster.verify(_jws(self.payload, signatures))
        assert result.independent_count == 1
        assert not result.satisfied
        assert result.findings[0].reason is FindingReason.KEY_ID_MISMATCH
        assert result.findings[0].identity == "bob"
        assert result.findings[0].signature_valid is True
        assert result.findings[1].reason is FindingReason.COUNTED

    def test_unknown_kid_is_reported(self) -> None:
        signatures = (_signature(self.payload, self.alice, kid="carol"),)
        result = self.roster.verify(_jws(self.payload, signatures))
        finding = result.findings[0]
        assert finding.reason is FindingReason.UNKNOWN_KEY_ID
        assert finding.signature_valid is True
        assert finding.identity == "alice"
        assert not result.satisfied

    def test_invalid_signature_is_not_counted(self) -> None:
        good = _signature(self.payload, self.alice, kid="alice")
        tampered = Signature(
            protected=good.protected,
            header=good.header,
            signature=b"\x00" * len(good.signature),
        )
        result = self.roster.verify(_jws(self.payload, (good, tampered)))
        assert result.valid_signature_count == 1
        assert result.independent_count == 1
        assert result.findings[1].signature_valid is False
        assert result.findings[1].reason is FindingReason.INVALID_SIGNATURE
        # The declared name still resolves, but it is not treated as valid.
        assert result.findings[1].identity == "alice"
        assert result.findings[1].counted is False

    def test_payload_tampering_breaks_all(self) -> None:
        signature = _signature(self.payload, self.alice, kid="alice")
        result = self.roster.verify(_jws(b"different payload", (signature,)))
        assert result.independent_count == 0
        assert result.valid_signature_count == 0
        assert not result.satisfied


class MixedScenarioTest(unittest.TestCase):
    """End-to-end: aliases, an independent signer, and retired material."""

    def test_rotation_with_retired_history(self) -> None:
        alice = _rsa_key()
        bob = _rsa_key()
        retired = _ec_key()
        payload = b"publish manifest 2026-11"
        roster = QuorumRoster(
            entries=(
                RosterEntry("alice-old", alice.public_key(), KeyStatus.TRANSITIONAL),
                RosterEntry("alice-new", alice.public_key(), KeyStatus.ACTIVE),
                RosterEntry("bob", bob.public_key(), KeyStatus.ACTIVE),
                RosterEntry("old-tsa", retired.public_key(), KeyStatus.RETIRED),
            ),
            threshold=2,
        )
        signatures = (
            _signature(payload, alice, kid="alice-old"),
            _signature(payload, alice, kid="alice-new"),
            _signature(payload, retired, jwa.ES256, kid="old-tsa"),
        )

        without_bob = roster.verify(_jws(payload, signatures))
        assert not without_bob.satisfied
        assert without_bob.signature_count == 3
        assert without_bob.valid_signature_count == 3
        assert without_bob.independent_count == 1
        assert without_bob.missing == 1
        assert [finding.reason for finding in without_bob.findings] == [
            FindingReason.COUNTED,
            FindingReason.DUPLICATE_KEY,
            FindingReason.RETIRED_KEY,
        ]
        assert len(without_bob.retired_receipts) == 1
        assert without_bob.retired_receipts[0].algorithm == "ES256"

        signatures_with_bob = signatures + (_signature(payload, bob, kid="bob"),)
        with_bob = roster.verify(_jws(payload, signatures_with_bob))
        assert with_bob.satisfied
        assert with_bob.signature_count == 4
        assert with_bob.valid_signature_count == 4
        assert with_bob.independent_count == 2
        assert with_bob.counted_names == ("alice-old", "bob")
        assert len(with_bob.retired_receipts) == 1
        assert with_bob.retired_receipts[0].key_id == "old-tsa"


class SerializedReloadTest(unittest.TestCase):
    """Roster confirmation works on deserialized multi-signature JSON."""

    def test_json_round_trip_keeps_attribution(self) -> None:
        alice, bob = _rsa_key(), _rsa_key()
        payload = b"archived approval"
        signatures = (
            _signature(payload, alice, kid="alice"),
            _signature(payload, bob, kid="bob"),
        )
        multi = _jws(payload, signatures)
        roster = QuorumRoster(
            entries=(
                RosterEntry("alice", alice.public_key()),
                RosterEntry("bob", bob.public_key()),
            ),
            threshold=2,
        )

        reloaded = JWS.json_loads(multi.json_dumps())
        assert reloaded == multi
        result = reloaded.verify_quorum(roster)
        assert result.satisfied
        assert result.independent_count == 2
        assert [finding.index for finding in result.findings] == [0, 1]


class OrdinaryVerificationRegressionTest(unittest.TestCase):
    """The existing JWS.verify behavior is unchanged."""

    def test_verify_unchanged(self) -> None:
        key = _rsa_key()
        payload = b"ordinary"
        good = JWS.sign(payload=payload, key=key, alg=jwa.RS256)
        assert good.verify() is True

        bad = JWS.sign(payload=payload, key=_rsa_key(), alg=jwa.RS256)
        assert bad.verify(key=key.public_key()) is False

    def test_compact_round_trip_still_verifies(self) -> None:
        key = _rsa_key()
        signature = JWS.sign(
            payload=b"compact", key=key, alg=jwa.RS256, protect=frozenset(["alg"])
        )
        compact = signature.to_compact()
        assert JWS.from_compact(compact).verify(key=key.public_key()) is True

    def test_legacy_verify_rejects_partial_multi(self) -> None:
        alice, bob = _rsa_key(), _rsa_key()
        payload = b"mixed"
        signatures = (
            _signature(payload, alice, kid="alice"),
            _signature(payload, bob, kid="bob"),
        )
        multi = _jws(payload, signatures)
        # JWS.verify still means "all signatures valid".
        assert multi.verify() is True

        broken = Signature(
            protected=signatures[1].protected,
            header=signatures[1].header,
            signature=b"\x00" * len(signatures[1].signature),
        )
        assert _jws(payload, (signatures[0], broken)).verify() is False

    def test_quorum_does_not_mutate_jws(self) -> None:
        key = _rsa_key()
        signature = _signature(b"payload", key, kid="alice")
        multi = _jws(b"payload", (signature,))
        before = multi.to_json()
        QuorumRoster(entries=(RosterEntry("alice", key.public_key()),), threshold=1).verify(multi)
        assert multi.to_json() == before


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
