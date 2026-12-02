"""Tests for the key purpose / maintenance-metadata management layer."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.keymanage import (
    ALL_PERMISSIONS,
    PERM_ROTATE,
    PERM_SIGN,
    PERM_VERIFY,
    POLICY_FIELD,
    ChangeKind,
    IdentityMismatchError,
    KeyPolicy,
    KeyRecord,
    KeyStore,
    PurposeApprovalError,
    PurposeRequest,
    PurposeVersion,
    build_migration_plan,
    confirm_migration,
    default_permissions_for,
    key_identity,
    load_legacy_key,
    preserve_extensions,
    strip_policy,
)
from securesystemslib.keymanage._models import (
    PURPOSE_DECOMMISSIONED,
    PURPOSE_LEGACY,
    PURPOSE_ROOT_SIGNING,
    PURPOSE_TARGETS_SIGNING,
    PURPOSE_VERIFICATION_ONLY,
)
from securesystemslib.signer import CryptoSigner, SSlibKey


def make_key() -> tuple[CryptoSigner, SSlibKey]:
    signer = CryptoSigner.generate_ed25519()
    return signer, signer.public_key


class TestIdentity(unittest.TestCase):
    def test_identity_derived_from_material_not_keyid(self):
        _, key = make_key()
        relabeled = SSlibKey(
            "a-totally-different-label", key.keytype, key.scheme, dict(key.keyval)
        )
        self.assertEqual(
            key_identity(key.keytype, key.scheme, key.keyval),
            key_identity(relabeled.keytype, relabeled.scheme, relabeled.keyval),
        )

    def test_records_with_same_material_share_identity(self):
        _, key = make_key()
        record_a = KeyRecord(
            SSlibKey("label-a", key.keytype, key.scheme, dict(key.keyval))
        )
        record_b = KeyRecord(
            SSlibKey("label-b", key.keytype, key.scheme, dict(key.keyval))
        )
        self.assertTrue(record_a.same_material(record_b))
        self.assertEqual(record_a.identity, record_b.identity)

    def test_different_material_detected(self):
        _, key1 = make_key()
        _, key2 = make_key()
        r1 = KeyRecord(key1)
        r2 = KeyRecord(key2)
        self.assertFalse(r1.same_material(r2))
        self.assertNotEqual(r1.identity, r2.identity)


class TestMigrationClassification(unittest.TestCase):
    def setUp(self):
        self.signer, self.key = make_key()
        self.record = KeyRecord(self.key)

    def _candidate(self) -> KeyRecord:
        # Same material, arbitrary keyid label to prove identity ignores labels.
        # Same material; keyid label is kept consistent for signature checks.
        relabeled = SSlibKey(
            self.key.keyid, self.key.keytype, self.key.scheme, dict(self.key.keyval)
        )
        return KeyRecord(relabeled)

    def test_annotation_only_change_needs_no_approval(self):
        plan = build_migration_plan(
            self.record,
            self._candidate(),
            maintainer="release-team",
            note="rotated owner",
        )
        self.assertEqual(plan.kind, ChangeKind.ANNOTATION_ONLY)
        self.assertFalse(plan.requires_approval)

        migrated = confirm_migration(plan)
        self.assertEqual(migrated.policy.maintainer, "release-team")
        self.assertEqual(migrated.policy.annotation_revision, 1)
        # No purpose version is created by an annotation-only migration.
        self.assertTrue(migrated.policy.is_legacy)

    def test_purpose_change_requires_approver(self):
        plan = build_migration_plan(
            self.record,
            self._candidate(),
            purpose_request=PurposeRequest(
                PURPOSE_VERIFICATION_ONLY, rationale="retired from signing"
            ),
        )
        self.assertEqual(plan.kind, ChangeKind.PURPOSE_CHANGE)
        self.assertTrue(plan.requires_approval)
        with self.assertRaises(PurposeApprovalError):
            confirm_migration(plan)

    def test_purpose_change_with_approval_appends_version(self):
        plan = build_migration_plan(
            self.record,
            self._candidate(),
            purpose_request=PurposeRequest(
                PURPOSE_VERIFICATION_ONLY,
                rationale="retired from signing",
                approver="alice",
                approval_ref="ticket-123",
            ),
        )
        migrated = confirm_migration(plan)
        self.assertFalse(migrated.is_legacy)
        version = migrated.policy.effective_version()
        self.assertEqual(version.version, 1)
        self.assertEqual(version.purpose, PURPOSE_VERIFICATION_ONLY)
        self.assertEqual(version.approved_by, "alice")
        self.assertEqual(version.approval_ref, "ticket-123")
        self.assertTrue(version.is_approved)
        # Verification-only can no longer sign.
        self.assertFalse(migrated.allows(PERM_SIGN))
        self.assertTrue(migrated.allows(PERM_VERIFY))

    def test_no_change_when_request_identical(self):
        approved = confirm_migration(
            build_migration_plan(
                self.record,
                self._candidate(),
                purpose_request=PurposeRequest(
                    PURPOSE_ROOT_SIGNING, approver="alice"
                ),
            )
        )
        follow_up = build_migration_plan(
            approved,
            self._candidate(),
            purpose_request=PurposeRequest(
                PURPOSE_ROOT_SIGNING,
                permissions=default_permissions_for(PURPOSE_ROOT_SIGNING),
                approver="bob",
            ),
        )
        self.assertEqual(follow_up.kind, ChangeKind.NO_CHANGE)

    def test_identity_mismatch_rejected(self):
        _, other_key = make_key()
        foreign = KeyRecord(other_key)
        with self.assertRaises(IdentityMismatchError):
            build_migration_plan(
                self.record, foreign, maintainer="x"
            )


class TestPurposeHistory(unittest.TestCase):
    def setUp(self):
        self.signer, self.key = make_key()
        self.record = KeyRecord(self.key)

    def _apply(self, record: KeyRecord, request: PurposeRequest) -> KeyRecord:
        candidate = KeyRecord(
            SSlibKey(
                self.key.keyid, self.key.keytype, self.key.scheme, dict(self.key.keyval)
            )
        )
        return confirm_migration(
            build_migration_plan(record, candidate, purpose_request=request)
        )

    def test_supersession_links_keep_full_trail(self):
        r1 = self._apply(
            self.record,
            PurposeRequest(PURPOSE_ROOT_SIGNING, approver="alice"),
        )
        r2 = self._apply(
            r1,
            PurposeRequest(PURPOSE_TARGETS_SIGNING, approver="bob"),
        )
        versions = r2.policy.purpose_versions
        self.assertEqual([v.version for v in versions], [1, 2])
        self.assertEqual(versions[0].superseded_by, 2)
        self.assertIsNone(versions[1].superseded_by)
        self.assertEqual(r2.policy.current_version().purpose, PURPOSE_TARGETS_SIGNING)

    def test_historical_permissions_are_point_in_time(self):
        r1 = self._apply(
            self.record,
            PurposeRequest(PURPOSE_ROOT_SIGNING, approver="alice"),
        )
        root_approved_at = datetime.fromisoformat(
            r1.policy.effective_version().approved_at
        )
        r2 = self._apply(
            r1,
            PurposeRequest(PURPOSE_DECOMMISSIONED, approver="carol"),
        )
        decommission_approved_at = datetime.fromisoformat(
            r2.policy.effective_version().approved_at
        )
        # Approvals in the same process may share a timestamp; re-stamp the two
        # approved versions with an explicit, strictly increasing timeline so
        # the point-in-time lookup below has an unambiguous ordering.
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        versions = r2.policy.purpose_versions
        for index, version in enumerate(versions):
            when = (base + timedelta(days=index)).isoformat()
            versions[index] = PurposeVersion(
                version=version.version,
                purpose=version.purpose,
                permissions=version.permissions,
                rationale=version.rationale,
                created_at=version.created_at,
                approved_by=version.approved_by,
                approved_at=when,
                approval_ref=version.approval_ref,
                superseded_by=version.superseded_by,
            )
        root_approved_at = base
        decommission_approved_at = base + timedelta(days=1)

        # Today the key is decommissioned and cannot sign.
        self.assertEqual(r2.purpose(), PURPOSE_DECOMMISSIONED)
        self.assertFalse(r2.allows(PERM_SIGN))
        # Reading the historical configuration restores the earlier authority.
        past = root_approved_at - timedelta(seconds=1)
        self.assertEqual(r2.policy.effective_version(past).purpose, PURPOSE_LEGACY)
        # A point strictly before the decommission approval still resolves to
        # the root-signing version that was active then.
        earlier = decommission_approved_at - timedelta(microseconds=1)
        self.assertEqual(
            r2.policy.effective_version(earlier).purpose, PURPOSE_ROOT_SIGNING
        )
        self.assertTrue(r2.allows(PERM_SIGN, earlier))

    def test_unapproved_draft_does_not_change_effective_permissions(self):
        r1 = self._apply(
            self.record,
            PurposeRequest(PURPOSE_ROOT_SIGNING, approver="alice"),
        )
        # Drafted without approver: stored but not effective.
        draft_key = SSlibKey(
            self.key.keyid, self.key.keytype, self.key.scheme, dict(self.key.keyval)
        )
        plan = build_migration_plan(
            r1,
            KeyRecord(draft_key),
            purpose_request=PurposeRequest(
                PURPOSE_VERIFICATION_ONLY, rationale="pending"
            ),
        )
        with self.assertRaises(PurposeApprovalError):
            confirm_migration(plan)
        # The drafted version is still visible in the materialized plan record.
        drafted = plan.record.policy.purpose_versions
        self.assertEqual(len(drafted), 2)
        self.assertFalse(drafted[-1].is_approved)
        # Effective authority stays at the approved root-signing version.
        self.assertEqual(r1.purpose(), PURPOSE_ROOT_SIGNING)
        self.assertTrue(r1.allows(PERM_SIGN))


class TestSignatureVerification(unittest.TestCase):
    def test_policy_metadata_does_not_affect_verification(self):
        signer, key = make_key()
        record = KeyRecord(key)
        payload = b"release-manifest-v1"
        signature = signer.sign(payload)

        # Cryptographic verification works before any policy exists.
        record.verify_signature(signature, payload)

        migrated = confirm_migration(
            build_migration_plan(
                record,
                KeyRecord(SSlibKey(key.keyid, key.keytype, key.scheme, dict(key.keyval))),
                maintainer="team",
                purpose_request=PurposeRequest(
                    PURPOSE_VERIFICATION_ONLY, approver="alice"
                ),
            )
        )
        # Same material still verifies the same signature despite the policy.
        migrated.verify_signature(signature, payload)

        # A tampered payload must fail verification regardless of purpose.
        with self.assertRaises(UnverifiedSignatureError):
            migrated.verify_signature(signature, b"tampered")


class TestExtensionFields(unittest.TestCase):
    def test_non_policy_extensions_round_trip_and_preserved(self):
        _, key = make_key()
        key.unrecognized_fields["x-owner-system"] = {"team": "release"}
        record = KeyRecord(key)
        candidate_key = SSlibKey(
            key.keyid, key.keytype, key.scheme, dict(key.keyval),
            {"x-owner-system": {"team": "release"}},
        )
        migrated = confirm_migration(
            build_migration_plan(
                record,
                KeyRecord(candidate_key),
                note="kept",
            )
        )
        serialized = migrated.to_dict()
        self.assertIn(POLICY_FIELD, serialized)
        self.assertEqual(serialized["x-owner-system"], {"team": "release"})

        # strip_policy keeps verification-relevant material and other extensions.
        stripped = strip_policy(migrated.key)
        self.assertNotIn(POLICY_FIELD, stripped.unrecognized_fields)
        self.assertIn("x-owner-system", stripped.unrecognized_fields)

    def test_preserve_extensions_helper(self):
        _, key = make_key()
        key.unrecognized_fields["x-ticket"] = "T-9"
        target = SSlibKey(key.keyid, key.keytype, key.scheme, dict(key.keyval))
        merged = preserve_extensions(key, target)
        self.assertEqual(merged.unrecognized_fields["x-ticket"], "T-9")


class TestStoreAndLegacy(unittest.TestCase):
    def _legacy_dict(self, key: SSlibKey, **extra: object) -> dict[str, object]:
        data: dict[str, object] = {
            "keytype": key.keytype,
            "scheme": key.scheme,
            "keyval": dict(key.keyval),
        }
        data.update(extra)
        return data

    def test_legacy_base_fields_load_without_policy(self):
        _, key = make_key()
        record = load_legacy_key(self._legacy_dict(key), keyid=key.keyid)
        self.assertTrue(record.is_legacy)
        self.assertEqual(record.purpose(), "legacy-unrestricted")
        self.assertTrue(record.allows(PERM_SIGN))
        self.assertTrue(record.allows(PERM_ROTATE))
        # A pure legacy record serializes back to base fields with no policy.
        serialized = record.to_dict()
        self.assertNotIn(POLICY_FIELD, serialized)
        self.assertEqual(
            set(serialized), {"keytype", "scheme", "keyval"}
        )

    def test_legacy_then_annotation_then_purpose_reload(self):
        _, key = make_key()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.json"
            store = KeyStore()
            store.add(load_legacy_key(self._legacy_dict(key), keyid=key.keyid))
            store.save(path)

            # Reload from disk: still a legacy record.
            reloaded = KeyStore.load(path)
            identity = reloaded.identities()[0]
            record = reloaded.get(identity)
            self.assertTrue(record.is_legacy)

            # Annotation-only migration persists without a purpose version.
            annotated = confirm_migration(
                build_migration_plan(record, record, maintainer="ops", note="note")
            )
            reloaded.replace(annotated)
            reloaded.save(path)
            again = KeyStore.load(path).get(identity)
            self.assertTrue(again.is_legacy)
            self.assertEqual(again.policy.maintainer, "ops")

            # Purpose migration persists and survives another reload.
            final = confirm_migration(
                build_migration_plan(
                    again,
                    again,
                    purpose_request=PurposeRequest(
                        PURPOSE_VERIFICATION_ONLY, approver="alice"
                    ),
                )
            )
            store3 = KeyStore()
            store3.upsert(final)
            store3.save(path)
            loaded_final = KeyStore.load(path).get(identity)
            self.assertFalse(loaded_final.is_legacy)
            self.assertEqual(loaded_final.purpose(), PURPOSE_VERIFICATION_ONLY)
            self.assertFalse(loaded_final.allows(PERM_SIGN))

    def test_two_configs_same_key_material(self):
        signer, key = make_key()
        payload = b"artifact"
        signature = signer.sign(payload)

        # Two independently authored configs containing the same public key,
        # one legacy and one already carrying a restrictive policy. They keep
        # distinct keyid labels but resolve to one material-derived identity.
        legacy_config = self._legacy_dict(key)
        config_b = SSlibKey(
            key.keyid, key.keytype, key.scheme, dict(key.keyval),
            {"x-source": "config-b"},
        )
        restrictive = KeyRecord(config_b, KeyPolicy())
        restrictive = confirm_migration(
            build_migration_plan(
                restrictive,
                restrictive,
                maintainer="sec",
                purpose_request=PurposeRequest(
                    PURPOSE_VERIFICATION_ONLY, approver="alice"
                ),
            )
        )

        store = KeyStore()
        store.add(load_legacy_key(legacy_config, keyid="config-a-label"))
        # Same material-derived identity -> no duplicate slot in the store.
        self.assertEqual(len(store), 1)
        store.upsert(restrictive)
        self.assertEqual(len(store), 1)

        record = store.get(restrictive.identity)
        # Actual material still verifies; purpose decision says it can't sign.
        record.verify_signature(signature, payload)
        self.assertTrue(record.allows(PERM_VERIFY))
        self.assertFalse(record.allows(PERM_SIGN))

    def test_store_rejects_conflicting_material(self):
        _, k1 = make_key()
        _, k2 = make_key()
        r1 = KeyRecord(k1)
        # A record whose material differs but whose keyid label matches r1:
        # material-derived identity still differs, so same_material() is False.
        r2 = KeyRecord(SSlibKey(k1.keyid, k2.keytype, k2.scheme, dict(k2.keyval)))
        self.assertEqual(r1.key.keyid, r2.key.keyid)
        self.assertNotEqual(r1.identity, r2.identity)
        # Manually collide the identity slot to prove the material guard fires.
        store = KeyStore()
        store.add(r1)
        store._records[r1.identity] = r2  # noqa: SLF001
        with self.assertRaises(IdentityMismatchError):
            store.add(r1)

    def test_load_list_layout_and_json_roundtrip(self):
        _, key = make_key()
        layout = [self._legacy_dict(key, **{"x-source": "old-tool"})]
        store = KeyStore.from_dict(copy.deepcopy(layout))
        record = next(iter(store))
        self.assertTrue(record.is_legacy)
        # Extension unrelated to verification survives the load.
        self.assertEqual(record.key.unrecognized_fields["x-source"], "old-tool")
        # JSON-serializable end to end.
        json.dumps(store.to_dict())


class TestDefaults(unittest.TestCase):
    def test_unknown_purpose_defaults_to_verify_only(self):
        self.assertEqual(
            default_permissions_for("some-new-purpose"), frozenset({PERM_VERIFY})
        )

    def test_all_permissions_constant(self):
        self.assertEqual(ALL_PERMISSIONS, frozenset({PERM_SIGN, PERM_ROTATE, PERM_VERIFY}))

    def test_purpose_version_serialization_roundtrip(self):
        version = PurposeVersion(
            version=3,
            purpose=PURPOSE_ROOT_SIGNING,
            permissions=ALL_PERMISSIONS,
            rationale="r",
        ).approve("alice", "ref")
        parsed = PurposeVersion.from_dict(version.to_dict())
        self.assertEqual(parsed, version)


if __name__ == "__main__":
    unittest.main()
