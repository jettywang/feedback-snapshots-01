# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the phased Metablock-to-DSSE migration facade."""

import unittest
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from securesystemslib.signer import CryptoSigner

from in_toto.exceptions import InvalidMetadata
from in_toto.models.link import Link
from in_toto.models.metadata import Envelope, Metablock
from in_toto.migration import (
    FORMAT_DSSE,
    FORMAT_METABLOCK,
    MIGRATION_PAYLOAD_TYPE,
    MaterialView,
    MigrationConfirmationRequired,
    MigrationGateway,
    MigrationStatement,
    VerificationMode,
    VerificationRejection,
    VerificationStatus,
    SourceIntegrity,
    content_id,
    dict_resolver,
    load_material,
    migrate_metablock,
    parse_material,
    view_metadata,
    wrap_as_dsse,
)
from tests.common import TmpDirMixin


def make_link(name="build"):
    """Creates a small deterministic Link payload."""
    return Link(
        name=name,
        command=["make"],
        materials={},
        products={},
        byproducts={"stdout": "", "stderr": "", "return-value": 0},
        environment={},
    )


def signer_and_key():
    """Creates an Ed25519 signer and its in-toto public key dict."""
    signer = CryptoSigner(Ed25519PrivateKey.generate())
    key = signer.public_key
    key_dict = key.to_dict()
    key_dict["keyid"] = key.keyid
    return signer, key_dict


class TestContentId(unittest.TestCase):
    """Tests format-aware content identifiers."""

    def test_metablock_id_tracks_signing_input(self):
        signer, _ = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(signer)

        # Adding a second approval does not change the content identifier:
        # it pins the signed payload, not the signature list.
        first = content_id(metablock)
        metablock.create_signature(signer)
        self.assertEqual(first, content_id(metablock))

    def test_dsse_id_uses_pae_and_differs_from_metablock(self):
        signer, _ = signer_and_key()
        link = make_link()
        metablock = Metablock(signed=link)
        envelope = wrap_as_dsse(link, signer)

        self.assertTrue(content_id(metablock).startswith("sha256:"))
        self.assertNotEqual(
            content_id(metablock), content_id(envelope)
        )

    def test_unknown_type_raises(self):
        with self.assertRaises(TypeError):
            content_id(object())


class TestMigrationStatement(unittest.TestCase):
    """Tests statement construction, preservation and validation."""

    def test_statement_preserves_record_and_original_signature(self):
        legacy_signer, _ = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(legacy_signer)
        source_id = content_id(metablock)

        migration_signer, _ = signer_and_key()
        envelope, statement = migrate_metablock(
            metablock,
            migration_signer,
            migrated_by="migration-role",
        )

        self.assertIsInstance(envelope, Envelope)
        self.assertEqual(envelope.payload_type, MIGRATION_PAYLOAD_TYPE)
        self.assertEqual(statement.source_content_id, source_id)
        self.assertEqual(
            statement.integrity, SourceIntegrity.PRESERVED.value
        )
        self.assertEqual(
            statement.original_signatures, metablock.signatures
        )
        # The migration signature is independent of the legacy key.
        self.assertEqual(
            list(envelope.signatures), [migration_signer.public_key.keyid]
        )
        self.assertNotIn(
            legacy_signer.public_key.keyid, envelope.signatures
        )

    def test_reference_statement_omits_record(self):
        legacy_signer, _ = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(legacy_signer)
        migration_signer, _ = signer_and_key()

        envelope, statement = migrate_metablock(
            metablock,
            migration_signer,
            migrated_by="migration-role",
            preserve=False,
        )
        self.assertIsNone(statement.source_record)
        self.assertEqual(
            statement.integrity, SourceIntegrity.REFERENCE.value
        )
        # Original signatures are still carried as provenance.
        self.assertEqual(
            statement.original_signatures, metablock.signatures
        )
        self.assertTrue(load_material_dict(envelope).is_migration)

    def test_source_metablock_is_not_mutated(self):
        legacy_signer, _ = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(legacy_signer)
        before = deepcopy(metablock.to_dict())
        migration_signer, _ = signer_and_key()

        migrate_metablock(
            metablock, migration_signer, migrated_by="migration-role"
        )
        self.assertEqual(metablock.to_dict(), before)

    def test_malformed_statement_rejected(self):
        with self.assertRaises(InvalidMetadata):
            MigrationStatement.from_dict({"_type": "something-else"})
        with self.assertRaises(InvalidMetadata):
            MigrationStatement.from_dict(
                {"_type": "migration-statement"}
            )

    def test_type_guards(self):
        migration_signer, _ = signer_and_key()
        with self.assertRaises(TypeError):
            migrate_metablock(
                object(), migration_signer, migrated_by="role"
            )
        metablock = Metablock(signed=make_link())
        with self.assertRaises(TypeError):
            migrate_metablock(
                metablock, object(), migrated_by="role"
            )


def load_material_dict(envelope):
    """Parses an Envelope instance into a MaterialView."""
    return parse_material(envelope.to_dict())


class TestMaterialView(unittest.TestCase):
    """Tests the format-agnostic material view."""

    def test_view_reports_format_and_approvals(self):
        legacy_signer, legacy_key = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(legacy_signer)
        roles = {legacy_key["keyid"]: "legacy-builder"}

        view = view_metadata(metablock, roles=roles)
        self.assertIsInstance(view, MaterialView)
        self.assertEqual(view.envelope_format, FORMAT_METABLOCK)
        self.assertEqual(view.approval_keyids, (legacy_key["keyid"],))
        self.assertEqual(view.approvals[0].role, "legacy-builder")
        self.assertFalse(view.is_migration)
        self.assertIn("format=metablock", view.explain())

    def test_migration_view_exposes_source(self):
        legacy_signer, _ = signer_and_key()
        metablock = Metablock(signed=make_link())
        metablock.create_signature(legacy_signer)
        migration_signer, _ = signer_and_key()
        envelope, statement = migrate_metablock(
            metablock, migration_signer, migrated_by="role"
        )

        view = parse_material(envelope.to_dict())
        self.assertEqual(view.envelope_format, FORMAT_DSSE)
        self.assertTrue(view.is_migration)
        self.assertEqual(
            view.migration.source_content_id,
            statement.source_content_id,
        )

    def test_unknown_dict_is_malformed(self):
        with self.assertRaises(InvalidMetadata):
            parse_material({"unexpected": True})


class TestMigrationGateway(unittest.TestCase, TmpDirMixin):
    """Tests modes, statuses, confirmation and fallback reads."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.legacy_signer, cls.legacy_key = signer_and_key()
        cls.build_signer, cls.build_key = signer_and_key()
        cls.migration_signer, cls.migration_key = signer_and_key()
        cls.other_signer, cls.other_key = signer_and_key()
        cls.trust = [cls.legacy_key, cls.build_key, cls.migration_key]
        cls.roles = {
            cls.legacy_key["keyid"]: "legacy-builder",
            cls.build_key["keyid"]: "build-platform",
            cls.migration_key["keyid"]: "migration-role",
        }

        cls.metablock = Metablock(signed=make_link("release-1"))
        cls.metablock.create_signature(cls.legacy_signer)
        cls.legacy_path = "legacy.link"
        cls.metablock.dump(cls.legacy_path)
        cls.legacy_id = content_id(cls.metablock)

        cls.new_envelope = wrap_as_dsse(
            make_link("release-2"), cls.build_signer
        )
        cls.new_path = "new.link"
        cls.new_envelope.dump(cls.new_path)

        cls.preserved, _ = migrate_metablock(
            cls.metablock,
            cls.migration_signer,
            migrated_by="migration-role",
            preserve=True,
        )
        cls.preserved_path = "preserved.link"
        cls.preserved.dump(cls.preserved_path)

        cls.reference, _ = migrate_metablock(
            cls.metablock,
            cls.migration_signer,
            migrated_by="migration-role",
            preserve=False,
        )
        cls.reference_path = "reference.link"
        cls.reference.dump(cls.reference_path)

        altered = Metablock(signed=make_link("release-1"))
        altered.signed.environment = {"workdir": "/elsewhere"}
        altered.signatures = list(cls.metablock.signatures)
        cls.unconfirmed, _ = migrate_metablock(
            altered,
            cls.migration_signer,
            migrated_by="migration-role",
            preserve=False,
        )
        cls.unconfirmed_path = "unconfirmed.link"
        cls.unconfirmed.dump(cls.unconfirmed_path)

        cls.archive_resolver = dict_resolver(
            {cls.legacy_id: cls.metablock}
        )

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def gateway(self, mode, with_resolver=True):
        return MigrationGateway(
            mode,
            trusted_keys=self.trust,
            roles=self.roles,
            source_resolver=(
                self.archive_resolver if with_resolver else None
            ),
        )

    def test_legacy_only_mode_gates_dsse(self):
        gateway = self.gateway(VerificationMode.LEGACY_ONLY)
        self.assertEqual(
            gateway.inspect_file(self.legacy_path).status,
            VerificationStatus.VERIFIED,
        )
        self.assertEqual(
            gateway.inspect_file(self.new_path).status,
            VerificationStatus.FORMAT_NOT_ALLOWED,
        )

    def test_dsse_only_mode_gates_metablock(self):
        gateway = self.gateway(VerificationMode.DSSE_ONLY)
        self.assertEqual(
            gateway.inspect_file(self.new_path).status,
            VerificationStatus.VERIFIED,
        )
        self.assertEqual(
            gateway.inspect_file(self.legacy_path).status,
            VerificationStatus.FORMAT_NOT_ALLOWED,
        )

    def test_dual_mode_verifies_both_generations(self):
        gateway = self.gateway(VerificationMode.DUAL)
        for path in (
            self.legacy_path,
            self.new_path,
            self.preserved_path,
            self.reference_path,
        ):
            result = gateway.inspect_file(path)
            self.assertEqual(
                result.status,
                VerificationStatus.VERIFIED,
                result.explain(),
            )

    def test_preserved_migration_confirms_without_resolver(self):
        gateway = self.gateway(VerificationMode.DUAL, with_resolver=False)
        result = gateway.inspect_file(self.preserved_path)
        self.assertEqual(result.status, VerificationStatus.VERIFIED)

    def test_reference_without_resolver_is_unconfirmed(self):
        gateway = self.gateway(VerificationMode.DUAL, with_resolver=False)
        result = gateway.inspect_file(self.reference_path)
        self.assertEqual(
            result.status, VerificationStatus.MIGRATION_UNCONFIRMED
        )
        self.assertTrue(result.requires_confirmation)
        self.assertFalse(result.accepted)

    def test_altered_source_is_unconfirmed(self):
        gateway = self.gateway(VerificationMode.DUAL)
        result = gateway.inspect_file(self.unconfirmed_path)
        self.assertEqual(
            result.status, VerificationStatus.MIGRATION_UNCONFIRMED
        )

    def test_untrusted_signer_status(self):
        gateway = MigrationGateway(
            VerificationMode.DUAL,
            trusted_keys=[self.other_key],
            source_resolver=self.archive_resolver,
        )
        result = gateway.inspect_file(self.legacy_path)
        self.assertEqual(
            result.status, VerificationStatus.UNTRUSTED_SIGNER
        )

    def test_signature_invalid_status(self):
        # Trust the legacy keyid but present a different key, so a key
        # matches yet the signature cannot verify.
        foreign_signer, foreign_key = signer_and_key()
        foreign_key["keyid"] = self.legacy_key["keyid"]
        gateway = MigrationGateway(
            VerificationMode.DUAL, trusted_keys=[foreign_key]
        )
        result = gateway.inspect_file(self.legacy_path)
        self.assertEqual(
            result.status, VerificationStatus.SIGNATURE_INVALID
        )

    def test_malformed_file_status(self):
        with open("broken.link", "w", encoding="utf8") as fp:
            fp.write("{not valid json")
        gateway = self.gateway(VerificationMode.DUAL)
        self.assertEqual(
            gateway.inspect_file("broken.link").status,
            VerificationStatus.MALFORMED,
        )

    def test_strict_read_and_confirmation_flow(self):
        gateway = self.gateway(VerificationMode.DSSE_ONLY)
        view = gateway.read(self.new_path)
        self.assertEqual(view.envelope_format, FORMAT_DSSE)

        with self.assertRaises(VerificationRejection):
            gateway.read(self.legacy_path)

        with self.assertRaises(MigrationConfirmationRequired) as ctx:
            gateway.read(self.unconfirmed_path)
        record = gateway.confirm_migration(
            ctx.exception.result, operator="operator@example.com"
        )
        self.assertEqual(record.operator, "operator@example.com")
        unconfirmed_view = load_material(self.unconfirmed_path)
        self.assertEqual(
            record.source_content_id,
            unconfirmed_view.migration.source_content_id,
        )
        self.assertEqual(
            record.content_id, unconfirmed_view.content_identifier
        )

    def test_confirmation_requires_unconfirmed_status(self):
        gateway = self.gateway(VerificationMode.DUAL)
        verified = gateway.inspect_file(self.legacy_path)
        with self.assertRaises(ValueError):
            gateway.confirm_migration(
                verified, operator="operator@example.com"
            )

    def test_fallback_read_marks_origin(self):
        gateway = self.gateway(VerificationMode.DSSE_ONLY)
        result = gateway.read_or_fallback(self.legacy_path)
        self.assertTrue(result.fallback_used)
        self.assertEqual(result.status, VerificationStatus.VERIFIED)
        self.assertEqual(
            result.primary_status, VerificationStatus.FORMAT_NOT_ALLOWED
        )

    def test_fallback_does_not_promote_unconfirmable_material(self):
        gateway = self.gateway(VerificationMode.DSSE_ONLY)
        result = gateway.read_or_fallback(self.unconfirmed_path)
        self.assertEqual(
            result.status, VerificationStatus.MIGRATION_UNCONFIRMED
        )
        self.assertFalse(result.fallback_used)

    def test_inspect_dict_and_add_trusted_key(self):
        gateway = MigrationGateway(VerificationMode.DUAL)
        rejected = gateway.inspect_dict(self.metablock.to_dict())
        self.assertEqual(
            rejected.status, VerificationStatus.UNTRUSTED_SIGNER
        )
        gateway.add_trusted_key(self.legacy_key, role="legacy-builder")
        accepted = gateway.inspect_dict(self.metablock.to_dict())
        self.assertEqual(accepted.status, VerificationStatus.VERIFIED)
        self.assertEqual(
            accepted.view.approvals[0].role, "legacy-builder"
        )


class TestResolverAndTampering(unittest.TestCase, TmpDirMixin):
    """Tests resolvers and tamper detection on archived sources."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.legacy_signer, cls.legacy_key = signer_and_key()
        cls.migration_signer, cls.migration_key = signer_and_key()
        cls.metablock = Metablock(signed=make_link())
        cls.metablock.create_signature(cls.legacy_signer)
        cls.reference, _ = migrate_metablock(
            cls.metablock,
            cls.migration_signer,
            migrated_by="role",
            preserve=False,
        )
        cls.reference.dump("reference.link")

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_missing_archive_entry_is_unconfirmed(self):
        gateway = MigrationGateway(
            VerificationMode.DUAL,
            trusted_keys=[self.legacy_key, self.migration_key],
            source_resolver=dict_resolver({}),
        )
        self.assertEqual(
            gateway.inspect_file("reference.link").status,
            VerificationStatus.MIGRATION_UNCONFIRMED,
        )

    def test_tampered_archive_payload_is_unconfirmed(self):
        tampered = Metablock(signed=make_link())
        tampered.signed.products = {"evil": {"sha256": "ff"}}
        tampered.signatures = list(self.metablock.signatures)
        resolver = dict_resolver(
            {content_id(self.metablock): tampered}
        )
        gateway = MigrationGateway(
            VerificationMode.DUAL,
            trusted_keys=[self.legacy_key, self.migration_key],
            source_resolver=resolver,
        )
        result = gateway.inspect_file("reference.link")
        self.assertEqual(
            result.status, VerificationStatus.MIGRATION_UNCONFIRMED
        )

    def test_untrusted_archive_signature_is_unconfirmed(self):
        resolver = dict_resolver(
            {content_id(self.metablock): self.metablock}
        )
        gateway = MigrationGateway(
            VerificationMode.DUAL,
            trusted_keys=[self.migration_key],
            source_resolver=resolver,
        )
        result = gateway.inspect_file("reference.link")
        self.assertEqual(
            result.status, VerificationStatus.MIGRATION_UNCONFIRMED
        )
        self.assertIn("not trusted", result.reason)


if __name__ == "__main__":
    unittest.main()
