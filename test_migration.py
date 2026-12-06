#!/usr/bin/env python

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
import pyotp
from pyotp.migration import EnrollmentDocument, EnrollmentRegistry

SECRET_A = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
SECRET_B = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
SECRET_B_ROTATED = "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK"
SECRET_C = "KRSXG5DSMFRXEZLUKRSXG5DSMFRXEZLU"

# Fixed timestamp so verification assertions are deterministic.
FOR_TIME = 1_700_000_000


def totp_uri(secret, name, issuer):
    return pyotp.TOTP(secret, name=name, issuer=issuer).provisioning_uri()


class EnrollmentImportTest(unittest.TestCase):
    def test_imports_same_display_name_users_by_account_id(self):
        registry = EnrollmentRegistry()
        uri_a = totp_uri(SECRET_A, "Alice", "NewCo")
        uri_b = totp_uri(SECRET_B, "Alice", "NewCo")
        report = registry.import_enrollments(
            [
                EnrollmentDocument("directory", "acct-a", uri_a),
                EnrollmentDocument("directory", "acct-b", uri_b),
            ]
        )
        self.assertEqual([c.account_id for c in report.imported], ["acct-a", "acct-b"])
        self.assertEqual(report.duplicates, [])
        self.assertEqual(report.conflicts, [])
        self.assertEqual(registry.credential_count(), 2)
        self.assertEqual(registry.credential_uri("acct-a"), uri_a)
        self.assertEqual(registry.credential_uri("acct-b"), uri_b)

    def test_import_is_idempotent_and_never_replaces(self):
        registry = EnrollmentRegistry()
        uri = totp_uri(SECRET_A, "Alice", "NewCo")
        registry.import_enrollments([EnrollmentDocument("directory", "acct-a", uri)])
        report = registry.import_enrollments(
            [
                EnrollmentDocument("directory", "acct-a", uri),
                EnrollmentDocument("directory", "acct-a", totp_uri(SECRET_B, "Alice", "NewCo")),
            ]
        )
        self.assertEqual([c.account_id for c in report.duplicates], ["acct-a"])
        self.assertEqual([c.account_id for c in report.conflicts], ["acct-a"])
        self.assertEqual(registry.credential_count(), 1)
        self.assertEqual(registry.credential_uri("acct-a"), uri)


class HistoricalEnrollmentMigrationTest(unittest.TestCase):
    def setUp(self):
        self.registry = EnrollmentRegistry()
        # Two users whose current display names are identical.
        self.uri_a = totp_uri(SECRET_A, "Alice", "NewCo")
        self.uri_b = totp_uri(SECRET_B, "Alice", "NewCo")
        self.registry.import_enrollments(
            [
                EnrollmentDocument("directory", "acct-a", self.uri_a),
                EnrollmentDocument("directory", "acct-b", self.uri_b),
            ]
        )
        # Historical document from a legacy issuer; both issuer and account
        # display names contain the label separator. The secret matches
        # acct-a's current device.
        self.legacy_uri_a = totp_uri(SECRET_A, "Alice:Ops", "Legacy: Alpha")
        self.legacy_doc_a = EnrollmentDocument("legacy-alpha", "hist-0001", self.legacy_uri_a)
        self.mapping = {
            ("legacy-alpha", "hist-0001"): "acct-a",
            ("legacy-beta", "hist-0002"): "acct-b",
        }

    def test_migration_attributes_document_to_mapped_account(self):
        report = self.registry.migrate_enrollments([self.legacy_doc_a], self.mapping)
        self.assertEqual(len(report.migrated), 1)
        self.assertEqual(report.migrated[0].target_account_id, "acct-a")
        self.assertEqual(report.conflicts, [])
        self.assertEqual(report.unmapped, [])

        # Ownership follows the (source, account ID) mapping, not the display name.
        self.assertEqual(self.registry.owner_of("legacy-alpha", "hist-0001"), "acct-a")

        # Readback preserves the otpauth URI verbatim, separators included.
        readback = self.registry.migrated_uri("legacy-alpha", "hist-0001")
        self.assertEqual(readback, self.legacy_uri_a)
        parsed = pyotp.parse_uri(readback)
        self.assertEqual(parsed.issuer, "Legacy: Alpha")
        self.assertEqual(parsed.name, "Alice:Ops")
        self.assertEqual(parsed.provisioning_uri(), self.legacy_uri_a)

        # Migration attributes the document; it does not add a credential.
        self.assertEqual(self.registry.credential_count(), 2)

        # Codes from the historical secret verify against the owning account.
        otp = self.registry.otp_for("acct-a")
        self.assertTrue(otp.verify(pyotp.TOTP(SECRET_A).at(FOR_TIME), for_time=FOR_TIME))

    def test_batch_with_duplicate_new_version_and_unmapped(self):
        self.registry.migrate_enrollments([self.legacy_doc_a], self.mapping)

        # Same batch: the old duplicate enrollment, the other user's
        # new-version enrollment (rotated secret), and an unmapped record.
        rotated_doc_b = EnrollmentDocument("legacy-beta", "hist-0002", totp_uri(SECRET_B_ROTATED, "Alice", "NewCo"))
        unknown_doc = EnrollmentDocument("legacy-gamma", "hist-0003", totp_uri(SECRET_C, "Carol", "Legacy Gamma"))
        report = self.registry.migrate_enrollments([self.legacy_doc_a, rotated_doc_b, unknown_doc], self.mapping)

        # Re-migrating the same document does not add another credential.
        self.assertEqual(report.migrated, [])
        self.assertEqual([r.account_id for r in report.duplicates], ["hist-0001"])
        self.assertEqual(self.registry.credential_count(), 2)
        self.assertEqual(self.registry.migrated_uri("legacy-alpha", "hist-0001"), self.legacy_uri_a)

        # Mapping conflict: the existing device is not replaced.
        self.assertEqual(len(report.conflicts), 1)
        conflict = report.conflicts[0]
        self.assertEqual((conflict.source, conflict.account_id), ("legacy-beta", "hist-0002"))
        self.assertEqual(conflict.target_account_id, "acct-b")
        self.assertEqual(self.registry.credential_uri("acct-b"), self.uri_b)
        self.assertIsNone(self.registry.owner_of("legacy-beta", "hist-0002"))

        # Verification still runs against the original device secret.
        otp_b = self.registry.otp_for("acct-b")
        self.assertEqual(otp_b.secret, SECRET_B)
        self.assertTrue(otp_b.verify(pyotp.TOTP(SECRET_B).at(FOR_TIME), for_time=FOR_TIME))
        self.assertFalse(otp_b.verify(pyotp.TOTP(SECRET_B_ROTATED).at(FOR_TIME), for_time=FOR_TIME))

        # Unmapped records are reported and left unattributed.
        self.assertEqual(report.unmapped, [unknown_doc])
        self.assertIsNone(self.registry.owner_of("legacy-gamma", "hist-0003"))
        self.assertIsNone(self.registry.migrated_uri("legacy-gamma", "hist-0003"))

    def test_migration_to_unknown_account_is_a_conflict(self):
        report = self.registry.migrate_enrollments(
            [self.legacy_doc_a],
            {("legacy-alpha", "hist-0001"): "acct-missing"},
        )
        self.assertEqual(report.migrated, [])
        self.assertEqual(len(report.conflicts), 1)
        self.assertEqual(report.conflicts[0].target_account_id, "acct-missing")
        self.assertEqual(self.registry.credential_count(), 2)
        self.assertIsNone(self.registry.owner_of("legacy-alpha", "hist-0001"))


if __name__ == "__main__":
    unittest.main()
