# Copyright 2026 The Sigstore Authors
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

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from sigstore.archive import (
    ARCHIVE_FORMAT_VERSION,
    Archive,
    AttributionMismatch,
    AttributionStatus,
    MissingEvidenceError,
    PartType,
    SplitVerificationError,
)
from sigstore.models import Bundle

# Two small, fully offline bundles in different bundle format versions.
HASHEDREKORD_BUNDLES = ["bundle_v3.txt", "bundle.txt"]
DSSE_BUNDLE = "a.dsse.staging-rekor-v2.txt"


@pytest.fixture
def make_archive(tmp_path, signing_bundle):
    def _make(name: str) -> tuple[Archive, Bundle, Path]:
        _file, bundle = signing_bundle(name)
        directory = tmp_path / f"archive-{name}"
        return Archive(directory), bundle, directory

    return _make


class TestSplit:
    @pytest.mark.parametrize("name", HASHEDREKORD_BUNDLES)
    def test_split_writes_three_parts_and_manifest(self, make_archive, name):
        archive, bundle, directory = make_archive(name)
        manifest = archive.split(bundle)

        assert manifest.format_version == ARCHIVE_FORMAT_VERSION
        assert manifest.content_type == "hashedrekord"
        assert manifest.artifact_digest_algorithm == "sha256"
        assert set(manifest.parts) == {
            PartType.CERTIFICATE,
            PartType.SIGNATURE,
            PartType.LOG_EVIDENCE,
        }
        for record in manifest.parts.values():
            assert (directory / record.filename).is_file()
            assert record.identity.algorithm == "sha256"
            assert len(record.identity.digest) == 64
            assert len(record.identity.raw_digest) == 64
        assert (directory / "manifest.json").is_file()
        assert (directory / "bundle-template.json").is_file()

    def test_split_preserves_leaf_certificate_identity(self, make_archive):
        archive, bundle, _directory = make_archive("bundle_v3.txt")
        manifest = archive.split(bundle)

        cert_record = manifest.parts[PartType.CERTIFICATE]
        stored = (archive.directory / cert_record.filename).read_bytes()
        assert stored == bundle.signing_certificate.public_bytes(Encoding.DER)

    def test_split_dsse_uses_envelope_part(self, make_archive):
        archive, bundle, directory = make_archive(DSSE_BUNDLE)
        manifest = archive.split(bundle)

        assert manifest.content_type == "dsse"
        assert manifest.parts[PartType.SIGNATURE].filename == "dsse-envelope.json"
        assert (directory / "dsse-envelope.json").is_file()

    def test_older_bundle_keeps_chain_separately(self, make_archive):
        archive, bundle, directory = make_archive("bundle.txt")
        archive.split(bundle)
        # The v0.1 bundle carries a chain; the leaf alone goes in certificate.der.
        assert (directory / "certificate.der").is_file()


class TestVerifySplit:
    @pytest.mark.parametrize("name", HASHEDREKORD_BUNDLES)
    def test_verify_split_accepts_clean_archive(self, make_archive, name):
        archive, bundle, _directory = make_archive(name)
        archive.split(bundle)
        # Should not raise.
        archive.verify_split()

    def test_verify_split_accepts_equivalent_reencoding(self, make_archive):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        manifest = archive.split(bundle)

        evidence = directory / manifest.parts[PartType.LOG_EVIDENCE].filename
        original = evidence.read_bytes()
        # Re-encode with different whitespace: different bytes, same canonical JSON.
        evidence.write_text(json.dumps(json.loads(original), indent=4))
        assert evidence.read_bytes() != original

        archive.verify_split()
        result = archive.regroup()
        assert (
            result.audit.statuses[PartType.LOG_EVIDENCE]
            is AttributionStatus.EQUIVALENT
        )

    def test_verify_split_rejects_tampered_part(self, make_archive):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        manifest = archive.split(bundle)

        signature = directory / manifest.parts[PartType.SIGNATURE].filename
        raw = bytearray(signature.read_bytes())
        raw[0] ^= 0x01
        signature.write_bytes(bytes(raw))

        with pytest.raises(SplitVerificationError, match="signature"):
            archive.verify_split()

    def test_verify_split_reports_missing_evidence(self, make_archive):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        manifest = archive.split(bundle)
        (directory / manifest.parts[PartType.LOG_EVIDENCE].filename).unlink()

        with pytest.raises(SplitVerificationError, match="log_evidence"):
            archive.verify_split()

    def test_verify_split_without_manifest(self, tmp_path):
        with pytest.raises(SplitVerificationError, match="manifest not found"):
            Archive(tmp_path).verify_split()


class TestRegroup:
    @pytest.mark.parametrize("name", HASHEDREKORD_BUNDLES)
    def test_regroup_rebuilds_equivalent_bundle(self, make_archive, name):
        archive, bundle, _directory = make_archive(name)
        archive.split(bundle)
        result = archive.regroup()

        assert result.re_verified is True
        assert result.bundle is not None
        assert (
            result.bundle.signing_certificate.public_bytes(Encoding.DER)
            == bundle.signing_certificate.public_bytes(Encoding.DER)
        )
        assert result.bundle.signature == bundle.signature
        assert result.bundle.log_entry == bundle.log_entry
        assert all(
            status is AttributionStatus.MATCHED
            for status in result.audit.statuses.values()
        )

    def test_regroup_writes_audit_record(self, make_archive):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        archive.split(bundle)
        result = archive.regroup()
        result.write_audit(directory)

        audit_path = directory / "regroup-audit.json"
        assert audit_path.is_file()
        on_disk = json.loads(audit_path.read_text())
        assert on_disk["re_verified"] is True
        assert on_disk["archive_id"] == result.audit.archive_id
        assert "used_identities" in on_disk
        assert set(on_disk["statuses"]) == {
            "certificate",
            "signature",
            "log_evidence",
        }

    def test_regroup_dsse_rebuilds_envelope(self, make_archive):
        archive, bundle, _directory = make_archive(DSSE_BUNDLE)
        archive.split(bundle)
        result = archive.regroup()

        assert result.re_verified is True
        assert result.bundle._dsse_envelope == bundle._dsse_envelope
        assert result.bundle.log_entry == bundle.log_entry

    def test_missing_log_evidence_is_investigable_but_not_reverifiable(
        self, make_archive
    ):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        archive.split(bundle)
        (directory / "log-evidence.json").unlink()

        with pytest.raises(MissingEvidenceError):
            archive.regroup()

        audit = json.loads((directory / "regroup-audit.json").read_text())
        assert audit["re_verified"] is False
        assert audit["statuses"]["log_evidence"] == "missing"
        assert audit["statuses"]["certificate"] == "matched"
        assert any("cannot be re-verified" in note for note in audit["notes"])

    def test_foreign_log_evidence_is_attribution_mismatch(self, make_archive):
        archive_v3, bundle_v3, dir_v3 = make_archive("bundle_v3.txt")
        archive_v01, bundle_v01, dir_v01 = make_archive("bundle.txt")
        archive_v3.split(bundle_v3)
        archive_v01.split(bundle_v01)

        # Drop the other bundle version's log evidence into the v3 archive.
        foreign = (dir_v01 / "log-evidence.json").read_bytes()
        (dir_v3 / "log-evidence.json").write_bytes(foreign)

        with pytest.raises(AttributionMismatch):
            archive_v3.regroup()

        audit = json.loads((dir_v3 / "regroup-audit.json").read_text())
        assert audit["statuses"]["log_evidence"] == "mismatched"
        assert audit["re_verified"] is False

    def test_foreign_certificate_is_attribution_mismatch(self, make_archive):
        archive_v3, bundle_v3, dir_v3 = make_archive("bundle_v3.txt")
        archive_v01, bundle_v01, dir_v01 = make_archive("bundle.txt")
        archive_v3.split(bundle_v3)
        archive_v01.split(bundle_v01)

        foreign = (dir_v01 / "certificate.der").read_bytes()
        (dir_v3 / "certificate.der").write_bytes(foreign)

        with pytest.raises(AttributionMismatch):
            archive_v3.regroup()

    def test_audit_records_actually_used_identity(self, make_archive):
        archive, bundle, directory = make_archive("bundle_v3.txt")
        manifest = archive.split(bundle)

        evidence = directory / "log-evidence.json"
        evidence.write_text(json.dumps(json.loads(evidence.read_bytes()), indent=2))
        result = archive.regroup()

        used = result.audit.used_identities[PartType.LOG_EVIDENCE]
        recorded = manifest.parts[PartType.LOG_EVIDENCE].identity
        # Canonical identity matches even though the raw bytes differ.
        assert used.digest == recorded.digest
        assert used.raw_digest != recorded.raw_digest
