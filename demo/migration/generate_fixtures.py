# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Generate two generations of local attestation materials and a migration set.

Running this script (``python demo/migration/generate_fixtures.py``) creates
everything the rollout demo needs, with no network access:

* three Ed25519 roles with PEM keys under ``demo/migration/keys``;
* a historical Metablock link signed by the legacy builder, kept byte-stable;
* a new build link signed directly in DSSE by the current builder;
* two DSSE migration envelopes of the historical record (one embedding the
  full source record, one referencing the archive), independently signed by
  the migration role;
* an archive entry the reference migration resolves against;
* a deliberately unconfirmable migration whose archived source was altered,
  demonstrating the status that requires operator confirmation.
"""

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization
from securesystemslib.signer import CryptoSigner

from in_toto.models.link import Link
from in_toto.models.metadata import Metablock
from in_toto.migration import (
    FORMAT_DSSE,
    MigrationGateway,
    VerificationMode,
    content_id,
    dict_resolver,
    migrate_metablock,
    wrap_as_dsse,
)
from in_toto.migration.resolver import _safe_name

ROOT = Path(__file__).resolve().parent
KEYS_DIR = ROOT / "keys"
MATERIALS_DIR = ROOT / "materials"
ARCHIVE_DIR = ROOT / "archive"

BUILD_ARTIFACT = {
    "sha256": (
        "4e8a7ff1cb8464b768ef324f86cb7b4961fcacf1ff36e34b9dba3f8d4e4d4c8f"
    )
}
SOURCE_ARTIFACT = {
    "sha256": (
        "9c1b8f9c8b2a4f6d1e7a3b5c8d0f2a4e6c8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f"
    )
}


def write_signer(role):
    """Generates an Ed25519 signer and writes its PEM key pair."""
    private_key = Ed25519PrivateKey.generate()
    signer = CryptoSigner(private_key)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (KEYS_DIR / f"{role}_private.pem").write_bytes(private_pem)
    (KEYS_DIR / f"{role}_public.pem").write_bytes(public_pem)
    return signer


def public_dict(signer):
    """Returns the in-toto key dict representation of a signer's public key."""
    key = signer.public_key
    key_dict = key.to_dict()
    key_dict["keyid"] = key.keyid
    return key_dict


def build_historical_link():
    """Creates the legacy-generation Link payload."""
    return Link(
        name="build-release-1.0",
        command=["make", "release"],
        materials={"src/main.c": SOURCE_ARTIFACT},
        products={"dist/release-1.0.tar.gz": BUILD_ARTIFACT},
        byproducts={
            "stdout": "building release 1.0\n",
            "stderr": "",
            "return-value": 0,
        },
        environment={"workdir": "/opt/legacy-builder"},
    )


def main():
    for directory in (KEYS_DIR, MATERIALS_DIR, ARCHIVE_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    legacy_signer = write_signer("legacy-builder")
    build_signer = write_signer("build-platform")
    migration_signer = write_signer("migration-role")

    roles = {
        legacy_signer.public_key.keyid: "legacy-builder",
        build_signer.public_key.keyid: "build-platform",
        migration_signer.public_key.keyid: "migration-role",
    }
    (ROOT / "roles.json").write_text(
        json.dumps(roles, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # Generation 1: historical Metablock, original signature and content ID.
    metablock = Metablock(signed=build_historical_link())
    metablock.create_signature(legacy_signer)
    legacy_path = MATERIALS_DIR / "build-release-1.0.legacy.link"
    metablock.dump(legacy_path)
    legacy_id = content_id(metablock)

    # Archive the untouched record under its content identifier.
    archived = Metablock.load(legacy_path)
    (ARCHIVE_DIR / f"{_safe_name(legacy_id)}.json").write_text(
        json.dumps(archived.to_dict(), sort_keys=True, indent=2),
        encoding="utf-8",
    )

    # Generation 2: a brand-new attestation signed directly in DSSE.
    new_link = Link(
        name="build-release-2.0",
        command=["bazel", "build", "//release:tarball"],
        materials={"src/main.c": SOURCE_ARTIFACT},
        products={"dist/release-2.0.tar.gz": BUILD_ARTIFACT},
        byproducts={"stdout": "ok\n", "stderr": "", "return-value": 0},
        environment={"workdir": "/opt/build-platform"},
    )
    new_envelope = wrap_as_dsse(new_link, build_signer)
    new_envelope.dump(MATERIALS_DIR / "build-release-2.0.dsse.link")

    # Migration A: full Metablock preserved inside the DSSE statement.
    preserved_envelope, preserved_statement = migrate_metablock(
        archived,
        migration_signer,
        migrated_by="migration-role",
        note="batch migration of release 1.0 archive",
        preserve=True,
    )
    preserved_envelope.dump(
        MATERIALS_DIR / "build-release-1.0.migrated-preserved.link"
    )

    # Migration B: reference-only statement resolved via the archive.
    reference_envelope, _ = migrate_metablock(
        archived,
        migration_signer,
        migrated_by="migration-role",
        note="archive-backed reference migration",
        preserve=False,
    )
    reference_envelope.dump(
        MATERIALS_DIR / "build-release-1.0.migrated-reference.link"
    )

    # Migration C: the archived source diverged, so confirmation is required.
    altered = Metablock.load(legacy_path)
    altered.signed.environment = {"workdir": "/opt/rebuilt-host"}
    altered.signatures = list(archived.signatures)
    unconfirmable_envelope, _ = migrate_metablock(
        altered,
        migration_signer,
        migrated_by="migration-role",
        note="source archive altered after migration",
        preserve=False,
    )
    unconfirmable_envelope.dump(
        MATERIALS_DIR / "build-release-1.0.migrated-unconfirmed.link"
    )

    trust_store = {
        legacy_signer.public_key.keyid: public_dict(legacy_signer),
        build_signer.public_key.keyid: public_dict(build_signer),
        migration_signer.public_key.keyid: public_dict(migration_signer),
    }
    (ROOT / "trust-store.json").write_text(
        json.dumps(trust_store, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # Self-check the generated materials under DUAL mode so a broken fixture
    # fails generation instead of a later demo step.
    archive_index = {legacy_id: archived}
    gateway = MigrationGateway(
        VerificationMode.DUAL,
        trusted_keys=trust_store.values(),
        roles=roles,
        source_resolver=dict_resolver(archive_index),
    )
    expectations = {
        legacy_path.name: "verified",
        "build-release-2.0.dsse.link": "verified",
        "build-release-1.0.migrated-preserved.link": "verified",
        "build-release-1.0.migrated-reference.link": "verified",
        "build-release-1.0.migrated-unconfirmed.link": (
            "migration-unconfirmed"
        ),
    }
    for filename, expected in expectations.items():
        result = gateway.inspect_file(MATERIALS_DIR / filename)
        actual = result.status.value
        if actual != expected:
            raise RuntimeError(
                f"fixture self-check failed for {filename}: "
                f"expected {expected}, got {actual} ({result.reason})"
            )

    summary = {
        "legacy_content_id": legacy_id,
        "migration_payload_format": FORMAT_DSSE,
        "materials": sorted(p.name for p in MATERIALS_DIR.iterdir()),
    }
    (ROOT / "fixtures-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
