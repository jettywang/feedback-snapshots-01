"""Runnable demonstration of key-purpose configuration migration.

Scenario
--------
The release system recently gained two additions per public key:

* a security *purpose* (what the key may be used for), which is versioned and
  carries its own approval trail;
* maintainer annotations (owner, contact, free-form note), which do not.

The script walks through loading two configurations that contain the *same*
public key, classifying a migration as either annotation-only or a real purpose
change, confirming each exactly once, and reloading the result from disk. It
also loads an old configuration that has only the legacy base key fields.

Run it with the project virtualenv::

    .venv/bin/python docs/demo_keymanage.py
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from securesystemslib.keymanage import (
    PERM_SIGN,
    ChangeKind,
    KeyPolicy,
    KeyRecord,
    KeyStore,
    PurposeApprovalError,
    PurposeRequest,
    build_migration_plan,
    confirm_migration,
    load_legacy_key,
)
from securesystemslib.keymanage._models import (
    PURPOSE_DECOMMISSIONED,
    PURPOSE_VERIFICATION_ONLY,
)
from securesystemslib.signer import CryptoSigner, SSlibKey


def heading(text: str) -> None:
    print(f"\n=== {text} ===")


def verifying_copy(record: KeyRecord, signer: CryptoSigner) -> KeyRecord:
    """Rebuild a record with the signer's keyid for signature verification.

    The policy is carried over unchanged; only the keyid label is aligned, since
    the underlying verify routine checks that label against the signature.
    Identity and authorization decisions still come from the key material and
    the purpose policy.
    """
    match = SSlibKey(
        signer.public_key.keyid,
        record.key.keytype,
        record.key.scheme,
        dict(record.key.keyval),
        dict(record.key.unrecognized_fields),
    )
    return KeyRecord(match, record.policy)


def main() -> None:
    # One real key pair; the signer produces signatures we can verify later.
    signer = CryptoSigner.generate_ed25519()
    public = signer.public_key
    payload = b"release-2026.12.03-manifest"
    signature = signer.sign(payload)

    heading("1. Two configurations containing the same public key")
    config_a = {  # legacy: only base fields
        "keytype": public.keytype,
        "scheme": public.scheme,
        "keyval": dict(public.keyval),
        "x-source": "legacy-release-tool",
    }
    # Same material but a different keyid label, to show identity is derived
    # from the material rather than the label.
    config_b_key = SSlibKey(
        "config-b-relabel",
        public.keytype,
        public.scheme,
        dict(public.keyval),
        {"x-source": "new-release-tool"},
    )
    config_b = KeyRecord(config_b_key, KeyPolicy())

    # The on-disk keyid label is arbitrary; use the signer's keyid for the
    # verification path while keeping the relabeled copy for identity checks.
    legacy_record = load_legacy_key(config_a, keyid=public.keyid)
    print("legacy record is_legacy:", legacy_record.is_legacy)
    print("both material-derived identities equal:",
          legacy_record.identity == config_b.identity)
    print("keyid labels differ but identity is the same:",
          legacy_record.key.keyid != config_b.key.keyid)

    heading("2. Cryptographic verification is independent of policy")
    legacy_record.verify_signature(signature, payload)
    print("same signature verifies against the actual key material")

    heading("3. Annotation-only migration (no approval, no purpose version)")
    annotation_plan = build_migration_plan(
        legacy_record, config_b, maintainer="release-ops",
        contact="release-ops@example.com", note="owner documented",
    )
    print("classified as:", annotation_plan.kind.value)
    assert annotation_plan.kind is ChangeKind.ANNOTATION_ONLY
    annotated = confirm_migration(annotation_plan)
    print("maintainer:", annotated.policy.maintainer,
          "| annotation_revision:", annotated.policy.annotation_revision,
          "| still legacy:", annotated.is_legacy)

    heading("4. Purpose change is refused without an approver")
    unapproved = build_migration_plan(
        annotated, config_b,
        purpose_request=PurposeRequest(
            PURPOSE_VERIFICATION_ONLY, rationale="retire signing key"
        ),
    )
    print("classified as:", unapproved.kind.value,
          "| requires_approval:", unapproved.requires_approval)
    try:
        confirm_migration(unapproved)
    except PurposeApprovalError as error:
        print("confirmation refused:", error)

    heading("5. Approved purpose change appends a versioned trail")
    approved = build_migration_plan(
        annotated, config_b,
        purpose_request=PurposeRequest(
            PURPOSE_VERIFICATION_ONLY,
            rationale="retire signing key",
            approver="alice",
            approval_ref="SEC-42",
        ),
    )
    restricted = confirm_migration(approved)
    version = restricted.policy.effective_version()
    print("purpose:", version.purpose, "| version:", version.version,
          "| approved_by:", version.approved_by, "| ref:", version.approval_ref)
    print("allows sign now:", restricted.allows(PERM_SIGN))
    # The signature still verifies; only the *authorization* decision changed.
    verifying_copy(restricted, signer).verify_signature(signature, payload)
    print("signature still verifies, but signing purpose is no longer granted")

    heading("6. A further purpose change keeps the full history")
    decommissioned = confirm_migration(
        build_migration_plan(
            restricted, config_b,
            purpose_request=PurposeRequest(
                PURPOSE_DECOMMISSIONED, approver="bob", rationale="key retired"
            ),
        )
    )
    for entry in decommissioned.policy.purpose_versions:
        print(f"  v{entry.version}: {entry.purpose} by {entry.approved_by} "
              f"(superseded_by={entry.superseded_by})")

    heading("7. Persist and reload from disk")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "key-store.json"
        store = KeyStore()
        store.upsert(decommissioned)
        store.save(path)
        print("wrote", path.name)
        print(json.dumps(json.loads(path.read_text()), indent=2)[:600], "...")

        reloaded_store = KeyStore.load(path)
        reloaded = reloaded_store.get(decommissioned.identity)
        print("reloaded purpose:", reloaded.purpose())
        print("reloaded allows sign:", reloaded.allows(PERM_SIGN))
        verifying_copy(reloaded, signer).verify_signature(signature, payload)
        print("reloaded key still verifies the original signature")
        print("preserved extension x-source:",
              reloaded.key.unrecognized_fields["x-source"])


if __name__ == "__main__":
    main()
