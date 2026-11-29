# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Runs the phased migration demo against the generated local materials.

The demo exercises the three required read paths and prints one
explainable line per material under every deployment mode:

1. historical read  - legacy Metablock verified through the old path;
2. new format verify - DSSE build and migration envelopes verified natively;
3. fallback read     - a DSSE-only deployment still reads history via the
   DUAL fallback policy, with the fallback explicitly marked.

Run ``python demo/migration/run_demo.py`` after ``generate_fixtures.py``.
"""

import json
from pathlib import Path

from in_toto.migration import (
    MigrationConfirmationRequired,
    MigrationGateway,
    VerificationMode,
    VerificationStatus,
    directory_resolver,
    load_material,
)

ROOT = Path(__file__).resolve().parent
MATERIALS = ROOT / "materials"
ARCHIVE = ROOT / "archive"

LEGACY = MATERIALS / "build-release-1.0.legacy.link"
NEW_DSSE = MATERIALS / "build-release-2.0.dsse.link"
PRESERVED = MATERIALS / "build-release-1.0.migrated-preserved.link"
REFERENCE = MATERIALS / "build-release-1.0.migrated-reference.link"
UNCONFIRMED = MATERIALS / "build-release-1.0.migrated-unconfirmed.link"


def load_setup():
    """Loads the trust store, role labels and an archive-backed resolver."""
    trust_store = json.loads((ROOT / "trust-store.json").read_text())
    roles = json.loads((ROOT / "roles.json").read_text())
    resolver = directory_resolver(ARCHIVE)
    return list(trust_store.values()), roles, resolver


def section(title):
    print(f"\n=== {title} ===")


def show(gateway, path):
    result = gateway.inspect_file(path)
    print(f"- {path.name}: {result.explain()}")
    return result


def main():
    trusted_keys, roles, resolver = load_setup()

    section("Material views: format, content ID and approval source")
    for path in (LEGACY, NEW_DSSE, PRESERVED, UNCONFIRMED):
        view = load_material(path, roles=roles)
        print(f"- {path.name}: {view.explain()}")

    for mode in VerificationMode:
        section(f"Deployment mode: {mode.value}")
        gateway = MigrationGateway(
            mode,
            trusted_keys=trusted_keys,
            roles=roles,
            source_resolver=resolver,
        )
        for path in (LEGACY, NEW_DSSE, PRESERVED, REFERENCE, UNCONFIRMED):
            show(gateway, path)

    section("Path 1: historical read of the Metablock (DUAL mode)")
    dual = MigrationGateway(
        VerificationMode.DUAL,
        trusted_keys=trusted_keys,
        roles=roles,
        source_resolver=resolver,
    )
    legacy_view = dual.read(LEGACY)
    print(
        "- read() returned payload",
        f"'{legacy_view.payload['name']}' with",
        f"{len(legacy_view.approvals)} legacy approval(s)",
    )

    section("Path 2: native DSSE verification (DSSE-only mode)")
    dsse_only = MigrationGateway(
        VerificationMode.DSSE_ONLY,
        trusted_keys=trusted_keys,
        roles=roles,
        source_resolver=resolver,
    )
    new_view = dsse_only.read(NEW_DSSE)
    print(
        "- read() returned payload",
        f"'{new_view.payload['name']}' approved by",
        new_view.approval_keyids,
    )
    reference_result = dsse_only.inspect_file(REFERENCE)
    print(
        f"- archive-backed migration is {reference_result.status.value}:",
        reference_result.reason,
    )

    section("Path 3: fallback read for history from a DSSE-only deployment")
    fallback_result = dsse_only.read_or_fallback(LEGACY)
    print(f"- {LEGACY.name}: {fallback_result.explain()}")
    print(
        "- fallback_used=",
        fallback_result.fallback_used,
        " primary_status=",
        fallback_result.primary_status.value,
        " final_status=",
        fallback_result.status.value,
    )

    section("The one status that requires confirmation")
    unconfirmed = dsse_only.inspect_file(UNCONFIRMED)
    print(f"- status: {unconfirmed.status.value}")
    print(f"- reason: {unconfirmed.reason}")
    print(
        "- requires_confirmation:",
        unconfirmed.requires_confirmation,
        "| accepted:",
        unconfirmed.accepted,
    )
    try:
        dsse_only.read(UNCONFIRMED)
    except MigrationConfirmationRequired as exc:
        record = dsse_only.confirm_migration(
            exc.result, operator="release-engineering@example.com"
        )
        print(
            "- strict read raised MigrationConfirmationRequired; operator",
            f"'{record.operator}' recorded a confirmation for",
            record.content_id,
        )

    section("Status summary across the migration set (DUAL mode)")
    for path in (LEGACY, NEW_DSSE, PRESERVED, REFERENCE, UNCONFIRMED):
        result = dual.inspect_file(path)
        print(
            f"- {path.name}: {result.status.value} "
            f"(accepted={result.accepted}, "
            f"requires_confirmation={result.requires_confirmation})"
        )

    # Guard against accidental regressions in the demo itself.
    assert dual.inspect_file(LEGACY).status is VerificationStatus.VERIFIED
    assert dsse_only.inspect_file(LEGACY).status is (
        VerificationStatus.FORMAT_NOT_ALLOWED
    )
    assert fallback_result.fallback_used
    assert unconfirmed.status is VerificationStatus.MIGRATION_UNCONFIRMED
    print("\nAll demo assertions passed.")


if __name__ == "__main__":
    main()
