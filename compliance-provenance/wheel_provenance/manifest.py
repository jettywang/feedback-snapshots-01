"""Build the deployment provenance manifest and resolve overlapping claims.

The manifest is the deployer-owned metadata file written into
``<dist-info>/provenance/deployment-provenance.json``.  It is registered in the
regenerated ``RECORD`` like every other installed file, so its own bytes are
integrity-covered by the standard PEP 376 mechanism.
"""

from __future__ import annotations

import json
import os
import platform
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import installer

from .errors import AttributionConflict
from .model import (
    ORIGIN_DEPLOYER,
    ORIGIN_PUBLISHER,
    ORIGIN_TOOL,
    SCHEMA_MANIFEST,
    Claim,
    DeploymentMetadata,
    PublisherSnapshot,
)

BACKEND_NAME = "wheel-provenance-backend"
BACKEND_VERSION = "0.1.0"
PROVENANCE_MANIFEST_REL = "provenance/deployment-provenance.json"
INSTALLER_METADATA_FILE = "INSTALLER"
REQUESTED_METADATA_FILE = "REQUESTED"
DIRECT_URL_METADATA_NAME = "direct_url.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Overlap:
    """Two sides declared the same purpose; this records the rule applied."""

    purpose: str
    declarations: list[Claim]
    resolution: str
    rule: str
    artifact_authority: str | None
    deployment_authority: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "rule": self.rule,
            "resolution": self.resolution,
            "artifact_authority": self.artifact_authority,
            "deployment_authority": self.deployment_authority,
            "declarations": [claim.to_dict() for claim in self.declarations],
        }


def resolve_overlaps(
    publisher_claims: list[Claim], deployer_claim: Claim
) -> list[Overlap]:
    """Pair publisher and deployer declarations sharing a purpose.

    Rules (deterministic, fail-closed):

    * Different ``scope`` values (the normal case: artifact release approval vs
      deployment approval) are kept side by side.  Each claim is authoritative
      inside its own scope; the manifest states which scope each governs.
    * Same purpose *and* same scope with identical identifiers/references is
      recorded as corroboration.
    * Same purpose and same scope with incompatible identifiers raises
      :class:`AttributionConflict`; the caller must reconcile the approvals
      before the backend writes anything.
    """

    groups: dict[str, list[Claim]] = {}
    for claim in [*publisher_claims, deployer_claim]:
        groups.setdefault(claim.purpose, []).append(claim)

    overlaps: list[Overlap] = []
    for purpose, claims in groups.items():
        has_publisher = any(c.origin == ORIGIN_PUBLISHER for c in claims)
        has_deployer = any(c.origin == ORIGIN_DEPLOYER for c in claims)
        if not (has_publisher and has_deployer):
            continue

        publisher = next(c for c in claims if c.origin == ORIGIN_PUBLISHER)
        deployer = next(c for c in claims if c.origin == ORIGIN_DEPLOYER)

        if publisher.scope == deployer.scope:
            publisher_key = (publisher.identifier, publisher.reference)
            deployer_key = (deployer.identifier, deployer.reference)
            if publisher_key == deployer_key:
                rule = "same-scope-corroborated"
                resolution = (
                    f"Publisher and deployer both declare purpose {purpose!r} "
                    f"for scope {publisher.scope!r} with the same approval "
                    f"{publisher.identifier!r}; the two records corroborate "
                    "each other and are both retained."
                )
            else:
                raise AttributionConflict(
                    f"Conflicting {purpose!r} declarations for the same scope "
                    f"{publisher.scope!r}: publisher "
                    f"{publisher.identifier!r}/{publisher.reference!r} vs "
                    f"deployer {deployer.identifier!r}/{deployer.reference!r}. "
                    "Reconcile the approval provenance or change the scope of "
                    "the caller metadata before installing."
                )
        else:
            rule = "distinct-scope-coexistence"
            resolution = (
                f"Purpose {purpose!r} is declared twice with different scopes. "
                f"The publisher declaration {publisher.identifier!r} "
                f"({publisher.source_file}) is authoritative for scope "
                f"{publisher.scope!r}: it attests the wheel artifact and is "
                f"integrity-bound to the wheel RECORD hashes. The deployer "
                f"declaration {deployer.identifier!r} "
                f"({deployer.source_file}) is authoritative for scope "
                f"{deployer.scope!r}: it attests this installation event. "
                "Both approvals are required for compliance; neither record "
                "overwrites the other."
            )

        artifact_authority = (
            publisher.identifier if publisher.scope == "artifact" else None
        )
        deployment_authority = (
            deployer.identifier if deployer.scope != "artifact" else None
        )
        overlaps.append(
            Overlap(
                purpose=purpose,
                declarations=claims,
                resolution=resolution,
                rule=rule,
                artifact_authority=artifact_authority,
                deployment_authority=deployment_authority,
            )
        )

    return overlaps


def build_attribution_policy(
    snapshot: PublisherSnapshot,
    *,
    script_entries: list[dict[str, str]],
) -> list[dict[str, Any]]:
    """Return the per-file ownership map that the verifier joins to RECORD."""

    di = snapshot.dist_info_dir
    policy: list[dict[str, Any]] = []

    for path, record_hash, record_size in snapshot.record_rows:
        if path == f"{di}/RECORD":
            continue
        policy.append(
            {
                "path": path,
                "origin": ORIGIN_PUBLISHER,
                "writer": "publisher build backend; bytes archived in the wheel",
                "scope": "artifact",
                "wheel_record_hash": record_hash,
                "wheel_record_size": record_size,
            }
        )

    policy.extend(
        [
            {
                "path": f"{di}/{INSTALLER_METADATA_FILE}",
                "origin": ORIGIN_DEPLOYER,
                "writer": BACKEND_NAME,
                "scope": "deployment",
                "note": "PEP 376 installer identity written by the deployment backend",
            },
            {
                "path": f"{di}/{REQUESTED_METADATA_FILE}",
                "origin": ORIGIN_DEPLOYER,
                "writer": BACKEND_NAME,
                "scope": "deployment",
                "note": "empty marker that the caller explicitly requested install",
            },
            {
                "path": f"{di}/{DIRECT_URL_METADATA_NAME}",
                "origin": ORIGIN_DEPLOYER,
                "writer": BACKEND_NAME,
                "scope": "deployment",
                "note": "PEP 610 source URL of the received wheel",
            },
            {
                "path": f"{di}/{PROVENANCE_MANIFEST_REL}",
                "origin": ORIGIN_DEPLOYER,
                "writer": BACKEND_NAME,
                "scope": "deployment",
                "note": "this attribution and approval-provenance manifest",
            },
        ]
    )

    for entry in script_entries:
        policy.append(
            {
                "path": entry["path"],
                "origin": ORIGIN_TOOL,
                "writer": "installer.Script launcher generator from entry_points.txt",
                "scope": "deployment",
                "note": f"generated {entry['section']} wrapper",
            }
        )

    policy.append(
        {
            "path": f"{di}/RECORD",
            "origin": "record-self",
            "writer": BACKEND_NAME,
            "scope": "deployment",
            "note": "regenerated PEP 376 RECORD with fresh hashes for every installed file",
        }
    )
    return policy


def build_manifest(
    *,
    snapshot: PublisherSnapshot,
    deployment: DeploymentMetadata,
    overlaps: list[Overlap],
    target_prefix: Path,
    purelib: Path,
    wheel_path: Path,
    script_entries: list[dict[str, str]],
) -> dict[str, Any]:
    """Assemble the JSON-serializable provenance manifest."""

    deployer_claim = deployment.to_claim()
    return {
        "schema": SCHEMA_MANIFEST,
        "generated_at": utc_now_iso(),
        "backend": {
            "name": BACKEND_NAME,
            "version": BACKEND_VERSION,
            "library": "installer",
            "library_version": installer.__version__,
            "python": platform.python_version(),
        },
        "source_wheel": {
            "filename": snapshot.wheel_filename,
            "path": str(wheel_path),
            "sha256": snapshot.wheel_sha256,
            "size_bytes": snapshot.wheel_size,
        },
        "target": {
            "prefix": str(target_prefix),
            "purelib": str(purelib),
        },
        "publisher": {
            "distribution": snapshot.distribution,
            "version": snapshot.version,
            "dist_info_dir": snapshot.dist_info_dir,
            "metadata": snapshot.metadata_headers,
            "wheel": snapshot.wheel_headers,
            "record": [
                {"path": path, "hash": record_hash, "size": record_size}
                for path, record_hash, record_size in snapshot.record_rows
            ],
            "claims": [claim.to_dict() for claim in snapshot.claims],
        },
        "deployer": {
            "metadata_file": deployment.metadata_file,
            "declaration": deployment.to_dict(),
            "claim": deployer_claim.to_dict(),
        },
        "overlaps": [overlap.to_dict() for overlap in overlaps],
        "attribution": build_attribution_policy(
            snapshot, script_entries=script_entries
        ),
        "rules": {
            "namespace": (
                "Publisher-owned files (METADATA, WHEEL, the wheel RECORD and "
                "all wheel payload bytes) are propagated byte-for-byte and are "
                "never rewritten by the deployment seam. Caller metadata is "
                "written only as separate files under .dist-info and is "
                "registered in the regenerated RECORD with fresh sha256 hashes."
            ),
            "overlap_policy": (
                "Same-purpose declarations are never merged into one field. "
                "Different scopes coexist with explicit authority; identical "
                "same-scope claims corroborate; incompatible same-scope claims "
                "abort the install."
            ),
            "verification_command": (
                "python -m wheel_provenance.cli verify "
                "--target <target-prefix> --wheel <wheel> "
                "--caller-metadata <caller-json>"
            ),
        },
    }


def dumps_manifest(manifest: dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )


def script_record_prefix(scheme_dict: dict[str, str]) -> str:
    """Relative prefix used by RECORD rows for files in the scripts scheme."""

    return os.path.relpath(scheme_dict["scripts"], start=scheme_dict["purelib"]) + "/"
