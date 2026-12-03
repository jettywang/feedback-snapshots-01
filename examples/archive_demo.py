#!/usr/bin/env python3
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

"""
Offline demonstration of the long-term bundle archive API.

It uses two small, self-contained Sigstore bundles shipped with the test
suite (one bundle v0.3 and one bundle v0.1) to show, with no network access:

1. splitting a bundle into separately retained certificate, signature and
   log-evidence parts, and verifying the split;
2. correctly regrouping the parts back into a bundle that re-verifies,
   including an equivalent re-encoding of the log evidence;
3. a mature archive whose log evidence has been purged: the certificate and
   signature remain inspectable but the bundle cannot be rebuilt or
   re-verified;
4. a cross-version attribution mismatch where evidence from the other bundle
   version is dropped into an archive and rejected.

Each regroup writes a JSON audit record capturing the information that was
actually used.

Run it from the repository root:

    python examples/archive_demo.py
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sigstore.archive import (
    Archive,
    AttributionMismatch,
    MissingEvidenceError,
    SplitVerificationError,
)
from sigstore.models import Bundle

REPO_ROOT = Path(__file__).resolve().parent.parent
ASSETS = REPO_ROOT / "test" / "assets"

# Two small offline bundles in different bundle format versions.
BUNDLES = {
    "v0.3": ASSETS / "bundle_v3.txt.sigstore",
    "v0.1": ASSETS / "bundle.txt.sigstore",
}


def _heading(text: str) -> None:
    print(f"\n{'=' * 72}\n{text}\n{'=' * 72}")


def _show_manifest(manifest) -> None:
    print(f"archive id         : {manifest.archive_id}")
    print(f"bundle media type  : {manifest.bundle_media_type}")
    print(f"artifact identity  : {manifest.artifact_digest_algorithm}:"
          f"{manifest.artifact_digest[:16]}...")
    print("parts:")
    for part_type, record in manifest.parts.items():
        ident = record.identity
        print(
            f"  - {part_type.value:<12} {record.filename:<20} "
            f"digest={ident.digest[:12]}..."
        )


def main() -> None:
    workdir = tempfile.mkdtemp(prefix="sigstore-archive-demo-", dir=REPO_ROOT)
    work = Path(workdir)
    print(f"Working under: {work}")

    archives: dict[str, Archive] = {}
    bundles: dict[str, Bundle] = {}

    # ------------------------------------------------------------------ #
    # 1. Split both offline bundles and verify the splits.
    # ------------------------------------------------------------------ #
    _heading("1. Split into certificate / signature / log evidence")
    for label, asset in BUNDLES.items():
        bundle = Bundle.from_json(asset.read_bytes())
        bundles[label] = bundle
        archive = Archive(work / label)
        manifest = archive.split(bundle)
        archives[label] = archive
        _show_manifest(manifest)
        archive.verify_split()
        print(f"  -> split verified for {label}")

    # ------------------------------------------------------------------ #
    # 2. Correct regroup, including an equivalent re-encoding.
    # ------------------------------------------------------------------ #
    _heading("2. Correct regroup (with an equivalent re-encoding)")
    target = archives["v0.3"]
    evidence = work / "v0.3" / "log-evidence.json"
    original = evidence.read_bytes()
    # Re-serialize the log evidence with indentation: different raw bytes but
    # an equivalent (canonically identical) JSON document.
    evidence.write_text(json.dumps(json.loads(original), indent=4))
    print("re-encoded log-evidence.json (raw bytes changed, content equivalent)")

    target.verify_split()
    result = target.regroup()
    rebuilt = result.bundle
    print("regroup statuses:")
    for part_type, status in result.audit.statuses.items():
        print(f"  - {part_type.value:<12} {status.value}")
    print(f"rebuilt bundle media type: {rebuilt._inner.media_type}")
    original = bundles["v0.3"]
    print(f"signature identical      : {rebuilt.signature == original.signature}")
    print(f"log entry identical      : {rebuilt.log_entry == original.log_entry}")
    audit_path = result.write_audit(work / "v0.3")
    print(f"audit record written to  : {audit_path.name}")

    # ------------------------------------------------------------------ #
    # 3. Mature archive missing its log evidence.
    # ------------------------------------------------------------------ #
    _heading("3. Mature archive with purged log evidence")
    mature = Archive(work / "mature-missing-evidence")
    mature.split(bundles["v0.1"])
    (work / "mature-missing-evidence" / "log-evidence.json").unlink()

    try:
        mature.verify_split()
    except SplitVerificationError as exc:
        print(f"verify_split: {exc}")

    try:
        mature.regroup()
    except MissingEvidenceError as exc:
        print(f"regroup: {type(exc).__name__}: {exc}")

    audit = json.loads(
        (work / "mature-missing-evidence" / "regroup-audit.json").read_text()
    )
    print("audit trail:")
    print(f"  re_verified            : {audit['re_verified']}")
    print(f"  certificate status     : {audit['statuses']['certificate']}")
    print(f"  signature status       : {audit['statuses']['signature']}")
    print(f"  log_evidence status    : {audit['statuses']['log_evidence']}")
    print("  -> certificate and signature remain available for investigation,")
    print("     but the signature cannot be re-verified without log evidence.")

    # ------------------------------------------------------------------ #
    # 4. Cross-version attribution mismatch.
    # ------------------------------------------------------------------ #
    _heading("4. Cross-version attribution mismatch")
    mismatched = Archive(work / "cross-version-mismatch")
    mismatched.split(bundles["v0.3"])
    foreign = (work / "v0.1" / "log-evidence.json").read_bytes()
    (work / "cross-version-mismatch" / "log-evidence.json").write_bytes(foreign)
    print("placed the v0.1 bundle's log evidence inside the v0.3 archive")

    try:
        mismatched.verify_split()
    except SplitVerificationError as exc:
        print(f"verify_split: {exc}")

    try:
        mismatched.regroup()
    except AttributionMismatch as exc:
        print(f"regroup: {type(exc).__name__}: {exc}")

    audit = json.loads(
        (work / "cross-version-mismatch" / "regroup-audit.json").read_text()
    )
    print("audit trail:")
    print(f"  re_verified            : {audit['re_verified']}")
    print(f"  log_evidence status    : {audit['statuses']['log_evidence']}")
    for note in audit["notes"]:
        print(f"  note                   : {note}")

    _heading("Done")
    print(f"Inspect the archive directories and audit records under: {work}")


if __name__ == "__main__":
    main()
