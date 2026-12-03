# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Audit local target cache reuse across two cache naming layouts.

The audit deliberately separates two questions that a cache migration must not
confuse:

* Which local files are *candidates* for a target (a path naming question).
* Which candidate actually matches the *current* ``TargetFile`` metadata
  (a content question).

The legacy layout keeps the target path as directories below the cache root
(``stable/pkg.bin`` becomes ``<legacy>/stable/pkg.bin``). The current layout
URL-encodes the whole path into one filename below the configured target
directory (``stable/pkg.bin`` becomes ``<target>/stable%2Fpkg.bin``).

All repository access in this module goes through ``OfflineFetcher``. It
serves metadata and target bytes from memory and never opens a socket.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING
from urllib import parse

# This demo intentionally has no optional pyca/cryptography dependency. In a
# real deployment, use CryptoSigner or another Signer implementation.
# noqa: PLC2701 - vendored fallback is only used to keep the audit offline.
from securesystemslib._vendor.ed25519 import ed25519
from securesystemslib.signer import Signature, Signer, SSlibKey

from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Role,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

if TYPE_CHECKING:
    from collections.abc import Iterator

METADATA_BASE_URL = "https://offline.invalid/metadata/"
TARGETS_BASE_URL = "https://offline.invalid/targets/"


class Decision(Enum):
    """Decision for an entry declared in the current targets metadata."""

    REUSABLE = "reusable"
    DOWNLOAD_REQUIRED = "download_required"


class CandidateState(Enum):
    """State of one candidate path for a declared target."""

    HIT = "hit"
    STALE = "stale"
    MISSING = "missing"


@dataclass(frozen=True)
class TargetAudit:
    """Audit result for one target path declared in current metadata."""

    target_path: str
    metadata: str
    legacy_candidate: str
    legacy_state: CandidateState
    current_candidate: str
    current_state: CandidateState
    decision: Decision
    reused_from: str | None
    migrated_to: str | None
    downloaded_to: str | None
    after_hit: str | None
    note: str


@dataclass(frozen=True)
class UndeterminedAudit:
    """A cache entry that cannot be attributed to current target metadata."""

    path: str
    layout: str
    reason: str
    action: str


@dataclass(frozen=True)
class AuditReport:
    """Complete audit report."""

    targets: list[TargetAudit]
    undetermined: list[UndeterminedAudit]


class OfflineFetcher(FetcherInterface):
    """Fetcher that serves a small repository from memory only."""

    def __init__(
        self,
        metadata: dict[str, bytes],
        targets: dict[str, bytes],
    ) -> None:
        """Store the in-memory repository and initialize request logs."""
        self.metadata = metadata
        self.targets = targets
        self.metadata_requests: list[str] = []
        self.target_requests: list[str] = []

    def _fetch(self, url: str) -> Iterator[bytes]:
        """Serve metadata and targets from memory, never from a socket."""
        path = parse.urlparse(url).path
        if path.startswith("/metadata/"):
            name = path[len("/metadata/") :]
            self.metadata_requests.append(name)
            if name in self.metadata:
                yield self.metadata[name]
                return
            raise DownloadHTTPError(f"No metadata {name}", 404)

        if path.startswith("/targets/"):
            encoded_path = path[len("/targets/") :]
            self.target_requests.append(encoded_path)
            target_path = parse.unquote(encoded_path)
            if target_path in self.targets:
                yield self.targets[target_path]
                return

            # Consistent snapshots request ``HASH.FILENAME``: strip the prefix
            # only when it is actually the digest of the served bytes.
            parent, _, filename = target_path.rpartition("/")
            prefix, sep, name = filename.partition(".")
            candidate = f"{parent}/{name}" if parent else name
            if sep and candidate in self.targets:
                digest = hashlib.sha256(self.targets[candidate]).hexdigest()
                if prefix == digest:
                    yield self.targets[candidate]
                    return

            raise DownloadHTTPError(f"No target {target_path}", 404)

        raise DownloadHTTPError(f"Unknown path {path}", 404)


class _PureEd25519Signer(Signer):
    """Signer that keeps the audit runnable without pyca/cryptography."""

    def __init__(self, seed: bytes | None = None) -> None:
        """Create a signer and its public key from an optional seed."""
        self._seed = seed or os.urandom(32)
        public = ed25519.publickey_unsafe(self._seed)
        keyid = hashlib.sha256(public).hexdigest()
        self._public_key = SSlibKey(
            keyid,
            "ed25519",
            "ed25519",
            {"public": public.hex()},
        )

    @property
    def public_key(self) -> SSlibKey:
        """Return the public key derived from the demo seed."""
        return self._public_key

    def sign(self, payload: bytes) -> Signature:
        """Sign a payload with the demo seed."""
        signature = ed25519.signature_unsafe(
            payload,
            self._seed,
            bytes.fromhex(self._public_key.keyval["public"]),
        )
        return Signature(self._public_key.keyid, signature.hex())

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: SSlibKey,
        secrets_handler: object | None = None,
    ) -> _PureEd25519Signer:
        """Unsupported in this demo: no private key URI handling."""
        raise NotImplementedError("demo signer has no private key URI support")


def _expiry() -> datetime:
    """Return a safe expiry timestamp for generated metadata."""
    return datetime.now(UTC).replace(microsecond=0) + timedelta(days=30)


def build_repository(
    targets: dict[str, bytes],
    consistent_snapshot: bool = False,
) -> dict[str, bytes]:
    """Build signed top-level metadata for ``targets``.

    Returns:
        Mapping of metadata filenames (``root.json``, ``timestamp.json``,
        ``snapshot.json``, ``targets.json``) to signed bytes.
    """
    roles = ["root", "snapshot", "targets", "timestamp"]
    signers = {role: _PureEd25519Signer() for role in roles}
    expires = _expiry()

    root = Metadata(
        Root(
            version=1,
            expires=expires,
            consistent_snapshot=consistent_snapshot,
        )
    )
    for role, signer in signers.items():
        root.signed.add_key(signer.public_key, role)
        root.signed.roles[role] = Role([signer.public_key.keyid], 1)
    root.sign(signers["root"])

    targets_md = Metadata(Targets(version=1, expires=expires))
    for path, data in targets.items():
        targets_md.signed.targets[path] = TargetFile.from_data(
            path, data, ["sha256"]
        )
    targets_md.sign(signers["targets"])

    snapshot = Metadata(
        Snapshot(
            version=1,
            expires=expires,
            meta={"targets.json": MetaFile(1)},
        )
    )
    snapshot.sign(signers["snapshot"])

    timestamp = Metadata(
        Timestamp(
            version=1,
            expires=expires,
            snapshot_meta=MetaFile(1),
        )
    )
    timestamp.sign(signers["timestamp"])

    metadata = {
        "root.json": root.to_bytes(),
        "timestamp.json": timestamp.to_bytes(),
        "snapshot.json": snapshot.to_bytes(),
        "targets.json": targets_md.to_bytes(),
    }
    if consistent_snapshot:
        # Metadata files are version-prefixed except for timestamp (and the
        # non-versioned root.json alias).
        metadata["1.root.json"] = metadata["root.json"]
        metadata["1.snapshot.json"] = metadata["snapshot.json"]
        metadata["1.targets.json"] = metadata["targets.json"]

    return metadata


def legacy_target_path(cache_dir: str, target_path: str) -> str:
    """Return the legacy path-preserving cache location for a target."""
    return os.path.join(cache_dir, *target_path.split("/"))


def current_target_path(cache_dir: str, target_path: str) -> str:
    """Return the current URL-encoded cache location for a target."""
    return os.path.join(cache_dir, parse.quote(target_path, ""))


def write_target(cache_dir: str, target_path: str, data: bytes) -> None:
    """Write target bytes in the legacy path-preserving layout."""
    path = legacy_target_path(cache_dir, target_path)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def write_current_target(cache_dir: str, target_path: str, data: bytes) -> None:
    """Write target bytes in the current flat URL-encoded layout."""
    path = current_target_path(cache_dir, target_path)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def _candidate_state(present: bool, hit: bool) -> CandidateState:
    """Classify a local candidate as hit, stale, or missing."""
    if hit:
        return CandidateState.HIT
    if present:
        return CandidateState.STALE
    return CandidateState.MISSING


def _metadata_summary(info: TargetFile) -> str:
    """Return a short length/hash summary for a target's metadata."""
    sha256 = info.hashes.get("sha256", "")
    digest = f"{sha256[:12]}..." if sha256 else "sha256 unavailable"
    return f"len={info.length}, sha256={digest}"


def _walk_targets(
    cache_dir: str, layout: str, skip: set[str]
) -> Iterator[tuple[str, str]]:
    """Yield ``(target_path, local_path)`` for files in a cache directory."""
    if not os.path.isdir(cache_dir):
        return
    for root, _, files in os.walk(cache_dir):
        for filename in sorted(files):
            local_path = os.path.join(root, filename)
            if local_path in skip:
                continue
            relative = os.path.relpath(local_path, cache_dir)
            if layout == "current":
                target_path = parse.unquote(relative.replace(os.sep, "/"))
            else:
                target_path = relative.replace(os.sep, "/")
            yield target_path, local_path


def audit_target_cache(
    updater: Updater,
    target_paths: list[str],
    legacy_dir: str,
    current_dir: str,
) -> AuditReport:
    """Audit and migrate candidates for ``target_paths``.

    For every declared target this performs the real ``Updater`` calls:

    1. ``find_cached_target`` against the legacy path and current path.
    2. If a legacy candidate matches current metadata, copy it to the current
       generated path and re-check with ``find_cached_target``.
    3. If no candidate matches, call ``download_target`` and re-check.

    Cache entries that cannot be attributed to metadata are reported as
    undetermined and are never copied or downloaded.
    """
    if updater.target_dir is None:
        raise ValueError("audit requires an Updater with target_dir set")

    audits: list[TargetAudit] = []

    for target_path in target_paths:
        info = updater.get_targetinfo(target_path)
        if info is None:
            raise ValueError(f"Target {target_path} is not in metadata")

        legacy_candidate = legacy_target_path(legacy_dir, target_path)
        current_candidate = current_target_path(current_dir, target_path)
        legacy_present = os.path.isfile(legacy_candidate)
        current_present = os.path.isfile(current_candidate)

        legacy_hit_path = updater.find_cached_target(info, legacy_candidate)
        current_hit_path = updater.find_cached_target(info, current_candidate)
        legacy_state = _candidate_state(
            legacy_present, legacy_hit_path is not None
        )
        current_state = _candidate_state(
            current_present, current_hit_path is not None
        )

        reused_from: str | None = None
        migrated_to: str | None = None
        downloaded_to: str | None = None
        note = ""

        if current_hit_path is not None:
            decision = Decision.REUSABLE
            reused_from = "current layout"
            if legacy_hit_path is not None:
                note = "both layouts matched; current layout kept"
            else:
                note = "current layout already valid"
        elif legacy_hit_path is not None:
            # The bytes are verified against current metadata before copying,
            # so this is not an inference from the legacy filename.
            Path(current_candidate).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(legacy_candidate, current_candidate)
            new_hit = updater.find_cached_target(info)
            if new_hit is None:
                decision = Decision.DOWNLOAD_REQUIRED
                note = (
                    "legacy candidate matched but migration copy failed"
                    " verification"
                )
                downloaded_to = updater.download_target(info)
            else:
                decision = Decision.REUSABLE
                reused_from = "legacy layout"
                migrated_to = new_hit
                note = "verified legacy content copied to current layout"
        else:
            decision = Decision.DOWNLOAD_REQUIRED
            stale = (
                legacy_state is CandidateState.STALE
                or current_state is CandidateState.STALE
            )
            if stale:
                note = "stale local content does not match current metadata"
            else:
                note = "no matching local candidate"
            downloaded_to = updater.download_target(info)

        after_hit = updater.find_cached_target(info)
        if after_hit is None:
            raise AssertionError(
                f"Target {target_path} is not cached after audit"
            )

        audits.append(
            TargetAudit(
                target_path=target_path,
                metadata=_metadata_summary(info),
                legacy_candidate=legacy_candidate,
                legacy_state=legacy_state,
                current_candidate=current_candidate,
                current_state=current_state,
                decision=decision,
                reused_from=reused_from,
                migrated_to=migrated_to,
                downloaded_to=downloaded_to,
                after_hit=after_hit,
                note=note,
            )
        )

    declared = set(target_paths)
    audited_paths = {
        audit.legacy_candidate
        for audit in audits
    } | {
        audit.current_candidate
        for audit in audits
    }
    undetermined: list[UndeterminedAudit] = []
    for layout, cache_dir in (("legacy", legacy_dir), ("current", current_dir)):
        for target_path, local_path in _walk_targets(
            cache_dir, layout, audited_paths
        ):
            if target_path in declared:
                continue
            info = updater.get_targetinfo(target_path)
            if info is not None:
                # Declared but outside this audit scope: report the cache
                # entry without judging whether it is current.
                if updater.find_cached_target(info, local_path):
                    reason = (
                        "declared target outside this audit scope;"
                        " content matched"
                    )
                    action = "left in place; not counted as reusable"
                else:
                    reason = (
                        "declared target outside this audit scope;"
                        " content did not match"
                    )
                    action = "left in place; not downloaded by this audit"
            else:
                reason = "current targets metadata does not declare this path"
                action = "left in place; not reused"
            undetermined.append(
                UndeterminedAudit(
                    path=local_path,
                    layout=layout,
                    reason=reason,
                    action=action,
                )
            )

    return AuditReport(targets=audits, undetermined=undetermined)


@dataclass(frozen=True)
class DemoScenario:
    """Paths and state for the offline demo repository."""

    base_dir: str
    metadata_dir: str
    legacy_dir: str
    current_dir: str
    updater: Updater
    fetcher: OfflineFetcher
    target_paths: list[str]


def build_demo_scenario(
    base_dir: str, consistent_snapshot: bool = False
) -> DemoScenario:
    """Create both cache layouts and a refreshed offline Updater.

    Args:
        base_dir: Directory in which metadata and both target caches live.
        consistent_snapshot: Serve version-prefixed metadata and (when the
            download config enables it) hash-prefixed target URLs.
    """
    metadata_dir = os.path.join(base_dir, "metadata")
    legacy_dir = os.path.join(base_dir, "legacy-cache")
    current_dir = os.path.join(base_dir, "current-cache")
    for directory in (metadata_dir, legacy_dir, current_dir):
        os.mkdir(directory)

    target_data = {
        "stable/pkg.bin": b"stable-v1",
        "current-only/pkg.bin": b"current-only-v1",
        "updated/pkg.bin": b"updated-v2",
        "new/pkg.bin": b"new-v1",
    }
    metadata = build_repository(
        target_data, consistent_snapshot=consistent_snapshot
    )

    # Legacy cache from the old cache directory: path-preserving names.
    write_target(legacy_dir, "stable/pkg.bin", b"stable-v1")
    write_target(legacy_dir, "updated/pkg.bin", b"updated-v1")
    write_target(legacy_dir, "obsolete/pkg.bin", b"obsolete-v1")

    # Some content already arrived in the new flat layout.
    write_current_target(
        current_dir, "current-only/pkg.bin", b"current-only-v1"
    )
    # A stale file left at the new generated path must still be rejected.
    write_current_target(current_dir, "updated/pkg.bin", b"updated-v1")

    fetcher = OfflineFetcher(metadata, target_data)
    updater = Updater(
        metadata_dir,
        METADATA_BASE_URL,
        current_dir,
        TARGETS_BASE_URL,
        fetcher,
        bootstrap=metadata["root.json"],
    )
    updater.refresh()

    return DemoScenario(
        base_dir=base_dir,
        metadata_dir=metadata_dir,
        legacy_dir=legacy_dir,
        current_dir=current_dir,
        updater=updater,
        fetcher=fetcher,
        target_paths=list(target_data),
    )


def _state_text(state: CandidateState) -> str:
    """Return the enum value used in the report tables."""
    return state.value


def render_markdown(report: AuditReport, scenario: DemoScenario) -> str:
    """Render the audit as a compact markdown report."""
    reusable = [t for t in report.targets if t.decision is Decision.REUSABLE]
    downloads = [
        t for t in report.targets if t.decision is Decision.DOWNLOAD_REQUIRED
    ]

    lines = [
        "# Target cache migration audit",
        "",
        f"- Legacy cache: `{scenario.legacy_dir}`",
        f"- Current cache: `{scenario.current_dir}`",
        f"- Metadata cache: `{scenario.metadata_dir}`",
        "",
        "## Reusable entries",
        "",
        "| target | current metadata | before: legacy path | "
        "before: current path | reused from | after: current path | note |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for audit in reusable:
        lines.append(
            "| {target} | {metadata} | {legacy} | {current} | {source} | "
            "{after} | {note} |".format(
                target=audit.target_path,
                metadata=audit.metadata,
                legacy=_state_text(audit.legacy_state),
                current=_state_text(audit.current_state),
                source=audit.reused_from,
                after=_state_text(CandidateState.HIT),
                note=audit.note,
            )
        )

    lines.extend(
        [
            "",
            "## Entries that need a new download",
            "",
            "| target | current metadata | before: legacy path | "
            "before: current path | reason | action | after: current path |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for audit in downloads:
        lines.append(
            "| {target} | {metadata} | {legacy} | {current} | {note} | "
            "downloaded to current layout | {after} |".format(
                target=audit.target_path,
                metadata=audit.metadata,
                legacy=_state_text(audit.legacy_state),
                current=_state_text(audit.current_state),
                note=audit.note,
                after=_state_text(CandidateState.HIT),
            )
        )

    lines.extend(
        [
            "",
            "## Undetermined cache state at deployment",
            "",
            "| cache entry | layout | reason | action |",
            "| --- | --- | --- | --- |",
        ]
    )
    for audit in report.undetermined:
        lines.append(
            f"| `{audit.path}` | {audit.layout} | {audit.reason} | "
            f"{audit.action} |"
        )

    before_legacy_hits = sum(
        1 for t in report.targets if t.legacy_state is CandidateState.HIT
    )
    before_current_hits = sum(
        1 for t in report.targets if t.current_state is CandidateState.HIT
    )
    lines.extend(
        [
            "",
            "## Migration before/after",
            "",
            f"- Before: legacy layout hits {before_legacy_hits}/"
            f"{len(report.targets)}; current layout hits "
            f"{before_current_hits}/{len(report.targets)}.",
            f"- After: current layout hits {len(report.targets)}/"
            f"{len(report.targets)}; {len(report.undetermined)} entries "
            "remain undetermined (left in place).",
        ]
    )
    return "\n".join(lines)
