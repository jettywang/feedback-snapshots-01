"""TUF target retirement workflow on a local, file-based repository.

This module demonstrates how an on-duty repository operator retires a group
of old download items while keeping other, still valid targets available.

The distinguishing artifact is an explicit, signed *retirement record*
(``retirements/retired-targets.json``).  It is itself registered as a TUF
target, so callers can tell apart content whose distribution was stopped on
purpose from content that simply fails to resolve.

The repository uses two delegated targets roles (``legacy`` and ``current``)
on top of the four top-level roles.  Publishing a new generation follows a
strict order and a two phase commit:

  1. targets/delegated roles (the visible content, incl. retirement record)
  2. snapshot (binds every targets metadata version together)
  3. timestamp (the freshness gate; only published after preflight passes)

A release can be interrupted between phase 1 and phase 3: in that case no new
timestamp is produced, clients keep observing the previous generation, and the
staged content plus every older generation remain available offline for review.

The script is self-contained and only uses the public python-tuf Metadata API
and the ``ngclient`` Updater with a local-disk fetcher, so it needs no network.
"""

from __future__ import annotations

import copy
import json
import logging
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import (
    SPECIFICATION_VERSION,
    DelegatedRole,
    Delegations,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient.fetcher import FetcherInterface

SPEC_VERSION = ".".join(SPECIFICATION_VERSION)
PRETTY = JSONSerializer(compact=False)

# The two delegated target roles and the path patterns they are responsible
# for.  Each role owns one download item in the exercise.
ROLE_LEGACY = "legacy"
ROLE_CURRENT = "current"
DELEGATED_ROLES = (ROLE_LEGACY, ROLE_CURRENT)

LEGACY_TARGET = "downloads/legacy-app-1.0.bin"
CURRENT_TARGET = "downloads/current-app-2.0.bin"
RETIREMENT_LOG_PATH = "retirements/retired-targets.json"

# Human readable generation labels used by the exercise and the archive.
GENERATION_INITIAL = "gen1-initial"
GENERATION_INTERRUPTED = "gen2-interrupted"
GENERATION_PUBLISHED = "gen3-retired"

logger = logging.getLogger("retirement_repo")


def _in(days: int) -> datetime:
    """Return a tz-aware expiry timestamp ``days`` in the future."""
    return datetime.now(UTC).replace(microsecond=0) + timedelta(days=days)


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


class LocalFetcher(FetcherInterface):
    """Read "URLs" straight from a local repository directory.

    The Updater is transport agnostic.  This fetcher maps the metadata and
    target base URLs to directories on disk and raises the same 404 error a
    HTTP mirror would, so the standard client workflow runs unchanged.
    """

    def __init__(self, metadata_dir: Path, targets_dir: Path) -> None:
        self._metadata_dir = metadata_dir
        self._targets_dir = targets_dir

    def _fetch(self, url: str) -> Iterator[bytes]:
        marker = "/metadata/"
        if marker in url:
            base = self._metadata_dir
            relative = url.split(marker, 1)[1]
        else:
            base = self._targets_dir
            relative = url.rsplit("/targets/", 1)[-1]

        candidate = base / relative
        if not candidate.is_file():
            raise DownloadHTTPError(f"Not found: {url}", 404)
        yield candidate.read_bytes()


class PreflightError(RuntimeError):
    """Raised when the pre-timestamp role status check fails."""


class LocalTufRepository:
    """Minimal on-disk TUF repository with two delegated target roles."""

    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.metadata_dir = self.dir / "repository" / "metadata"
        self.targets_dir = self.dir / "repository" / "targets"
        self.archive_dir = self.dir / "archive"
        # Offline vault: bytes of every target that has ever been retired,
        # keyed by target path.  They leave the live mirror but are preserved
        # here so an old download record can always be re-verified offline.
        self.vault_dir = self.dir / "retired-vault"
        self.signers: dict[str, CryptoSigner] = {}
        # Latest in-memory copy of every role's metadata, keyed by role name.
        self._roles: dict[str, Metadata] = {}

    # -- persistence helpers ------------------------------------------------

    def _role_path(self, role: str, version: int | None = None) -> Path:
        if role == Timestamp.type:
            return self.metadata_dir / "timestamp.json"
        prefix = f"{version}." if version is not None else ""
        return self.metadata_dir / f"{prefix}{role}.json"

    def store_role(self, role: str, md: Metadata) -> Path:
        """Sign (or re-sign) and persist one role metadata file.

        Versioned files (``N.role.json``) keep every generation for offline
        review; the non-versioned ``role.json`` copy always reflects the
        currently published state so a local client can bootstrap from it.
        """
        md.signatures.clear()
        md.sign(self.signers[role], append=True)

        version = md.signed.version
        path = self._role_path(role, version)
        path.parent.mkdir(parents=True, exist_ok=True)
        md.to_file(str(path), serializer=PRETTY)

        if role != Timestamp.type:
            md.to_file(str(self._role_path(role)), serializer=PRETTY)
        self._roles[role] = md
        return path

    def discard_staged(self, role: str, staged_version: int) -> None:
        """Remove a staged, never-timestamped role version from live storage."""
        staged = self._role_path(role, staged_version)
        if staged.exists():
            staged.unlink()

    def load_role(self, role: str, version: int | None = None) -> Metadata:
        path = self._role_path(role, version)
        return Metadata.from_file(str(path))

    # -- initial repository build ------------------------------------------

    def build_initial(self) -> None:
        """Create generation 1: root, delegations and two download items."""
        self.metadata_dir.mkdir(parents=True, exist_ok=True)
        self.targets_dir.mkdir(parents=True, exist_ok=True)

        for name in [
            Root.type,
            Timestamp.type,
            Snapshot.type,
            Targets.type,
            *DELEGATED_ROLES,
        ]:
            self.signers[name] = CryptoSigner.generate_ed25519()

        root = Metadata(Root(expires=_in(365)))
        root.signed.consistent_snapshot = True
        for name in [Root.type, Timestamp.type, Snapshot.type, Targets.type]:
            root.signed.add_key(self.signers[name].public_key, name)

        # Top-level targets delegates to the two target roles.
        targets_md = Metadata(Targets(expires=_in(90)))
        delegations = Delegations(keys={}, roles={})
        for role, paths in [
            (ROLE_LEGACY, ["downloads/legacy-*"]),
            (ROLE_CURRENT, ["downloads/current-*"]),
        ]:
            key = self.signers[role].public_key
            delegations.roles[role] = DelegatedRole(
                name=role,
                keyids=[key.keyid],
                threshold=1,
                terminating=True,
                paths=paths,
            )
            delegations.keys[key.keyid] = key
        targets_md.signed.delegations = delegations

        legacy_md = Metadata(Targets(expires=_in(30)))
        current_md = Metadata(Targets(expires=_in(30)))
        self._add_file_target(legacy_md, LEGACY_TARGET, b"legacy payload v1\n")
        self._add_file_target(
            current_md, CURRENT_TARGET, b"current payload v2\n"
        )

        snapshot_md = Metadata(Snapshot(expires=_in(7)))
        timestamp_md = Metadata(Timestamp(expires=_in(1)))

        self._roles = {
            Root.type: root,
            Timestamp.type: timestamp_md,
            Snapshot.type: snapshot_md,
            Targets.type: targets_md,
            ROLE_LEGACY: legacy_md,
            ROLE_CURRENT: current_md,
        }
        self._rebuild_snapshot_and_timestamp()
        for role in [
            Root.type,
            Targets.type,
            ROLE_LEGACY,
            ROLE_CURRENT,
            Snapshot.type,
            Timestamp.type,
        ]:
            self.store_role(role, self._roles[role])

    def _add_file_target(
        self, md: Metadata[Targets], target_path: str, data: bytes
    ) -> None:
        local = self.targets_dir / target_path
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(data)
        md.signed.targets[target_path] = TargetFile.from_data(
            target_path, data
        )

    # -- release machinery --------------------------------------------------

    def edit_role(self, role: str) -> Metadata:
        """Return a mutable copy of a role ready for a new version."""
        md = copy.deepcopy(self._roles[role])
        md.signed.version += 1
        md.signed.expires = _in(30 if role != Timestamp.type else 1)
        return md

    def preflight(self) -> dict[str, dict]:
        """Inspect every relevant role before a new timestamp is published.

        Verifies that each on-disk metadata file is signed by the keys its
        delegator authorizes and reports version/expiry status so an operator
        can confirm the staged generation is coherent.  Raises
        ``PreflightError`` on any signature, delegation or version problem.
        """
        root = self._roles[Root.type].signed
        status: dict[str, dict] = {}

        for role in [
            Timestamp.type,
            Snapshot.type,
            Targets.type,
            *DELEGATED_ROLES,
        ]:
            md = self._roles[role]
            if role in (Timestamp.type, Snapshot.type, Targets.type):
                delegator: Root | Targets = root
            else:
                delegator = self._roles[Targets.type].signed
            try:
                delegator.verify_delegate(
                    role, md.signed_bytes, md.signatures
                )
            except Exception as exc:  # noqa: BLE001 - report any failure
                raise PreflightError(f"{role} failed verification: {exc}")

            status[role] = {
                "version": md.signed.version,
                "expires": md.signed.expires.isoformat(),
                "target_count": len(md.signed.targets)
                if isinstance(md.signed, Targets)
                else None,
            }

        snapshot = self._roles[Snapshot.type].signed
        for role in [Targets.type, *DELEGATED_ROLES]:
            expected = self._roles[role].signed.version
            listed = snapshot.meta[f"{role}.json"].version
            if listed != expected:
                raise PreflightError(
                    f"snapshot pins {role} v{listed}, staged is v{expected}"
                )
        logger.info("preflight passed for %d roles", len(status))
        return status

    def _rebuild_snapshot_and_timestamp(self) -> None:
        snapshot = self._roles[Snapshot.type].signed
        snapshot.meta.clear()
        for role in [Targets.type, *DELEGATED_ROLES]:
            snapshot.meta[f"{role}.json"] = MetaFile(
                version=self._roles[role].signed.version
            )
        snapshot.version += 1
        snapshot.expires = _in(7)

        timestamp = self._roles[Timestamp.type].signed
        timestamp.snapshot_meta = MetaFile(version=snapshot.version)
        timestamp.version += 1
        timestamp.expires = _in(1)

    def archive_generation(self, label: str) -> Path:
        """Snapshot one published generation for offline review.

        The archive is a self-contained, internally consistent set: it stores
        only the role versions the current timestamp binds together (not the
        whole live version history).  The metadata is written under plain,
        non-versioned names so the bundle can be audited or mirrored as-is.
        """
        destination = self.archive_dir / label
        metadata_copy = destination / "metadata"
        targets_copy = destination / "targets"
        if destination.exists():
            shutil.rmtree(destination)
        metadata_copy.mkdir(parents=True)
        targets_copy.mkdir(parents=True)

        timestamp = self._roles[Timestamp.type].signed
        snapshot_version = timestamp.snapshot_meta.version
        snapshot = self.load_role(Snapshot.type, snapshot_version)

        bundle = {Timestamp.type: self._roles[Timestamp.type]}
        bundle[Snapshot.type] = snapshot
        bundle[Root.type] = self.load_role(Root.type)
        for role in [Targets.type, *DELEGATED_ROLES]:
            pinned = snapshot.signed.meta[f"{role}.json"].version
            bundle[role] = self.load_role(role, pinned)

        for role, md in bundle.items():
            md.to_file(
                str(metadata_copy / f"{role}.json"), serializer=PRETTY
            )

        for source in self.targets_dir.rglob("*"):
            if source.is_file():
                relative = source.relative_to(self.targets_dir)
                (targets_copy / relative).parent.mkdir(
                    parents=True, exist_ok=True
                )
                (targets_copy / relative).write_bytes(source.read_bytes())

        # Include retired bytes from the vault under their original target
        # paths, alongside the last signed TargetFile captured in the
        # retirement record, so retired downloads stay auditable offline.
        if self.vault_dir.exists():
            for source in self.vault_dir.rglob("*"):
                if source.is_file():
                    relative = source.relative_to(self.vault_dir)
                    (targets_copy / relative).parent.mkdir(
                        parents=True, exist_ok=True
                    )
                    (targets_copy / relative).write_bytes(source.read_bytes())
        return destination

    def publish_generation(
        self,
        label: str,
        retire: list[str],
        *,
        interrupt: bool = False,
        reason: str = "scheduled retirement",
    ) -> dict:
        """Produce a new generation and return a summary of the operation.

        Phase 1 stages new targets/delegated metadata (including the signed
        retirement record) and a new snapshot.  When ``interrupt`` is true the
        release stops there: the timestamp is left untouched, reproducing a
        broken publish.  Otherwise phase 3 publishes the timestamp and makes
        the generation visible to clients.
        """
        retired_roles: dict[str, list[str]] = {}
        for target_path in retire:
            owner = self._owner_role(target_path)
            role_md = self.edit_role(owner)
            del role_md.signed.targets[target_path]
            self._roles[owner] = role_md
            retired_roles.setdefault(owner, []).append(target_path)

            # Preserve the bytes in the offline vault before they leave the
            # live mirror, so the retired download stays re-verifiable even
            # after it is reaped from ``targets/``.
            self._vault(target_path)

        retirement_record = self._build_retirement_record(
            label, retired_roles, reason
        )
        targets_md = self.edit_role(Targets.type)
        record_bytes = (
            json.dumps(retirement_record, indent=2, sort_keys=True).encode()
            + b"\n"
        )
        targets_md.signed.targets[RETIREMENT_LOG_PATH] = TargetFile.from_data(
            RETIREMENT_LOG_PATH, record_bytes
        )
        self._roles[Targets.type] = targets_md

        # Phase 1/2: persist targets roles and snapshot, no timestamp yet.
        for role in [*DELEGATED_ROLES, Targets.type]:
            self.store_role(role, self._roles[role])

        staged_snapshot = copy.deepcopy(self._roles[Snapshot.type])
        staged_snapshot.signed.version += 1
        staged_snapshot.signed.expires = _in(7)
        staged_snapshot.signed.meta.clear()
        for role in [Targets.type, *DELEGATED_ROLES]:
            staged_snapshot.signed.meta[f"{role}.json"] = MetaFile(
                version=self._roles[role].signed.version
            )
        self._roles[Snapshot.type] = staged_snapshot
        self.store_role(Snapshot.type, staged_snapshot)

        status = self.preflight()

        summary = {
            "generation": label,
            "retired": retired_roles,
            "retirement_record": RETIREMENT_LOG_PATH,
            "preflight": status,
            "interrupted": interrupt,
        }

        if interrupt:
            logger.warning(
                "release %s interrupted before timestamp; rolling back "
                "staged roles",
                label,
            )
            # Archive the staged (but not yet timestamped) state first, then
            # roll every role that received a staged version back to the
            # version the current timestamp points at and drop the
            # never-published staged files.  Roles that were not modified
            # keep their current version; the release can be re-attempted.
            summary["archive"] = str(self.archive_generation(label))
            for role in [Snapshot.type, Targets.type, *retired_roles]:
                staged_version = self._roles[role].signed.version
                self.discard_staged(role, staged_version)
                previous = self.load_role(role, staged_version - 1)
                self._roles[role] = previous
                self.store_role(role, previous)
            summary["timestamp_published"] = False
            return summary

        # Phase 3: only now does the new generation become visible.
        timestamp_md = self.edit_role(Timestamp.type)
        timestamp_md.signed.snapshot_meta = MetaFile(
            version=staged_snapshot.signed.version
        )
        self._roles[Timestamp.type] = timestamp_md
        self.store_role(Timestamp.type, timestamp_md)
        logger.info(
            "published %s with timestamp v%d",
            label,
            timestamp_md.signed.version,
        )

        # The retirement record becomes downloadable only once the timestamp
        # advertises the targets metadata that references it.
        record_path = self.targets_dir / RETIREMENT_LOG_PATH
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_bytes(record_bytes)

        # The timestamp now advertises a generation without the retired
        # targets, so it is safe to reap their bytes from the live mirror.
        # Archived copies remain available for offline review.
        reaped = self._reap_retired_files(retired_roles)
        summary["archive"] = str(self.archive_generation(label))
        summary["timestamp_published"] = True
        summary["reaped_live_files"] = reaped
        return summary

    def _reap_retired_files(
        self, retired_roles: dict[str, list[str]]
    ) -> list[str]:
        reaped: list[str] = []
        for paths in retired_roles.values():
            for target_path in paths:
                live = self.targets_dir / target_path
                if live.exists():
                    live.unlink()
                    reaped.append(target_path)
        return reaped

    def _vault(self, target_path: str) -> None:
        """Copy a target's bytes into the offline retirement vault."""
        live = self.targets_dir / target_path
        vaulted = self.vault_dir / target_path
        if live.exists() and not vaulted.exists():
            vaulted.parent.mkdir(parents=True, exist_ok=True)
            vaulted.write_bytes(live.read_bytes())

    def _owner_role(self, target_path: str) -> str:
        delegations = self._roles[Targets.type].signed.delegations
        assert delegations is not None
        for role_name, role in delegations.roles.items():
            for pattern in role.paths or []:
                prefix, suffix = pattern[:-1], pattern[-1:]
                if suffix == "*" and target_path.startswith(prefix):
                    return role_name
        raise PreflightError(f"no delegated role owns {target_path}")

    def _build_retirement_record(
        self,
        label: str,
        retired_roles: dict[str, list[str]],
        reason: str,
    ) -> dict:
        retired: list[dict] = []
        for role, paths in retired_roles.items():
            for target_path in paths:
                info = self._last_known_target_info(role, target_path)
                retired.append(
                    {
                        "target_path": target_path,
                        "delegated_role": role,
                        "reason": reason,
                        "retired_in_generation": label,
                        "retired_at": datetime.now(UTC)
                        .replace(microsecond=0)
                        .isoformat(),
                        "last_known_length": info.length,
                        "last_known_hashes": info.hashes,
                    }
                )

        still_available: list[dict] = []
        for role in DELEGATED_ROLES:
            for path, info in self._roles[role].signed.targets.items():
                still_available.append(
                    {"target_path": path, "delegated_role": role}
                )

        return {
            "spec_version": SPEC_VERSION,
            "generation": label,
            "issued_at": datetime.now(UTC)
            .replace(microsecond=0)
            .isoformat(),
            "retired_targets": retired,
            "still_available_targets": still_available,
        }

    def _last_known_target_info(
        self, role: str, target_path: str
    ) -> TargetFile:
        """Look up a target's hash/length from the previous role version."""
        previous_version = self._roles[role].signed.version - 1
        if previous_version <= 0:
            raise PreflightError(
                f"no archived {role} version knows {target_path}"
            )
        previous = self.load_role(role, previous_version)
        return previous.signed.targets[target_path]
