"""Local regression: timestamp-only renewal must reference the published snapshot.

Scenario encoded here:

* A local repository (real ``tuf.repository.Repository`` operations and local
  ECDSA signing material) publishes root/timestamp/snapshot/targets v1. The
  signed snapshot v1 is still valid and pins the approved target.
* The repository staging area already contains an unpublished target
  candidate: targets v2 with the candidate path and a signed snapshot v2
  candidate artifact. Nothing of that candidate release is served.
* A periodic timestamp-only renewal runs ``do_timestamp(force=True)``. The
  renewed timestamp v2 must keep pinning the *published* snapshot v1 with the
  exact version, length and sha256 of the bytes that clients can download.
* Two clients use the normal ``ngclient.Updater`` flow: a cold client created
  after the renewal and a stale client whose metadata cache still holds
  timestamp v1. Both refresh and download the approved target.
* The signed timestamp material itself is independently parsed and verified
  against the local root, and its ``snapshot_meta`` is recomputed from the
  served snapshot bytes. A version bump alone is never accepted as evidence.
* A formal snapshot release then publishes the candidate through the real
  ``do_snapshot()``/``do_timestamp()`` path; both clients re-sync, switch to
  snapshot v2/timestamp v3 and download the candidate target.
* A negative control renews against the unpublished candidate snapshot pin and
  asserts the normal client flow rejects it.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from urllib import parse

from securesystemslib.signer import CryptoSigner, Signer

from tuf.api import exceptions
from tuf.api.metadata import (
    TOP_LEVEL_ROLE_NAMES,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface
from tuf.repository import Repository

if TYPE_CHECKING:
    from collections.abc import Iterator

METADATA_BASE_URL = "https://tuf-local.example/metadata/"
TARGET_BASE_URL = "https://tuf-local.example/targets/"

APPROVED_PATH = "release/approved.bin"
APPROVED_DATA = b"approved-target-content-v1\n"
CANDIDATE_PATH = "release/candidate.bin"
CANDIDATE_DATA = b"candidate-target-content-v2-awaiting-approval\n"

HASH_ALGORITHM = "sha256"
TIMESTAMP_MAX_LENGTH = 16384
SNAPSHOT_MAX_LENGTH = 2_000_000


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pin_for_bytes(version: int, data: bytes) -> MetaFile:
    """Build a digest-rich MetaFile pin for exact serialized metadata bytes."""
    return MetaFile(version, len(data), {HASH_ALGORITHM: sha256_hex(data)})


_SIGNED_INIT = {
    Root.type: Root,
    Snapshot.type: Snapshot,
    Targets.type: Targets,
    Timestamp.type: Timestamp,
}


class LocalDistributionFetcher(FetcherInterface):
    """Fetcher backed by the repository's published distribution boundary.

    Only metadata versions explicitly published with
    ``publish_role()`` and target bytes released with ``publish_target()``
    are retrievable. Every requested URL is recorded so tests can verify
    which snapshot version a client actually followed.
    """

    def __init__(self, repo: LocalDistributionRepository) -> None:
        self.repo = repo
        self.request_urls: list[str] = []

    def _fetch(self, url: str) -> Iterator[bytes]:
        self.request_urls.append(url)
        path = parse.urlparse(url).path
        if path.startswith("/metadata/") and path.endswith(".json"):
            return self._fetch_metadata(path)
        if path.startswith("/targets/"):
            return self._fetch_target(path)
        raise exceptions.DownloadHTTPError(f"Unknown path '{path}'", 404)

    def _fetch_metadata(self, path: str) -> Iterator[bytes]:
        name = path[len("/metadata/") : -len(".json")]
        role = name
        version: int | None = None
        prefix, separator, suffix = name.partition(".")
        if separator and prefix.isdigit():
            # Consistent-snapshot / root file name: "<version>.<role>.json".
            version = int(prefix)
            role = suffix

        if role == Root.type:
            if version is None or version > len(self.repo.published_roots):
                raise exceptions.DownloadHTTPError(
                    f"Unknown root version {version}", 404
                )
            yield self.repo.published_roots[version - 1]
            return

        if version is not None:
            data = self.repo.published_versioned_metadata.get((role, version))
            if data is None:
                raise exceptions.DownloadHTTPError(
                    f"Unpublished {role} v{version}", 404
                )
            yield data
            return

        data = self.repo.published_metadata.get(role)
        if data is None:
            raise exceptions.DownloadHTTPError(f"Unknown role {role}", 404)
        yield data

    def _fetch_target(self, path: str) -> Iterator[bytes]:
        target_path = path[len("/targets/") :]
        expected_hash: str | None = None
        directory, separator, filename = target_path.rpartition("/")
        hash_prefix, dot, basename = filename.partition(".")
        if dot and len(hash_prefix) == 64:
            # Consistent target file name: "<sha256>.<basename>".
            expected_hash = hash_prefix
            target_path = f"{directory}{separator}{basename}"

        data = self.repo.published_targets.get(target_path)
        if data is None:
            raise exceptions.DownloadHTTPError(
                f"No published target {target_path}", 404
            )
        if expected_hash is not None and sha256_hex(data) != expected_hash:
            raise exceptions.DownloadHTTPError(
                f"Hash prefix mismatch for {target_path}", 404
            )
        yield data


class LocalDistributionRepository(Repository):
    """Repository with an explicit staging-to-publication boundary.

    ``role_cache`` keeps every signed metadata version the repository has
    produced (working/staging state). The fetcher only serves bytes promoted
    through ``publish_role()`` / ``publish_target()``: that is the already
    published distribution view.

    The base ``do_timestamp()`` / ``do_snapshot()`` operations consume
    ``snapshot_info`` / ``targets_infos``; these properties therefore report
    the *published* pins, each carrying the real length and sha256 of the
    exact serialized bytes that clients can download.
    """

    expiry_period = timedelta(days=1)

    def __init__(self) -> None:
        self.role_cache: dict[str, list[Metadata]] = defaultdict(list)
        self.signers: dict[str, list[Signer]] = defaultdict(list)

        # Target content known to the repository (staging + published).
        self.staged_targets: dict[str, bytes] = {}
        self.published_targets: dict[str, bytes] = {}

        # Exact signed bytes currently served by the distribution.
        self.published_metadata: dict[str, bytes] = {}
        self.published_versioned_metadata: dict[tuple[str, int], bytes] = {}
        self.published_roots: list[bytes] = []

        # Digest-rich pins of the currently published metadata.
        self.published_snapshot_info: MetaFile = MetaFile(1)
        self.published_targets_infos: dict[str, MetaFile] = {}

        # Latest signed bytes / working pins produced by close().
        self._latest_bytes: dict[str, bytes] = {}
        self._working_snapshot_info: MetaFile = MetaFile(1)
        self._working_targets_infos: dict[str, MetaFile] = defaultdict(
            lambda: MetaFile(1)
        )

        self._initialize_published_v1_release()

    @property
    def targets_infos(self) -> dict[str, MetaFile]:
        return self.published_targets_infos

    @property
    def snapshot_info(self) -> MetaFile:
        return self.published_snapshot_info

    def open(self, role: str) -> Metadata:
        if role not in self.role_cache:
            signed_class = _SIGNED_INIT.get(role, Targets)
            md = Metadata(signed_class())
            # Version 0 so close() bumps the first stored version to 1.
            md.signed.version = 0
            return md
        # Never hand out a mutable reference to stored metadata.
        return deepcopy(self.role_cache[role][-1])

    def close(self, role: str, md: Metadata) -> None:
        md.signed.version += 1
        md.signed.expires = datetime.now(UTC) + self.expiry_period

        md.signatures.clear()
        for signer in self.signers[role]:
            md.sign(signer, append=True)

        data = md.to_bytes()
        self.role_cache[role].append(md)
        self._latest_bytes[role] = data

        pin = pin_for_bytes(md.signed.version, data)
        if role == Snapshot.type:
            self._working_snapshot_info = pin
        elif role not in (Root.type, Timestamp.type):
            self._working_targets_infos[f"{role}.json"] = pin

    def _add_role_signer(self, role: str) -> CryptoSigner:
        signer = CryptoSigner.generate_ecdsa()
        self.signers[role].append(signer)
        return signer

    def _initialize_published_v1_release(self) -> None:
        # One local signing key per top-level role, registered in root v1.
        with self.edit_root() as root:
            root.consistent_snapshot = True
            for role in TOP_LEVEL_ROLE_NAMES:
                signer = self._add_role_signer(role)
                root.add_key(signer.public_key, role)
        self.publish_role(Root.type)

        # Approved target + targets v1.
        self.staged_targets[APPROVED_PATH] = APPROVED_DATA
        with self.edit_targets() as targets:
            targets.targets[APPROVED_PATH] = TargetFile.from_data(
                APPROVED_PATH, APPROVED_DATA, [HASH_ALGORITHM]
            )

        # Snapshot v1 pins the exact targets v1 bytes (version/length/hash).
        with self.edit_snapshot() as snapshot:
            snapshot.meta[f"{Targets.type}.json"] = deepcopy(
                self._working_targets_infos[f"{Targets.type}.json"]
            )

        # Timestamp v1 pins the exact snapshot v1 bytes.
        with self.edit_timestamp() as timestamp:
            timestamp.snapshot_meta = deepcopy(self._working_snapshot_info)

        # Publish the complete v1 distribution: metadata bytes and target data.
        self.publish_role(Targets.type)
        self.publish_role(Snapshot.type)
        self.publish_role(Timestamp.type)
        self.publish_target(APPROVED_PATH, APPROVED_DATA)

    def stage_unpublished_candidate(self, path: str, data: bytes) -> None:
        """Add a candidate target and targets v2 to staging only."""
        self.staged_targets[path] = data
        with self.edit_targets() as targets:
            targets.targets[path] = TargetFile.from_data(
                path, data, [HASH_ALGORITHM]
            )

    def build_candidate_snapshot_artifact(self) -> tuple[bytes, MetaFile]:
        """Build a signed snapshot v2 candidate referencing targets v2.

        The artifact is returned as test evidence and written to the staging
        directory: it is neither stored in role_cache nor published.
        """
        candidate_snapshot = Snapshot(
            expires=datetime.now(UTC) + self.expiry_period
        )
        candidate_snapshot.version = 2
        candidate_snapshot.meta[f"{Targets.type}.json"] = deepcopy(
            self._working_targets_infos[f"{Targets.type}.json"]
        )

        md = Metadata(candidate_snapshot)
        md.sign(self.signers[Snapshot.type][0], append=True)
        data = md.to_bytes()
        return data, pin_for_bytes(2, data)

    def publish_role(self, role: str) -> bytes:
        """Promote the latest signed bytes of ``role`` to the distribution."""
        data = self._latest_bytes[role]
        version = Metadata.from_bytes(data).signed.version

        self.published_metadata[role] = data
        self.published_versioned_metadata[(role, version)] = data

        if role == Root.type:
            self.published_roots.append(data)
        elif role == Snapshot.type:
            self.published_snapshot_info = pin_for_bytes(version, data)
        elif role == Targets.type:
            self.published_targets_infos[f"{Targets.type}.json"] = (
                pin_for_bytes(version, data)
            )
        return data

    def publish_target(self, path: str, data: bytes | None = None) -> None:
        if data is None:
            data = self.staged_targets[path]
        self.published_targets[path] = data


@dataclass
class RenewalScenario:
    """A prepared repository plus the two client cache directories."""

    tmpdir: tempfile.TemporaryDirectory[str]
    repo: LocalDistributionRepository
    fetcher: LocalDistributionFetcher
    root_bootstrap: bytes
    stale_metadata_dir: str
    stale_targets_dir: str
    cold_metadata_dir: str
    cold_targets_dir: str
    candidate_bytes: bytes
    candidate_pin: MetaFile
    stale_baseline_timestamp_version: int
    renewal_created: bool
    renewal_removed: MetaFile | None
    wrong_reference: bool = False

    def cleanup(self) -> None:
        self.tmpdir.cleanup()

    def updater(self, client: str) -> Updater:
        if client == "stale":
            metadata_dir = self.stale_metadata_dir
            targets_dir = self.stale_targets_dir
        elif client == "cold":
            metadata_dir = self.cold_metadata_dir
            targets_dir = self.cold_targets_dir
        else:
            raise ValueError(f"Unknown client: {client}")

        os.makedirs(metadata_dir, exist_ok=True)
        os.makedirs(targets_dir, exist_ok=True)
        return Updater(
            metadata_dir,
            METADATA_BASE_URL,
            targets_dir,
            TARGET_BASE_URL,
            self.fetcher,
            bootstrap=self.root_bootstrap,
        )

    def refresh(self, client: str) -> Updater:
        updater = self.updater(client)
        updater.refresh()
        return updater

    def download(self, updater: Updater, path: str) -> tuple[bytes, TargetFile]:
        target_info = updater.get_targetinfo(path)
        assert target_info is not None, f"Target {path!r} is not in metadata"
        destination = updater.download_target(target_info)
        with open(destination, "rb") as handle:
            return handle.read(), target_info

    def metadata_file(self, client: str, role: str) -> str:
        metadata_dir = (
            self.stale_metadata_dir
            if client == "stale"
            else self.cold_metadata_dir
        )
        return os.path.join(metadata_dir, f"{role}.json")

    def release_candidate(self) -> tuple[bool, MetaFile | None]:
        """Run the formal snapshot release for the approved candidate."""
        repo = self.repo

        # Approval: candidate target content and targets v2 are published.
        repo.publish_target(CANDIDATE_PATH)
        repo.publish_role(Targets.type)

        # Real repository operation: snapshot v2 now references targets v2.
        snapshot_created, _removed_targets = repo.do_snapshot()
        assert snapshot_created, "do_snapshot should create snapshot v2"
        repo.publish_role(Snapshot.type)

        # Real repository operation: timestamp v3 pins the new snapshot v2.
        timestamp_created, removed_snapshot = repo.do_timestamp()
        assert timestamp_created, "do_timestamp should create timestamp v3"
        repo.publish_role(Timestamp.type)

        return timestamp_created, removed_snapshot


def build_renewal_scenario(*, wrong_reference: bool = False) -> RenewalScenario:
    """Build v1 release, the stale client, the candidate and the renewal."""
    tmpdir = tempfile.TemporaryDirectory(prefix="tuf-timestamp-renewal-")
    clients_dir = Path(tmpdir.name) / "clients"
    stale_metadata_dir = str(clients_dir / "stale" / "metadata")
    stale_targets_dir = str(clients_dir / "stale" / "targets")
    cold_metadata_dir = str(clients_dir / "cold" / "metadata")
    cold_targets_dir = str(clients_dir / "cold" / "targets")

    repo = LocalDistributionRepository()
    fetcher = LocalDistributionFetcher(repo)
    root_bootstrap = repo.published_roots[0]

    # The old client fully syncs the initial v1 release and keeps T1 cached.
    stale_updater = Updater(
        stale_metadata_dir,
        METADATA_BASE_URL,
        stale_targets_dir,
        TARGET_BASE_URL,
        fetcher,
        bootstrap=root_bootstrap,
    )
    stale_updater.refresh()
    approved_info = stale_updater.get_targetinfo(APPROVED_PATH)
    assert approved_info is not None
    approved_path = stale_updater.download_target(approved_info)
    with open(approved_path, "rb") as handle:
        assert handle.read() == APPROVED_DATA

    stale_timestamp = Metadata.from_file(
        os.path.join(stale_metadata_dir, f"{Timestamp.type}.json")
    )
    assert stale_timestamp.signed.version == 1

    # Stage the unpublished target candidate and a candidate snapshot artifact.
    repo.stage_unpublished_candidate(CANDIDATE_PATH, CANDIDATE_DATA)
    candidate_bytes, candidate_pin = repo.build_candidate_snapshot_artifact()
    staging_dir = Path(tmpdir.name) / "staging"
    staging_dir.mkdir()
    (staging_dir / "2.snapshot.candidate.json").write_bytes(candidate_bytes)

    if wrong_reference:
        # Negative control: make the renewal consume the candidate pin instead
        # of the pin of the published snapshot v1.
        repo.published_snapshot_info = candidate_pin

    # The operation under regression: forced timestamp-only renewal.
    renewal_created, renewal_removed = repo.do_timestamp(force=True)
    repo.publish_role(Timestamp.type)

    return RenewalScenario(
        tmpdir=tmpdir,
        repo=repo,
        fetcher=fetcher,
        root_bootstrap=root_bootstrap,
        stale_metadata_dir=stale_metadata_dir,
        stale_targets_dir=stale_targets_dir,
        cold_metadata_dir=cold_metadata_dir,
        cold_targets_dir=cold_targets_dir,
        candidate_bytes=candidate_bytes,
        candidate_pin=candidate_pin,
        stale_baseline_timestamp_version=stale_timestamp.signed.version,
        renewal_created=renewal_created,
        renewal_removed=renewal_removed,
        wrong_reference=wrong_reference,
    )


class TestTimestampOnlyRenewalRegression(unittest.TestCase):
    """End-to-end local regressions for timestamp-only renewal."""

    def test_renewed_timestamp_material_pins_published_snapshot(self) -> None:
        scenario = build_renewal_scenario()
        self.addCleanup(scenario.cleanup)
        repo = scenario.repo

        # Inspect the exact signed timestamp material served to clients.
        timestamp_bytes = scenario.fetcher.download_bytes(
            f"{METADATA_BASE_URL}{Timestamp.type}.json",
            TIMESTAMP_MAX_LENGTH,
        )
        timestamp_md = Metadata.from_bytes(timestamp_bytes)
        root = Metadata.from_bytes(scenario.root_bootstrap).signed
        self.assertIsInstance(root, Root)
        # The renewed signature must verify against the local root keys.
        root.verify_delegate(
            Timestamp.type, timestamp_md.signed_bytes, timestamp_md.signatures
        )

        timestamp = timestamp_md.signed
        self.assertIsInstance(timestamp, Timestamp)
        self.assertEqual(2, timestamp.version)
        self.assertTrue(scenario.renewal_created)
        # Force renewal with an unchanged snapshot removes no previous pin.
        self.assertIsNone(scenario.renewal_removed)

        # Recompute the pin from the snapshot bytes actually downloadable at
        # the version the renewed timestamp references (consistent name v1).
        snapshot_bytes = scenario.fetcher.download_bytes(
            f"{METADATA_BASE_URL}1.{Snapshot.type}.json",
            SNAPSHOT_MAX_LENGTH,
        )
        published_snapshot_pin = pin_for_bytes(1, snapshot_bytes)
        self.assertEqual(published_snapshot_pin, timestamp.snapshot_meta)
        self.assertEqual(repo.published_snapshot_info, timestamp.snapshot_meta)

        # The pin must clearly differ from the unpublished candidate snapshot.
        self.assertEqual(2, scenario.candidate_pin.version)
        self.assertNotEqual(scenario.candidate_pin, timestamp.snapshot_meta)
        self.assertNotEqual(
            scenario.candidate_pin.hashes[HASH_ALGORITHM],
            timestamp.snapshot_meta.hashes[HASH_ALGORITHM],
        )

        # The served snapshot is still v1, validly signed by the snapshot key,
        # and its own targets pin matches the served targets v1 bytes.
        served_snapshot_md = Metadata.from_bytes(
            repo.published_metadata[Snapshot.type]
        )
        served_snapshot = served_snapshot_md.signed
        self.assertIsInstance(served_snapshot, Snapshot)
        self.assertEqual(1, served_snapshot.version)
        root.verify_delegate(
            Snapshot.type,
            served_snapshot_md.signed_bytes,
            served_snapshot_md.signatures,
        )
        served_targets_bytes = repo.published_metadata[Targets.type]
        self.assertEqual(
            pin_for_bytes(1, served_targets_bytes),
            served_snapshot.meta[f"{Targets.type}.json"],
        )

        # The snapshot bytes the stale client cached before the renewal are
        # byte-for-byte the published snapshot the renewed timestamp pins:
        # a timestamp-only renewal must not replace or re-digest the snapshot.
        stale_cached_snapshot = Path(
            scenario.metadata_file("stale", Snapshot.type)
        ).read_bytes()
        self.assertEqual(
            stale_cached_snapshot, repo.published_metadata[Snapshot.type]
        )
        self.assertEqual(stale_cached_snapshot, snapshot_bytes)

        # The final signed material carries exactly the local timestamp key.
        timestamp_keyid = repo.signers[Timestamp.type][0].public_key.keyid
        self.assertEqual({timestamp_keyid}, set(timestamp_md.signatures))

        # The renewal bumped the version and refreshed expiry.
        old_timestamp = repo.role_cache[Timestamp.type][0].signed
        renewed_timestamp = repo.role_cache[Timestamp.type][-1].signed
        self.assertIsInstance(old_timestamp, Timestamp)
        self.assertIsInstance(renewed_timestamp, Timestamp)
        self.assertEqual(1, old_timestamp.version)
        self.assertEqual(2, renewed_timestamp.version)
        # Expiry is second-precision in metadata, so renewals within the same
        # second compare equal; the renewal must not roll expiry back and must
        # hand out a fresh full validity window.
        self.assertGreaterEqual(
            renewed_timestamp.expires, old_timestamp.expires
        )
        self.assertGreater(
            renewed_timestamp.expires,
            datetime.now(UTC) + timedelta(hours=23),
        )
        self.assertFalse(renewed_timestamp.is_expired(datetime.now(UTC)))

        # A plain (non-forced) renewal with no snapshot change is a no-op:
        # this pins down that the tested operation is the forced renewal path.
        created, removed = repo.do_timestamp()
        self.assertFalse(created)
        self.assertIsNone(removed)
        self.assertEqual(2, len(repo.role_cache[Timestamp.type]))

    def test_new_and_stale_clients_fetch_approved_after_renewal(self) -> None:
        scenario = build_renewal_scenario()
        self.addCleanup(scenario.cleanup)

        # New client: first contact happens after the timestamp renewal.
        cold_updater = scenario.refresh("cold")
        cold_data, cold_target_info = scenario.download(
            cold_updater, APPROVED_PATH
        )
        self.assertEqual(APPROVED_DATA, cold_data)
        self.assertEqual(len(APPROVED_DATA), cold_target_info.length)
        self.assertEqual(
            sha256_hex(APPROVED_DATA), cold_target_info.hashes[HASH_ALGORITHM]
        )

        cold_timestamp = Metadata.from_file(
            scenario.metadata_file("cold", Timestamp.type)
        ).signed
        cold_snapshot = Metadata.from_file(
            scenario.metadata_file("cold", Snapshot.type)
        ).signed
        self.assertEqual(2, cold_timestamp.version)
        self.assertEqual(1, cold_snapshot.version)
        self.assertEqual(
            scenario.repo.published_snapshot_info, cold_timestamp.snapshot_meta
        )

        # Stale client: its cached timestamp.json is still the old v1.
        stale_timestamp_path = scenario.metadata_file("stale", Timestamp.type)
        self.assertEqual(
            1, Metadata.from_file(stale_timestamp_path).signed.version
        )

        # Re-run the normal client workflow against the same cache directory.
        stale_updater = scenario.refresh("stale")
        stale_data, stale_target_info = scenario.download(
            stale_updater, APPROVED_PATH
        )
        self.assertEqual(APPROVED_DATA, stale_data)
        self.assertEqual(
            sha256_hex(APPROVED_DATA), stale_target_info.hashes[HASH_ALGORITHM]
        )

        stale_timestamp_after = Metadata.from_file(stale_timestamp_path).signed
        self.assertEqual(2, stale_timestamp_after.version)
        self.assertEqual(
            scenario.repo.published_snapshot_info,
            stale_timestamp_after.snapshot_meta,
        )

        # Request evidence: the cold client followed the renewed pin to the
        # versioned published snapshot v1; nobody fetched snapshot v2.
        urls = scenario.fetcher.request_urls
        self.assertTrue(
            any(url.endswith(f"/1.{Snapshot.type}.json") for url in urls),
            "cold client should download the pinned 1.snapshot.json",
        )
        self.assertFalse(
            any(f"/2.{Snapshot.type}.json" in url for url in urls),
            "timestamp renewal must not direct clients to snapshot v2",
        )
        self.assertTrue(
            any(url.endswith(f"/{Timestamp.type}.json") for url in urls)
        )
        approved_hash = sha256_hex(APPROVED_DATA)
        self.assertTrue(
            any(
                url.endswith(f"/release/{approved_hash}.approved.bin")
                for url in urls
            ),
            "approved target should be fetched via its hash-prefixed URL",
        )

    def test_formal_snapshot_release_switches_both_clients(self) -> None:
        scenario = build_renewal_scenario()
        self.addCleanup(scenario.cleanup)
        repo = scenario.repo
        snapshot_v1_pin = repo.published_snapshot_info

        # Both clients first consume the renewed timestamp + published v1.
        cold_updater = scenario.refresh("cold")
        cold_approved, _ = scenario.download(cold_updater, APPROVED_PATH)
        self.assertEqual(APPROVED_DATA, cold_approved)

        stale_updater = scenario.refresh("stale")
        stale_approved, _ = scenario.download(stale_updater, APPROVED_PATH)
        self.assertEqual(APPROVED_DATA, stale_approved)

        # Formal snapshot release: candidate is approved and enters snapshot.
        timestamp_created, removed_snapshot_pin = scenario.release_candidate()
        self.assertTrue(timestamp_created)
        # do_timestamp propagated the old snapshot v1 pin as removed meta.
        self.assertEqual(snapshot_v1_pin, removed_snapshot_pin)

        formal_snapshot_bytes = repo.published_metadata[Snapshot.type]
        formal_snapshot_pin = pin_for_bytes(2, formal_snapshot_bytes)
        self.assertEqual(
            2, Metadata.from_bytes(formal_snapshot_bytes).signed.version
        )

        # Both clients re-sync through the normal flow and switch versions.
        cold_updater = scenario.refresh("cold")
        cold_candidate, cold_candidate_info = scenario.download(
            cold_updater, CANDIDATE_PATH
        )
        self.assertEqual(CANDIDATE_DATA, cold_candidate)
        self.assertEqual(
            sha256_hex(CANDIDATE_DATA),
            cold_candidate_info.hashes[HASH_ALGORITHM],
        )
        cold_still_approved, _ = scenario.download(cold_updater, APPROVED_PATH)
        self.assertEqual(APPROVED_DATA, cold_still_approved)

        stale_updater = scenario.refresh("stale")
        stale_candidate, stale_candidate_info = scenario.download(
            stale_updater, CANDIDATE_PATH
        )
        self.assertEqual(CANDIDATE_DATA, stale_candidate)
        self.assertEqual(
            sha256_hex(CANDIDATE_DATA),
            stale_candidate_info.hashes[HASH_ALGORITHM],
        )
        stale_still_approved, _ = scenario.download(
            stale_updater, APPROVED_PATH
        )
        self.assertEqual(APPROVED_DATA, stale_still_approved)

        # Final signed material in both client caches agrees on the switch.
        for client in ("cold", "stale"):
            timestamp = Metadata.from_file(
                scenario.metadata_file(client, Timestamp.type)
            ).signed
            snapshot = Metadata.from_file(
                scenario.metadata_file(client, Snapshot.type)
            ).signed
            targets = Metadata.from_file(
                scenario.metadata_file(client, Targets.type)
            ).signed
            self.assertIsInstance(timestamp, Timestamp)
            self.assertIsInstance(snapshot, Snapshot)
            self.assertIsInstance(targets, Targets)
            self.assertEqual(3, timestamp.version, client)
            self.assertEqual(
                formal_snapshot_pin, timestamp.snapshot_meta, client
            )
            self.assertEqual(2, snapshot.version, client)
            self.assertEqual(2, targets.version, client)

        # The normal fetch path requested the newly published v2 metadata.
        urls = scenario.fetcher.request_urls
        self.assertTrue(
            any(url.endswith(f"/2.{Snapshot.type}.json") for url in urls)
        )
        self.assertTrue(
            any(url.endswith(f"/2.{Targets.type}.json") for url in urls)
        )
        candidate_hash = sha256_hex(CANDIDATE_DATA)
        self.assertTrue(
            any(
                url.endswith(f"/release/{candidate_hash}.candidate.bin")
                for url in urls
            )
        )

    def test_renewal_referencing_unpublished_candidate_is_rejected(
        self,
    ) -> None:
        scenario = build_renewal_scenario(wrong_reference=True)
        self.addCleanup(scenario.cleanup)

        # The wrongly renewed timestamp now carries the candidate snapshot pin.
        wrong_timestamp = Metadata.from_bytes(
            scenario.fetcher.download_bytes(
                f"{METADATA_BASE_URL}{Timestamp.type}.json",
                TIMESTAMP_MAX_LENGTH,
            )
        ).signed
        self.assertEqual(scenario.candidate_pin, wrong_timestamp.snapshot_meta)

        # Snapshot v2 was never published: the versioned file is absent.
        with self.assertRaises(exceptions.DownloadHTTPError):
            scenario.fetcher.download_bytes(
                f"{METADATA_BASE_URL}2.{Snapshot.type}.json",
                SNAPSHOT_MAX_LENGTH,
            )

        # A cold client following this renewal cannot complete the normal flow.
        cold_updater = scenario.updater("cold")
        with self.assertRaises(exceptions.DownloadError):
            cold_updater.refresh()


if __name__ == "__main__":
    unittest.main()
