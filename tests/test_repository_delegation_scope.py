# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Acceptance tests for narrowing a delegated role's target scope.

These tests exercise the whole path from repository editing to client reads:
the assertions run against a real ``Repository`` subclass, real metadata
serialization and signature verification, and the real ``Updater`` client
workflow. All cryptographic material is generated in-process with
securesystemslib's pure-python ed25519 implementation, so no PKCS#11, HSM or
network access is involved.

The key behaviors covered are:

* Editing a delegated role's ``paths`` is only visible in the repository's
  edit view until a complete publish (snapshot + timestamp) is performed.
* An aborted edit leaves the previous generation of metadata readable.
* After a complete publish the client accepts only the new role scope.
"""

from __future__ import annotations

import copy
import hashlib
import os
import tempfile
import unittest
from collections import defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from urllib import parse

from securesystemslib._vendor.ed25519.ed25519 import (
    publickey_unsafe,
    signature_unsafe,
)
from securesystemslib.signer import Key, Signature, Signer, SSlibKey
from securesystemslib.signer._constants import (
    ED25519,
    KEY_TYPE_ED25519,
)
from securesystemslib.signer._utils import compute_default_keyid

from tuf.api.exceptions import (
    BadVersionNumberError,
    DownloadHTTPError,
    UnsignedMetadataError,
)
from tuf.api.metadata import (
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
from tuf.ngclient import Updater
from tuf.ngclient._internal.trusted_metadata_set import TrustedMetadataSet
from tuf.ngclient.fetcher import FetcherInterface
from tuf.repository import AbortEdit, Repository

_SIGNED_INIT = {
    Root.type: Root,
    Snapshot.type: Snapshot,
    Timestamp.type: Timestamp,
}

_EXPIRY_PERIOD = timedelta(days=30)
_METADATA_URL = "https://example.com/metadata/"
_TARGET_URL = "https://example.com/targets/"

_TEAM_PATHS = ["team-a/*/*"]
_APPROVED_PATHS = ["team-a/approved/*"]
_APPROVED_TARGET = "team-a/approved/report.txt"
_OUT_OF_SCOPE_TARGET = "team-a/legacy/notes.txt"


class LocalSigner(Signer):
    """Ed25519 signer that only needs the pure-python implementation.

    ``securesystemslib._vendor.ed25519`` provides signing as a fallback of
    ``SSlibKey.verify_signature()`` when ``pyca/cryptography`` is not
    installed. This signer mirrors that fallback so fixtures can be produced
    without external crypto libraries or key files.
    """

    def __init__(self, label: str):
        seed = hashlib.sha256(label.encode()).digest()
        public = publickey_unsafe(seed)  # type: ignore[no-untyped-call]
        keyval = {"public": public.hex()}
        keyid = compute_default_keyid(KEY_TYPE_ED25519, ED25519, keyval)
        self._seed = seed
        self._key = SSlibKey(keyid, KEY_TYPE_ED25519, ED25519, keyval)

    @property
    def public_key(self) -> Key:
        return self._key

    def sign(self, payload: bytes) -> Signature:
        raw = signature_unsafe(  # type: ignore[no-untyped-call]
            payload,
            self._seed,
            bytes.fromhex(self.public_key.keyval["public"]),
        )
        return Signature(self.public_key.keyid, raw.hex())

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: object = None,
    ) -> LocalSigner:
        raise NotImplementedError("LocalSigner is test-only")


class EditableRepository(Repository):
    """In-memory repository with a cached published view.

    The in-memory caches always hold the latest edited metadata. The
    ``served_*`` fields are what a client currently sees: they are only
    advanced by ``publish()``, which performs a complete snapshot + timestamp
    publication. This makes the gap between the edit view and the release
    view observable in tests.
    """

    expiry_period = _EXPIRY_PERIOD

    def __init__(self) -> None:
        self.role_cache: dict[str, list[Metadata]] = defaultdict(list)
        self.signer_cache: dict[str, list[Signer]] = defaultdict(list)
        self.target_cache: dict[str, bytes] = {}
        self._snapshot_info = MetaFile(1)
        self._targets_infos: dict[str, MetaFile] = defaultdict(
            lambda: MetaFile(1)
        )

        # Published view used to answer client requests. A role is absent
        # from here until the first publish includes it.
        self.served: dict[str, list[Metadata]] = defaultdict(list)

        with self.edit_root() as root:
            root.consistent_snapshot = False
            for role in ["root", "timestamp", "snapshot", "targets"]:
                signer = LocalSigner(f"top-level-{role}")
                self.signer_cache[role].append(signer)
                root.add_key(signer.public_key, role)

        for role in ["timestamp", "snapshot", "targets"]:
            with self.edit(role):
                pass

    @property
    def targets_infos(self) -> dict[str, MetaFile]:
        return self._targets_infos

    @property
    def snapshot_info(self) -> MetaFile:
        return self._snapshot_info

    def open(self, role: str) -> Metadata:
        if role not in self.role_cache:
            signed_init = _SIGNED_INIT.get(role, Targets)
            md = Metadata(signed_init())
            md.signed.version = 0
            return md
        return copy.deepcopy(self.role_cache[role][-1])

    def close(self, role: str, md: Metadata) -> None:
        md.signed.version += 1
        md.signed.expires = datetime.now(UTC) + self.expiry_period

        md.signatures.clear()
        for signer in self.signer_cache[role]:
            md.sign(signer, append=True)

        self.role_cache[role].append(md)
        if role == "snapshot":
            self._snapshot_info.version = md.signed.version
        elif role not in ["root", "timestamp"]:
            self._targets_infos[f"{role}.json"].version = md.signed.version

    def add_delegation(self, rolename: str, paths: list[str]) -> None:
        signer = LocalSigner(rolename)
        self.signer_cache[rolename].append(signer)
        role = DelegatedRole(
            rolename, [signer.public_key.keyid], 1, True, paths
        )
        with self.edit_targets() as targets:
            targets.delegations = Delegations(
                {signer.public_key.keyid: signer.public_key},
                {rolename: role},
            )

    def add_target(self, rolename: str, path: str, data: bytes) -> None:
        target = TargetFile.from_data(path, data)
        self.target_cache[path] = data
        with self.edit_targets(rolename) as targets:
            targets.targets[path] = target

    def publish(self) -> None:
        """Complete a release: new snapshot and timestamp, then serve them."""
        self.do_snapshot()
        self.do_timestamp()
        for role, versions in self.role_cache.items():
            self.served[role] = versions[-1:]

    def serve(self, role: str, version: int | None = None) -> bytes:
        """Serialize a role version as a client would download it."""
        versions = self.served.get(role)
        if not versions:
            raise DownloadHTTPError(f"Unknown role {role}", 404)
        if version is not None:
            if version > len(versions):
                raise DownloadHTTPError(f"Unknown {role} v{version}", 404)
            md = versions[version - 1]
        else:
            md = versions[-1]
        return md.to_bytes(JSONSerializer())


class InMemoryFetcher(FetcherInterface):
    """Fetches from an ``EditableRepository`` and records requests."""

    def __init__(self, repo: EditableRepository):
        self.repo = repo
        self.metadata_requests: list[str] = []
        self.target_requests: list[str] = []

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = parse.urlparse(url).path
        if path.startswith("/metadata/") and path.endswith(".json"):
            name = path[len("/metadata/") : -len(".json")]
            version_str, _, role = name.partition(".")
            if role:
                yield self.repo.serve(role, int(version_str))
            else:
                self.metadata_requests.append(name)
                yield self.repo.serve(name)
        elif path.startswith("/targets/"):
            target_path = path[len("/targets/") :]
            self.target_requests.append(target_path)
            yield self.repo.target_cache[target_path]
        else:
            raise DownloadHTTPError(f"Unknown path {path}", 404)


class DelegationScopeTestCase(unittest.TestCase):
    """Shared fixture: a repository publishing a delegated team role."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.metadata_dir = os.path.join(self.temp_dir.name, "metadata")
        self.targets_dir = os.path.join(self.temp_dir.name, "targets")
        os.mkdir(self.metadata_dir)
        os.mkdir(self.targets_dir)

        self.repo = EditableRepository()
        self.repo.add_delegation("team-a", _TEAM_PATHS)
        self.repo.add_target("team-a", _APPROVED_TARGET, b"approved")
        self.repo.add_target("team-a", _OUT_OF_SCOPE_TARGET, b"legacy")
        self.repo.publish()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def new_updater(self) -> Updater:
        return Updater(
            self.metadata_dir,
            _METADATA_URL,
            self.targets_dir,
            _TARGET_URL,
            InMemoryFetcher(self.repo),
            bootstrap=self.repo.serve(Root.type, 1),
        )

    def trusted_set(self, updater: Updater) -> TrustedMetadataSet:
        """Expose the client's verified, in-memory metadata state."""
        return updater._trusted_set

    @staticmethod
    def delegated_role(targets: Targets) -> DelegatedRole:
        """Return the team-a delegation, asserting the expected structure."""
        assert targets.delegations is not None
        assert targets.delegations.roles is not None
        return targets.delegations.roles["team-a"]

    def client_paths(self, updater: Updater) -> list[str]:
        role = self.delegated_role(self.trusted_set(updater).targets)
        assert role.paths is not None
        return role.paths

    def narrow_edit(self) -> None:
        with self.repo.edit_targets() as targets:
            self.delegated_role(targets).paths = _APPROVED_PATHS

    def abort_edit(self) -> None:
        with self.repo.edit_targets() as targets:
            self.delegated_role(targets).paths = _APPROVED_PATHS
            raise AbortEdit("test aborts before close()")


class TestEditView(DelegationScopeTestCase):
    """Assertions about repository state between edit and publish."""

    def test_edit_changes_repository_view_before_publish(self) -> None:
        prior_targets_version = self.repo.targets().version
        prior_snapshot_meta = self.repo.snapshot().meta["targets.json"].version

        self.narrow_edit()

        # The edit view exposes the new scope immediately...
        self.assertEqual(
            self.client_scope(self.repo.targets()), _APPROVED_PATHS
        )
        self.assertEqual(self.repo.targets().version, prior_targets_version + 1)
        # ...while the release view still describes the previous generation.
        self.assertEqual(
            self.repo.snapshot().meta["targets.json"].version,
            prior_snapshot_meta,
        )
        self.assertEqual(
            self.repo.timestamp().snapshot_meta.version,
            self.repo.snapshot().version,
        )

    def test_aborted_edit_leaves_previous_generation_served(self) -> None:
        self.abort_edit()

        # Neither the in-memory view nor the download view changed.
        self.assertEqual(self.client_scope(self.repo.targets()), _TEAM_PATHS)
        self.assertEqual(self.repo.targets().version, 2)
        self.assertEqual(self.repo.snapshot().meta["targets.json"].version, 2)

        updater = self.new_updater()
        updater.refresh()
        self.assertEqual(self.client_paths(updater), _TEAM_PATHS)
        self.assertIsNotNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))

    def test_aborted_edit_after_published_narrowing(self) -> None:
        # Publish the narrowed generation, then abort the next edit: the
        # previously published (narrowed) generation must remain readable.
        self.narrow_edit()
        self.repo.publish()
        self.abort_edit()

        self.assertEqual(
            self.client_scope(self.repo.targets()), _APPROVED_PATHS
        )
        self.assertEqual(self.repo.targets().version, 3)
        updater = self.new_updater()
        updater.refresh()
        self.assertEqual(self.client_paths(updater), _APPROVED_PATHS)
        self.assertIsNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))

    def client_scope(self, targets: Targets) -> list[str]:
        role = self.delegated_role(targets)
        assert role.paths is not None
        return role.paths


class TestClientView(DelegationScopeTestCase):
    """Assertions about what the client trusts after different releases."""

    def test_success_publish_switches_client_scope(self) -> None:
        # Client trusts the original broad scope.
        updater = self.new_updater()
        updater.refresh()
        self.assertEqual(self.client_paths(updater), _TEAM_PATHS)
        self.assertIsNotNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))

        self.narrow_edit()
        self.repo.publish()

        # Drop the locally cached delegated metadata so the next client must
        # fetch and verify the referenced role from the repository.
        cached_role = os.path.join(self.metadata_dir, "team-a.json")
        if os.path.exists(cached_role):
            os.remove(cached_role)

        # A fresh client, starting from the same bootstrap root, accepts the
        # complete release and withholds the now-out-of-scope target.
        updater = self.new_updater()
        updater.refresh()
        self.assertEqual(self.client_paths(updater), _APPROVED_PATHS)
        self.assertIsNotNone(updater.get_targetinfo(_APPROVED_TARGET))
        self.assertIsNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))

        # The approved target lookup really did read and verify the role
        # named by the delegation, not just top-level metadata.
        fetcher = updater._fetcher
        assert isinstance(fetcher, InMemoryFetcher)
        self.assertIn("team-a", fetcher.metadata_requests)

    def test_new_role_key_is_required_after_release(self) -> None:
        """The client verifies the new generation with the delegator's keys."""
        # Rotate the delegated role key as part of a complete release.
        old_signer = self.repo.signer_cache["team-a"][0]
        new_signer = LocalSigner("rotated-team-a")
        with self.repo.edit_targets() as targets:
            role = self.delegated_role(targets)
            role.keyids = [new_signer.public_key.keyid]
            assert targets.delegations is not None
            targets.delegations.keys.pop(old_signer.public_key.keyid, None)
            targets.delegations.keys[new_signer.public_key.keyid] = (
                new_signer.public_key
            )
        self.repo.signer_cache["team-a"] = [new_signer]
        self.repo.publish()

        # A re-signed role that no longer matches the delegator keyids must be
        # rejected: read access is gated by signature verification.
        original = self.repo.serve("team-a")
        unsigned = Metadata[Targets].from_bytes(original)
        unsigned.signatures.clear()
        forged = LocalSigner("untrusted-team-a")
        unsigned.sign(forged)
        self.repo.served["team-a"] = [unsigned]

        # The forged role is only fetched after the top-level snapshot names
        # it, i.e. during a target lookup through the delegation graph.
        updater = self.new_updater()
        with self.assertRaises(UnsignedMetadataError):
            updater.get_targetinfo(_APPROVED_TARGET)

    def test_incomplete_publish_keeps_old_scope(self) -> None:
        """Edit only: clients keep the fully readable previous generation."""
        self.narrow_edit()

        updater = self.new_updater()
        updater.refresh()

        # The served snapshot still references targets v2, so the new
        # delegation scope is not yet authoritative.
        self.assertEqual(self.client_paths(updater), _TEAM_PATHS)
        self.assertIsNotNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))
        self.assertEqual(self.repo.targets().version, 3)
        self.assertEqual(self.repo.snapshot().meta["targets.json"].version, 2)

    def test_half_published_release_is_not_trusted(self) -> None:
        """Snapshot without timestamp must not switch the client's scope."""
        self.narrow_edit()
        self.repo.do_snapshot()
        # Simulate the new snapshot becoming downloadable while timestamp still
        # describes the old one: the client rejects the version mismatch and
        # never loads targets from the new generation.
        self.repo.served["snapshot"] = self.repo.role_cache["snapshot"][-1:]

        updater = self.new_updater()
        with self.assertRaises(BadVersionNumberError):
            updater.refresh()
        self.assertEqual(self.trusted_set(updater)["snapshot"].version, 3)
        self.assertNotIn(Targets.type, self.trusted_set(updater))
        # The rejected snapshot is not persisted as final metadata.
        self.assertFalse(
            os.path.exists(os.path.join(self.metadata_dir, "snapshot.json"))
        )

    def test_narrowing_does_not_remove_target_from_role_metadata(self) -> None:
        """Role metadata keeps both targets; only the delegation changes."""
        self.narrow_edit()
        self.repo.publish()
        targets = self.repo.targets("team-a")
        self.assertIn(_APPROVED_TARGET, targets.targets)
        self.assertIn(_OUT_OF_SCOPE_TARGET, targets.targets)

    def test_client_rejects_role_metadata_outside_new_scope(self) -> None:
        """A role that still lists a target is only trusted within scope."""
        self.narrow_edit()
        self.repo.publish()

        updater = self.new_updater()
        updater.refresh()
        # Even though team-a metadata includes legacy, the delegation to
        # team-a only covers approved paths, so the lookup never enters it.
        self.assertIsNone(updater.get_targetinfo(_OUT_OF_SCOPE_TARGET))
        fetcher = updater._fetcher
        assert isinstance(fetcher, InMemoryFetcher)
        self.assertNotIn("team-a", fetcher.metadata_requests)

    def test_scope_assertions_use_delegation_not_role_content(self) -> None:
        """Client scope is decided by the delegator, not by role contents."""
        self.narrow_edit()
        self.repo.publish()

        updater = self.new_updater()
        updater.refresh()
        targets = self.trusted_set(updater).targets
        self.assertEqual(self.delegated_role(targets).paths, _APPROVED_PATHS)
        # The role metadata was not rewritten to drop the legacy target.
        self.assertIn(_OUT_OF_SCOPE_TARGET, self.repo.targets("team-a").targets)
