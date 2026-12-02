"""Tests for the storage-backed key rotation protocol and demo.

Run from the repository root::

    .venv/bin/python -m pytest key_rotation_demo/test_rotation.py -q
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest

from securesystemslib.exceptions import StorageError
from securesystemslib.signer import CryptoSigner
from securesystemslib.storage import FilesystemBackend, StorageBackendInterface

from key_rotation_demo.rotation import (
    STAGE_AFTER_CONFIRM,
    STAGE_AFTER_POINTER_SWAP,
    STAGE_AFTER_PROMOTE,
    STAGE_AFTER_STAGING,
    FaultyStorageBackend,
    InMemoryBackend,
    KeyBridge,
    KeyRotationStore,
    SimulatedInterruption,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def ed25519_key() -> CryptoSigner:
    return CryptoSigner.generate_ed25519()


def crash_hook(stage: str):
    def hook(actual_stage: str, context: dict[str, Any]) -> None:
        if actual_stage == stage:
            raise SimulatedInterruption(actual_stage, context)

    return hook


@pytest.fixture
def store(tmp_path: Path) -> KeyRotationStore:
    return KeyRotationStore(str(tmp_path / "keystore"))


def test_initialize_material_permissions_and_identity(store: KeyRotationStore) -> None:
    key = ed25519_key()
    state = store.initialize(key)

    assert state.usable is True
    assert state.keyid == key.public_key.keyid
    assert state.generation == "gen-0001"

    private_path = store.private_path("gen-0001")
    assert stat.S_IMODE(os.stat(private_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.generation_dir("gen-0001")).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(store.root).st_mode) == 0o700

    with store.backend.get(private_path) as handle:
        stored_pem = handle.read()
    assert stored_pem == key.private_bytes

    identity = store._get_json(store.identity_path("gen-0001"))
    assert identity["private_pem_sha256"] == __import__("hashlib").sha256(
        key.private_bytes
    ).hexdigest()


def test_happy_rotation_same_bridge_uses_new_key_and_keeps_old_signatures(
    store: KeyRotationStore,
) -> None:
    old_key, new_key = ed25519_key(), ed25519_key()
    store.initialize(old_key)
    bridge = KeyBridge(store)
    payload = b"production payload"

    old_signature = bridge.sign(payload)
    assert old_signature.keyid == old_key.public_key.keyid

    result = store.rotate(new_key)
    assert result.new_keyid == new_key.public_key.keyid
    assert result.confirmation["status"] == "confirmed"
    assert result.confirmation["checks"]["ok"] is True

    new_signature = bridge.sign(payload)
    assert new_signature.keyid == new_key.public_key.keyid
    assert new_signature.keyid != old_signature.keyid

    # Signatures produced before rotation still verify with retained old material.
    store.load_generation_signer("gen-0001").public_key.verify_signature(
        old_signature, payload
    )
    # New signatures verify with the public key read from the new generation.
    store.load_generation_signer(result.generation).public_key.verify_signature(
        new_signature, payload
    )

    pointer = json.loads(Path(store.pointer_path).read_text())
    assert pointer["generation"] == "gen-0002"
    assert pointer["keyid"] == new_key.public_key.keyid
    backup = json.loads(Path(store.pointer_backup_path).read_text())
    assert backup["generation"] == "gen-0001"
    assert Path(store.activated_path(result.rotation_id)).exists()


def test_confirmation_record_bundles_permissions_identity_availability(
    store: KeyRotationStore,
) -> None:
    store.initialize(ed25519_key())
    result = store.rotate(ed25519_key())
    record = store._get_json(store.confirmation_path(result.rotation_id))

    assert set(record["checks"]) == {"ok", "permissions", "identity", "availability"}
    permissions = record["checks"]["permissions"]
    assert permissions["ok"] is True
    by_path = {item["path"]: item for item in permissions["items"]}
    assert by_path[store.private_path("gen-0002")]["mode_octal"] == "0o600"
    assert by_path[store.generation_dir("gen-0002")]["mode_octal"] == "0o700"

    identity = record["checks"]["identity"]
    assert identity["content_hash_matches_record"] is True
    assert identity["keyid_match"] is True
    assert identity["private_public_match"] is True
    assert identity["signer_keyid"] == result.new_keyid

    availability = record["checks"]["availability"]
    assert availability["ok"] is True
    assert availability["verified"] is True
    assert availability["signature_keyid"] == result.new_keyid

    raw_pem = store._get_bytes(store.private_path("gen-0002"))
    assert identity["private_pem_sha256"] == __import__("hashlib").sha256(raw_pem).hexdigest()


@pytest.mark.parametrize(
    "stage, expect_generation_quarantined",
    [
        (STAGE_AFTER_STAGING, False),
        (STAGE_AFTER_PROMOTE, True),
        (STAGE_AFTER_CONFIRM, False),
    ],
)
def test_interrupted_pre_switch_stages_keep_original_bridge(
    store: KeyRotationStore, stage: str, expect_generation_quarantined: bool
) -> None:
    old_key, new_key = ed25519_key(), ed25519_key()
    old_kid = old_key.public_key.keyid
    new_kid = new_key.public_key.keyid
    store.initialize(old_key)

    with pytest.raises(SimulatedInterruption) as exc_info:
        store.rotate(new_key, crash_hook=crash_hook(stage))
    rotation_id = exc_info.value.context["rotation_id"]
    generation = exc_info.value.context["generation"]

    restarted = KeyRotationStore(store.root)
    report = restarted.recover(policy="safe")

    probe = KeyBridge(restarted).sign(b"recovery probe")
    assert probe.keyid == old_kid
    active = restarted.resolve_active()
    assert active.generation == "gen-0001"
    assert active.usable is True

    if stage == STAGE_AFTER_STAGING:
        assert rotation_id in report.aborted_rotations
        assert not restarted.exists(restarted.staging_private_path(rotation_id))
        assert not restarted.exists(restarted.private_path(generation))
    elif stage == STAGE_AFTER_PROMOTE:
        assert rotation_id in report.aborted_rotations
        assert not restarted.exists(restarted.private_path(generation))
        assert not restarted.exists(restarted.public_path(generation))
        assert expect_generation_quarantined
    else:
        # Confirmation is complete but the pointer never switched: safe recovery
        # keeps the old key and exposes the rotation for explicit activation.
        assert rotation_id in report.pending_activations
        assert restarted.exists(restarted.confirmation_path(rotation_id))
        new_active = restarted.activate_pending(rotation_id)
        assert new_active.generation == generation
        assert new_active.keyid == new_kid
        assert KeyBridge(restarted).sign(b"after activation").keyid == new_kid
        restarted.load_generation_signer(generation).public_key.verify_signature(
            KeyBridge(restarted).sign(b"verify after activation"), b"verify after activation"
        )


def test_interruption_after_pointer_swap_rolls_forward_to_new_key(
    store: KeyRotationStore,
) -> None:
    old_key, new_key = ed25519_key(), ed25519_key()
    store.initialize(old_key)

    with pytest.raises(SimulatedInterruption) as exc_info:
        store.rotate(new_key, crash_hook=crash_hook(STAGE_AFTER_POINTER_SWAP))
    rotation_id = exc_info.value.context["rotation_id"]
    generation = exc_info.value.context["generation"]

    restarted = KeyRotationStore(store.root)
    report = restarted.recover()

    assert rotation_id in report.recovered_activations
    assert report.rolled_back is False
    active = restarted.resolve_active()
    assert active.generation == generation
    assert active.keyid == new_key.public_key.keyid
    assert active.usable is True
    assert Path(restarted.activated_path(rotation_id)).exists()

    signature = KeyBridge(restarted).sign(b"post-crash payload")
    assert signature.keyid == new_key.public_key.keyid
    restarted.load_generation_signer(generation).public_key.verify_signature(
        signature, b"post-crash payload"
    )


def test_recover_sweeps_orphan_pointer_temp_files(store: KeyRotationStore) -> None:
    key = ed25519_key()
    state = store.initialize(key)
    stale_tmp = store.temp_pointer_path("rot-deadbeef")
    store._put_json(stale_tmp, store._make_pointer("gen-0001", state.keyid, "rot-deadbeef"))
    assert store.exists(stale_tmp)

    report = KeyRotationStore(store.root).recover()

    assert not store.exists(stale_tmp)
    assert any("active.json.tmp-" in path for path in report.cleaned_paths)
    assert KeyBridge(KeyRotationStore(store.root)).sign(b"ok").keyid == key.public_key.keyid


def test_tampered_active_material_triggers_backup_rollback(
    store: KeyRotationStore,
) -> None:
    old_key, new_key = ed25519_key(), ed25519_key()
    old_kid = old_key.public_key.keyid
    store.initialize(old_key)

    with pytest.raises(SimulatedInterruption) as exc_info:
        store.rotate(new_key, crash_hook=crash_hook(STAGE_AFTER_POINTER_SWAP))
    generation = exc_info.value.context["generation"]

    FilesystemBackend().put(
        __import__("io").BytesIO(b"-----BEGIN PRIVATE KEY-----\nCORRUPT\n"),
        store.private_path(generation),
        restrict=True,
    )

    restarted = KeyRotationStore(store.root)
    report = restarted.recover()

    assert report.rolled_back is True
    active = restarted.resolve_active()
    assert active.generation == "gen-0001"
    assert active.keyid == old_kid
    assert active.usable is True
    signature = KeyBridge(restarted).sign(b"rollback payload")
    assert signature.keyid == old_kid
    restarted.load_generation_signer("gen-0001").public_key.verify_signature(
        signature, b"rollback payload"
    )


def test_partial_storage_write_failure_leaves_old_bridge_usable(tmp_path: Path) -> None:
    root = tmp_path / "partial-keystore"
    faulty = FaultyStorageBackend(
        FilesystemBackend(),
        partial_predicate=lambda path: path.endswith(os.path.join("staging", "private.pem")),
        partial_bytes=40,
    )
    store = KeyRotationStore(str(root), backend=faulty)
    old_key, new_key = ed25519_key(), ed25519_key()
    old_kid = old_key.public_key.keyid
    store.initialize(old_key)

    with pytest.raises(StorageError):
        store.rotate(new_key)

    partial = list(root.rglob(os.path.join("staging", "private.pem")))
    assert partial and partial[0].stat().st_size == 40

    restarted = KeyRotationStore(str(root))
    report = restarted.recover()
    assert report.aborted_rotations
    assert KeyBridge(restarted).sign(b"after enospc").keyid == old_kid
    assert not list(root.rglob(os.path.join("staging", "private.pem")))


def test_inmemory_backend_runs_same_protocol() -> None:
    backend = InMemoryBackend()
    store = KeyRotationStore("/mem/kr-compat", backend=backend)
    keys = [ed25519_key() for _ in range(3)]
    kids = [key.public_key.keyid for key in keys]

    store.initialize(keys[0])
    assert KeyBridge(store).sign(b"m0").keyid == kids[0]

    store.rotate(keys[1])
    assert KeyBridge(store).sign(b"m1").keyid == kids[1]

    restarted = KeyRotationStore("/mem/kr-compat", backend=backend)
    with pytest.raises(SimulatedInterruption) as exc_info:
        restarted.rotate(keys[2], crash_hook=crash_hook(STAGE_AFTER_CONFIRM))
    crashed_rid = exc_info.value.context["rotation_id"]

    report = restarted.recover()
    assert KeyBridge(restarted).sign(b"m2-safe").keyid == kids[1]
    assert crashed_rid in report.pending_activations
    active = restarted.activate_pending(crashed_rid)
    assert active.keyid == kids[2]
    assert KeyBridge(restarted).sign(b"m2").keyid == kids[2]

    assert backend.get_mode("/mem/kr-compat/keys/gen-0003/private.pem") == 0o600
    assert backend.get_mode("/mem/kr-compat/keys/gen-0003") == 0o700


class RecordingBackend(StorageBackendInterface):
    """Wrap FilesystemBackend and record every ``get`` path."""

    def __init__(self) -> None:
        self._inner = FilesystemBackend()
        self.get_paths: list[str] = []

    @contextmanager
    def get(self, filepath: str) -> Iterator[Any]:
        self.get_paths.append(filepath)
        with self._inner.get(filepath) as handle:
            yield handle

    def put(self, fileobj: Any, filepath: str, restrict: bool | None = False) -> None:
        self._inner.put(fileobj, filepath, restrict=restrict)

    def remove(self, filepath: str) -> None:
        self._inner.remove(filepath)

    def getsize(self, filepath: str) -> int:
        return self._inner.getsize(filepath)

    def create_folder(self, filepath: str) -> None:
        self._inner.create_folder(filepath)

    def list_folder(self, filepath: str) -> list[str]:
        return self._inner.list_folder(filepath)


def test_bridge_reads_key_material_through_storage_interface(tmp_path: Path) -> None:
    backend = RecordingBackend()
    store = KeyRotationStore(str(tmp_path / "recorded"), backend=backend)
    key = ed25519_key()
    store.initialize(key)
    backend.get_paths.clear()

    KeyBridge(store).sign(b"read-path check")

    assert any(path.endswith(os.path.join("keys", "gen-0001", "private.pem")) for path in backend.get_paths)
    assert any(path.endswith(os.path.join("keys", "gen-0001", "public.json")) for path in backend.get_paths)


def test_inspect_state_is_json_serializable_for_audit(store: KeyRotationStore) -> None:
    store.initialize(ed25519_key())
    store.rotate(ed25519_key())
    snapshot = store.inspect_state()
    encoded = json.dumps(snapshot, ensure_ascii=False)
    assert "gen-0002" in encoded
    assert snapshot["active"]["usable"] is True
    assert len(snapshot["generations"]) == 2
    assert snapshot["rotations"][0]["has_confirmation"] is True


def test_demo_script_runs_end_to_end() -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    completed = subprocess.run(
        [sys.executable, "-m", "key_rotation_demo.demo"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr[-4000:]
    assert "[FATAL]" not in completed.stdout
    match = re.search(r"检查结果:\s*(\d+)/(\d+)\s*通过", completed.stdout)
    assert match is not None
    passed, total = int(match.group(1)), int(match.group(2))
    assert passed == total and total >= 30
    for required in (
        "场景 1",
        "场景 2",
        "场景 3",
        "场景 4",
        "场景 5",
        "2d-after-pointer-swap",
        "InMemoryBackend",
    ):
        assert required in completed.stdout
