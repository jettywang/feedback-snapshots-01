"""Crash-safe, reviewable rotation for file-type signing keys.

The update path is built exclusively on
``securesystemslib.storage.StorageBackendInterface``: key material and update
records are written with ``put(..., restrict=True)`` and read with ``get()``.
The production backend is ``FilesystemBackend``; the same protocol runs
against any storage implementation (see :class:`InMemoryBackend`).

On-disk layout under the keystore root::

    active.json                    # committed pointer -> active generation
    active.json.bak                # previous pointer (atomic rollback source)
    active.json.tmp-<rotation_id>  # transient pointer temp (sweep on recover)
    keys/<generation>/
        private.pem                # PKCS#8 PEM private key, mode 0600
        public.json                # SSlibKey serialization + keyid
        identity.json              # content identity (SHA-256 of the PEM)
    rotations/<rotation_id>/
        request.json               # rotation intent
        staging/private.pem        # staged new material (mode 0600)
        confirmation.json           # ONE record: permissions+identity+availability
        activated.json             # marker written after the pointer switch

The three acceptance properties are confirmed together in
``confirmation.json``: actual permission bits, content identity
(hash + keyid + private/public match of the signer loaded from stored bytes)
and live availability (sign/verify round-trip).  The pointer switch is the
only commit step and is atomic on a filesystem (``os.replace`` + directory
fsync).  A fresh :meth:`KeyRotationStore.recover` instance reconciles any
interrupted state: the old generation and pointer are never overwritten in
place, so the stable :class:`KeyBridge` keeps signing with the original key.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib.exceptions import StorageError
from securesystemslib.signer import CryptoSigner, SSlibKey, Signature
from securesystemslib.storage import FilesystemBackend, StorageBackendInterface

# Crash-injection stage names (see KeyRotationStore.rotate crash_hook).
STAGE_AFTER_REQUEST = "after-request"
STAGE_AFTER_STAGING = "after-staging"
STAGE_AFTER_PROMOTE = "after-promote"
STAGE_AFTER_CONFIRM = "after-confirm"
STAGE_BEFORE_POINTER_SWAP = "before-pointer-swap"
STAGE_AFTER_POINTER_SWAP = "after-pointer-swap"

PRIVATE_KEY_MODE = 0o600
KEYSTORE_DIR_MODE = 0o700

CrashHook = Callable[[str, dict[str, Any]], None]


def now_iso() -> str:
    """Return a UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-serializable object to deterministic UTF-8 bytes."""
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )


class RotationError(RuntimeError):
    """Base class for rotation protocol failures."""


class RotationVerificationError(RotationError):
    """Raised when a new generation fails the unified confirmation."""

    def __init__(self, message: str, checks: dict[str, Any]):
        super().__init__(message)
        self.checks = checks


class SimulatedInterruption(RuntimeError):
    """Simulate a process kill at a named rotation stage."""

    def __init__(self, stage: str, context: dict[str, Any] | None = None):
        self.stage = stage
        self.context = context or {}
        super().__init__(f"simulated interruption at stage '{stage}'")


@dataclass
class ActiveKeyState:
    """Resolved, verified state of the key the bridge would use."""

    root: str
    backend: str
    pointer_exists: bool
    pointer: dict[str, Any] | None
    generation: str | None
    keyid: str | None
    private_sha256: str | None
    private_mode: int | None
    dir_mode: int | None
    usable: bool
    verified: bool
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RotationResult:
    """Outcome of a successful (or fully confirmed) rotation."""

    rotation_id: str
    generation: str
    old_keyid: str | None
    new_keyid: str
    confirmation: dict[str, Any]
    active: ActiveKeyState


@dataclass
class RecoveryReport:
    """Result of reconciling a keystore after an interruption."""

    active: ActiveKeyState
    actions: list[str] = field(default_factory=list)
    cleaned_paths: list[str] = field(default_factory=list)
    aborted_rotations: list[str] = field(default_factory=list)
    quarantined_paths: list[str] = field(default_factory=list)
    recovered_activations: list[str] = field(default_factory=list)
    pending_activations: list[str] = field(default_factory=list)
    auto_activated: list[str] = field(default_factory=list)
    rolled_back: bool = False


class InMemoryBackend(StorageBackendInterface):
    """In-memory ``StorageBackendInterface`` implementation for compatibility
    testing and demonstrations that do not touch the filesystem."""

    def __init__(self) -> None:
        self._files: dict[str, bytes] = {}
        self._modes: dict[str, int] = {}
        self._dirs: set[str] = set()

    @contextmanager
    def get(self, filepath: str) -> Iterator[Any]:
        if filepath not in self._files:
            raise StorageError(f"Can't open {filepath}")
        yield io.BytesIO(self._files[filepath])

    def put(self, fileobj: Any, filepath: str, restrict: bool | None = False) -> None:
        if not fileobj.closed:
            fileobj.seek(0)
        self._files[filepath] = fileobj.read()
        self._modes[filepath] = PRIVATE_KEY_MODE if restrict else 0o644

    def remove(self, filepath: str) -> None:
        if filepath not in self._files:
            raise StorageError(f"Can't remove file {filepath}")
        del self._files[filepath]
        self._modes.pop(filepath, None)

    def getsize(self, filepath: str) -> int:
        if filepath not in self._files:
            raise StorageError(f"Can't access file {filepath}")
        return len(self._files[filepath])

    def create_folder(self, filepath: str) -> None:
        self._dirs.add(filepath)
        self._modes[filepath] = KEYSTORE_DIR_MODE

    def list_folder(self, filepath: str) -> list[str]:
        prefix = filepath.rstrip("/") + "/"
        names: set[str] = set()
        for entry in [*self._files, *self._dirs]:
            if entry == filepath or not entry.startswith(prefix):
                continue
            names.add(entry[len(prefix) :].split("/", 1)[0])
        return sorted(names)

    def get_mode(self, filepath: str) -> int | None:
        return self._modes.get(filepath)

    def chmod(self, filepath: str, mode: int) -> None:
        self._modes[filepath] = mode


class FaultyStorageBackend(StorageBackendInterface):
    """Storage backend wrapper that injects failures for demonstration/tests.

    ``fail_predicate`` makes ``put`` raise :class:`StorageError` before writing.
    ``partial_predicate`` wraps the written stream so the underlying filesystem
    backend observes a mid-write ``OSError`` (simulated ENOSPC), leaving a
    truncated file behind.
    """

    def __init__(
        self,
        inner: StorageBackendInterface,
        *,
        fail_predicate: Callable[[str], bool] | None = None,
        partial_predicate: Callable[[str], bool] | None = None,
        partial_bytes: int = 40,
    ) -> None:
        self._inner = inner
        self._fail_predicate = fail_predicate
        self._partial_predicate = partial_predicate
        self._partial_bytes = partial_bytes

    @contextmanager
    def get(self, filepath: str) -> Iterator[Any]:
        with self._inner.get(filepath) as file_object:
            yield file_object

    def put(self, fileobj: Any, filepath: str, restrict: bool | None = False) -> None:
        if self._fail_predicate is not None and self._fail_predicate(filepath):
            raise StorageError(f"injected storage failure on put: {filepath}")

        if self._partial_predicate is not None and self._partial_predicate(filepath):
            if not fileobj.closed:
                fileobj.seek(0)
            payload = fileobj.read()
            limit = self._partial_bytes

            class _TruncatedStream(io.BytesIO):
                def __init__(self, data: bytes, cutoff: int) -> None:
                    super().__init__(data)
                    self._sent = 0
                    self._cutoff = cutoff

                def read(self, size: int = -1) -> bytes:  # type: ignore[override]
                    if self._sent >= self._cutoff:
                        raise OSError("simulated disk full mid-write (ENOSPC)")
                    wanted = len(self.getvalue()) - self._sent if size < 0 else size
                    chunk = super().read(min(wanted, self._cutoff - self._sent))
                    self._sent += len(chunk)
                    return chunk

            self._inner.put(_TruncatedStream(payload, limit), filepath, restrict=restrict)
            return

        self._inner.put(fileobj, filepath, restrict=restrict)

    def remove(self, filepath: str) -> None:
        self._inner.remove(filepath)

    def getsize(self, filepath: str) -> int:
        return self._inner.getsize(filepath)

    def create_folder(self, filepath: str) -> None:
        self._inner.create_folder(filepath)

    def list_folder(self, filepath: str) -> list[str]:
        return self._inner.list_folder(filepath)

    def get_mode(self, filepath: str) -> int | None:
        getter = getattr(self._inner, "get_mode", None)
        if callable(getter):
            return getter(filepath)
        if isinstance(self._inner, FilesystemBackend):
            try:
                return stat.S_IMODE(os.stat(filepath).st_mode)
            except OSError:
                return None
        return None

    def chmod(self, filepath: str, mode: int) -> None:
        setter = getattr(self._inner, "chmod", None)
        if callable(setter):
            setter(filepath, mode)
        elif isinstance(self._inner, FilesystemBackend):
            os.chmod(filepath, mode)


class KeyRotationStore:
    """Storage-backed key rotation protocol with crash recovery."""

    PRIVATE_NAME = "private.pem"
    PUBLIC_NAME = "public.json"
    IDENTITY_NAME = "identity.json"
    REQUEST_NAME = "request.json"
    CONFIRMATION_NAME = "confirmation.json"
    ACTIVATED_NAME = "activated.json"
    POINTER_NAME = "active.json"
    POINTER_BACKUP_NAME = "active.json.bak"
    KEYS_DIRNAME = "keys"
    ROTATIONS_DIRNAME = "rotations"
    STAGING_DIRNAME = "staging"

    def __init__(
        self,
        root: str,
        backend: StorageBackendInterface | None = None,
    ) -> None:
        self.root = root
        self.backend: StorageBackendInterface = backend or FilesystemBackend()

        self.backend.create_folder(self.root)
        self._harden_dir(self.root)
        self.backend.create_folder(self.keys_dir)
        self._harden_dir(self.keys_dir)
        self.backend.create_folder(self.rotations_dir)
        self._harden_dir(self.rotations_dir)

    # -- path layout -------------------------------------------------------

    @property
    def keys_dir(self) -> str:
        return os.path.join(self.root, self.KEYS_DIRNAME)

    @property
    def rotations_dir(self) -> str:
        return os.path.join(self.root, self.ROTATIONS_DIRNAME)

    @property
    def pointer_path(self) -> str:
        return os.path.join(self.root, self.POINTER_NAME)

    @property
    def pointer_backup_path(self) -> str:
        return os.path.join(self.root, self.POINTER_BACKUP_NAME)

    def generation_dir(self, generation: str) -> str:
        return os.path.join(self.keys_dir, generation)

    def private_path(self, generation: str) -> str:
        return os.path.join(self.generation_dir(generation), self.PRIVATE_NAME)

    def public_path(self, generation: str) -> str:
        return os.path.join(self.generation_dir(generation), self.PUBLIC_NAME)

    def identity_path(self, generation: str) -> str:
        return os.path.join(self.generation_dir(generation), self.IDENTITY_NAME)

    def rotation_dir(self, rotation_id: str) -> str:
        return os.path.join(self.rotations_dir, rotation_id)

    def request_path(self, rotation_id: str) -> str:
        return os.path.join(self.rotation_dir(rotation_id), self.REQUEST_NAME)

    def confirmation_path(self, rotation_id: str) -> str:
        return os.path.join(self.rotation_dir(rotation_id), self.CONFIRMATION_NAME)

    def activated_path(self, rotation_id: str) -> str:
        return os.path.join(self.rotation_dir(rotation_id), self.ACTIVATED_NAME)

    def staging_dir(self, rotation_id: str) -> str:
        return os.path.join(self.rotation_dir(rotation_id), self.STAGING_DIRNAME)

    def staging_private_path(self, rotation_id: str) -> str:
        return os.path.join(self.staging_dir(rotation_id), self.PRIVATE_NAME)

    def temp_pointer_path(self, rotation_id: str) -> str:
        return os.path.join(self.root, f"{self.POINTER_NAME}.tmp-{rotation_id}")

    # -- storage-interface primitives -------------------------------------

    def _filesystem_backend(self) -> FilesystemBackend | None:
        """Return the concrete FilesystemBackend behind wrappers, if any."""
        backend: Any = self.backend
        seen: set[int] = set()
        while isinstance(backend, StorageBackendInterface) and id(backend) not in seen:
            seen.add(id(backend))
            if isinstance(backend, FilesystemBackend):
                return backend
            backend = getattr(backend, "_inner", None)
        return None

    def _mode(self, path: str) -> int | None:
        if self._filesystem_backend() is not None:
            try:
                return stat.S_IMODE(os.stat(path).st_mode)
            except OSError:
                return None
        getter = getattr(self.backend, "get_mode", None)
        if callable(getter):
            return getter(path)
        return None

    def _chmod(self, path: str, mode: int) -> None:
        if self._filesystem_backend() is not None:
            try:
                os.chmod(path, mode)
            except OSError:
                pass
            return
        setter = getattr(self.backend, "chmod", None)
        if callable(setter):
            setter(path, mode)

    def _harden_dir(self, path: str) -> None:
        self._chmod(path, KEYSTORE_DIR_MODE)

    def _harden_private(self, path: str) -> None:
        self._chmod(path, PRIVATE_KEY_MODE)

    def _put_bytes(self, path: str, data: bytes, *, restrict: bool = True) -> None:
        self.backend.put(io.BytesIO(data), path, restrict=restrict)

    def _get_bytes(self, path: str) -> bytes:
        with self.backend.get(path) as file_object:
            return file_object.read()

    def _put_json(self, path: str, obj: Any, *, restrict: bool = True) -> None:
        self._put_bytes(path, json_bytes(obj), restrict=restrict)

    def _get_json(self, path: str) -> Any:
        return json.loads(self._get_bytes(path).decode("utf-8"))

    def _read_json_or_none(self, path: str) -> Any:
        try:
            return self._get_json(path)
        except (StorageError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    def exists(self, path: str) -> bool:
        try:
            self.backend.getsize(path)
            return True
        except StorageError:
            return False

    def _remove(self, path: str) -> None:
        try:
            self.backend.remove(path)
        except StorageError:
            pass

    def _list(self, path: str) -> list[str]:
        try:
            return self.backend.list_folder(path)
        except StorageError:
            return []

    def _fsync_directory(self, path: str) -> None:
        if self._filesystem_backend() is None:
            return
        try:
            descriptor = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def _commit_replace(self, source: str, destination: str) -> None:
        """Atomically commit ``source`` over ``destination`` where possible.

        A filesystem backend gets ``os.replace`` plus a directory fsync.  For
        other backends the interface ``put`` is the commit operation.
        """
        if self._filesystem_backend() is not None:
            os.replace(source, destination)
            self._fsync_directory(os.path.dirname(destination))
            return
        self._put_bytes(destination, self._get_bytes(source), restrict=True)
        self._remove(source)

    # -- sequence allocation ---------------------------------------------

    def _next_generation_seq(self) -> int:
        sequences = []
        for name in self._list(self.keys_dir):
            if name.startswith("gen-") and name.rsplit("-", 1)[-1].isdigit():
                sequences.append(int(name.rsplit("-", 1)[-1]))
        return max(sequences) + 1 if sequences else 1

    def _next_rotation_seq(self) -> int:
        sequences = []
        for name in self._list(self.rotations_dir):
            parts = name.split("-")
            if len(parts) >= 2 and parts[0] == "rot" and parts[1].isdigit():
                sequences.append(int(parts[1]))
        return max(sequences) + 1 if sequences else 1

    @staticmethod
    def _crash(hook: CrashHook | None, stage: str, context: dict[str, Any]) -> None:
        if hook is not None:
            hook(stage, context)

    # -- material writing and verification -------------------------------

    def _write_generation(
        self,
        generation: str,
        signer: CryptoSigner,
        *,
        private_pem: bytes | None = None,
    ) -> dict[str, Any]:
        """Write an immutable generation's material through the backend."""
        generation_dir = self.generation_dir(generation)
        self.backend.create_folder(generation_dir)
        self._harden_dir(generation_dir)

        pem = private_pem if private_pem is not None else signer.private_bytes
        private_path = self.private_path(generation)
        self._put_bytes(private_path, pem, restrict=True)
        self._harden_private(private_path)

        public_record = {
            "keyid": signer.public_key.keyid,
            "key": signer.public_key.to_dict(),
        }
        self._put_json(self.public_path(generation), public_record, restrict=True)

        identity = {
            "generation": generation,
            "keyid": signer.public_key.keyid,
            "keytype": signer.public_key.keytype,
            "scheme": signer.public_key.scheme,
            "encoding": "PEM/PKCS8",
            "private_pem_sha256": sha256_hex(pem),
            "created_at": now_iso(),
        }
        self._put_json(self.identity_path(generation), identity, restrict=True)
        return identity

    def _verify_generation(
        self,
        generation: str,
        challenge: bytes | None = None,
    ) -> dict[str, Any]:
        """Confirm permissions, content identity and signing availability.

        All key bytes are read through the storage backend; the signer is
        constructed from those exact bytes, so the check verifies the material
        the bridge will actually read.
        """
        private_path = self.private_path(generation)
        generation_dir = self.generation_dir(generation)

        permission_items: list[dict[str, Any]] = []
        for target, expected_mode, kind in (
            (self.root, KEYSTORE_DIR_MODE, "directory"),
            (generation_dir, KEYSTORE_DIR_MODE, "directory"),
            (private_path, PRIVATE_KEY_MODE, "file"),
        ):
            mode = self._mode(target)
            ok = mode == expected_mode
            permission_items.append(
                {
                    "path": target,
                    "kind": kind,
                    "mode": mode,
                    "mode_octal": oct(mode) if mode is not None else None,
                    "expected_mode_octal": oct(expected_mode),
                    "ok": ok,
                }
            )
        permissions_ok = all(item["ok"] for item in permission_items)

        identity: dict[str, Any] = {"generation": generation, "ok": False}
        availability: dict[str, Any] = {"ok": False}

        try:
            pem = self._get_bytes(private_path)
        except StorageError as exc:
            identity["error"] = f"private material unreadable via storage backend: {exc}"
            return {
                "ok": False,
                "permissions": {"items": permission_items, "ok": permissions_ok},
                "identity": identity,
                "availability": availability,
            }

        private_sha = sha256_hex(pem)
        identity["private_pem_sha256"] = private_sha
        identity_record = self._read_json_or_none(self.identity_path(generation)) or {}
        public_record = self._read_json_or_none(self.public_path(generation))
        stored_keyid = public_record.get("keyid") if public_record else None
        identity["stored_keyid"] = stored_keyid
        identity["identity_record_sha256"] = identity_record.get("private_pem_sha256")
        identity["content_hash_matches_record"] = (
            identity_record.get("private_pem_sha256") == private_sha
        )

        signer: CryptoSigner | None = None
        try:
            private_key = load_pem_private_key(pem, password=None)
            if public_record is not None:
                public_key = SSlibKey.from_dict(stored_keyid, public_record["key"])
                signer = CryptoSigner(private_key, public_key)
            else:
                signer = CryptoSigner(private_key)
            loaded_keyid = signer.public_key.keyid
            identity["signer_keyid"] = loaded_keyid
            identity["keytype"] = signer.public_key.keytype
            identity["scheme"] = signer.public_key.scheme
            identity["keyid_match"] = (
                loaded_keyid == stored_keyid
                and identity_record.get("keyid") == loaded_keyid
            )
            identity["private_public_match"] = True
        except Exception as exc:  # noqa: BLE001 - report any material/load failure
            identity["error"] = f"{type(exc).__name__}: {exc}"
            identity["keyid_match"] = False
            identity["private_public_match"] = False

        identity["ok"] = bool(
            identity.get("keyid_match")
            and identity["content_hash_matches_record"]
            and "error" not in identity
        )

        if signer is not None:
            challenge_bytes = challenge or f"kr-availability:{generation}:{now_iso()}".encode()
            try:
                signature: Signature = signer.sign(challenge_bytes)
                signer.public_key.verify_signature(signature, challenge_bytes)
                availability = {
                    "ok": signature.keyid == identity.get("signer_keyid"),
                    "verified": True,
                    "challenge_sha256": sha256_hex(challenge_bytes),
                    "signature_keyid": signature.keyid,
                    "signature_scheme": signer.public_key.scheme,
                }
            except Exception as exc:  # noqa: BLE001 - availability must be explicit
                availability = {
                    "ok": False,
                    "verified": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }

        return {
            "ok": permissions_ok and identity["ok"] and availability["ok"],
            "permissions": {"items": permission_items, "ok": permissions_ok},
            "identity": identity,
            "availability": availability,
        }

    # -- pointer -----------------------------------------------------------

    @staticmethod
    def _make_pointer(
        generation: str,
        keyid: str,
        rotation_id: str | None,
    ) -> dict[str, Any]:
        return {
            "version": 1,
            "generation": generation,
            "keyid": keyid,
            "rotation_id": rotation_id,
            "committed_at": now_iso(),
        }

    def _read_pointer(self) -> tuple[bytes | None, dict[str, Any] | None]:
        if not self.exists(self.pointer_path):
            return None, None
        raw = self._get_bytes(self.pointer_path)
        try:
            return raw, json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return raw, None

    def _backup_pointer(self) -> bool:
        if self.exists(self.pointer_path):
            self._put_bytes(
                self.pointer_backup_path,
                self._get_bytes(self.pointer_path),
                restrict=True,
            )
            return True
        return False

    def _write_activated_marker(self, confirmation: dict[str, Any], *, recovered: bool = False) -> None:
        rotation_id = confirmation["rotation_id"]
        self._put_json(
            self.activated_path(rotation_id),
            {
                "rotation_id": rotation_id,
                "generation": confirmation["generation"],
                "keyid": confirmation.get("keyid"),
                "activated_at": now_iso(),
                "recovered_after_interruption": recovered,
            },
            restrict=True,
        )

    def resolve_active(self, *, verify: bool = True) -> ActiveKeyState:
        """Resolve the active pointer and optionally verify the material."""
        pointer_exists = self.exists(self.pointer_path)
        _raw, pointer = self._read_pointer()
        if pointer is None:
            return ActiveKeyState(
                root=self.root,
                backend=type(self.backend).__name__,
                pointer_exists=pointer_exists,
                pointer=None,
                generation=None,
                keyid=None,
                private_sha256=None,
                private_mode=None,
                dir_mode=None,
                usable=False,
                verified=False,
                reason="active.json missing or not valid JSON",
            )

        generation = pointer.get("generation")
        keyid = pointer.get("keyid")
        state = ActiveKeyState(
            root=self.root,
            backend=type(self.backend).__name__,
            pointer_exists=True,
            pointer=pointer,
            generation=generation,
            keyid=keyid,
            private_sha256=None,
            private_mode=self._mode(self.private_path(generation)) if generation else None,
            dir_mode=self._mode(self.generation_dir(generation)) if generation else None,
            usable=False,
            verified=verify,
        )
        if not generation:
            state.reason = "active.json has no generation"
            return state

        if self.exists(self.private_path(generation)):
            state.private_sha256 = sha256_hex(self._get_bytes(self.private_path(generation)))

        if verify:
            checks = self._verify_generation(generation)
            state.usable = bool(checks["ok"])
            if not state.usable:
                reasons = []
                if not checks["permissions"]["ok"]:
                    reasons.append("permissions")
                if not checks["identity"]["ok"]:
                    reasons.append(f"identity: {checks['identity'].get('error', 'mismatch')}")
                if not checks["availability"]["ok"]:
                    reasons.append(f"availability: {checks['availability'].get('error', 'failed')}")
                state.reason = "; ".join(reasons)
        else:
            state.usable = self.exists(self.private_path(generation))
            state.reason = "" if state.usable else "private material missing"
        return state

    def load_generation_signer(self, generation: str) -> CryptoSigner:
        """Load a signer from a generation's stored material via the backend."""
        pem = self._get_bytes(self.private_path(generation))
        private_key = load_pem_private_key(pem, password=None)
        public_record = self._read_json_or_none(self.public_path(generation))
        if public_record is not None:
            public_key = SSlibKey.from_dict(public_record["keyid"], public_record["key"])
            return CryptoSigner(private_key, public_key)
        return CryptoSigner(private_key)

    def load_active_signer(self) -> tuple[CryptoSigner, ActiveKeyState]:
        """Load the signer for the currently committed active generation."""
        state = self.resolve_active(verify=True)
        if not state.usable or not state.generation:
            raise RotationError(f"no usable active key: {state.reason}")
        return self.load_generation_signer(state.generation), state

    # -- lifecycle ---------------------------------------------------------

    def initialize(self, signer: CryptoSigner, *, generation: str = "gen-0001") -> ActiveKeyState:
        """Bootstrap the keystore with the original (bridge) key."""
        if self.exists(self.pointer_path):
            raise RotationError(f"keystore already initialized: {self.pointer_path}")
        self._write_generation(generation, signer)
        checks = self._verify_generation(generation)
        if not checks["ok"]:
            raise RotationVerificationError("initial key failed unified confirmation", checks)
        pointer = self._make_pointer(generation, signer.public_key.keyid, None)
        self._put_json(self.pointer_path, pointer, restrict=True)
        return self.resolve_active()

    def rotate(
        self,
        new_signer: CryptoSigner,
        *,
        crash_hook: CrashHook | None = None,
        challenge: bytes | None = None,
    ) -> RotationResult:
        """Rotate to ``new_signer`` through the full reviewable update path.

        Raises :class:`SimulatedInterruption` when a crash hook fires and
        :class:`RotationVerificationError` if confirmation fails.  On any
        failure the previously committed pointer and generation remain valid.
        """
        current = self.resolve_active(verify=False)
        if not current.pointer or not current.generation:
            raise RotationError("keystore has no active pointer; call initialize() first")

        old_keyid = current.keyid
        rotation_id = f"rot-{self._next_rotation_seq():04d}-{uuid.uuid4().hex[:8]}"
        generation = f"gen-{self._next_generation_seq():04d}"

        rotation_directory = self.rotation_dir(rotation_id)
        staging_directory = self.staging_dir(rotation_id)
        self.backend.create_folder(rotation_directory)
        self._harden_dir(rotation_directory)
        self.backend.create_folder(staging_directory)
        self._harden_dir(staging_directory)

        request = {
            "rotation_id": rotation_id,
            "generation": generation,
            "old_generation": current.generation,
            "old_keyid": old_keyid,
            "new_keyid": new_signer.public_key.keyid,
            "created_at": now_iso(),
            "stage": "requested",
        }
        self._put_json(self.request_path(rotation_id), request, restrict=True)
        self._crash(crash_hook, STAGE_AFTER_REQUEST, {"rotation_id": rotation_id, "generation": generation})

        staged_private = self.staging_private_path(rotation_id)
        self._put_bytes(staged_private, new_signer.private_bytes, restrict=True)
        self._harden_private(staged_private)
        self._crash(
            crash_hook,
            STAGE_AFTER_STAGING,
            {
                "rotation_id": rotation_id,
                "generation": generation,
                "staging_path": staged_private,
            },
        )

        # Promote through the storage interface: read staged bytes with get()
        # and write the immutable generation with put(restrict=True).
        staged_pem = self._get_bytes(staged_private)
        self._write_generation(generation, new_signer, private_pem=staged_pem)
        self._crash(
            crash_hook,
            STAGE_AFTER_PROMOTE,
            {"rotation_id": rotation_id, "generation": generation},
        )

        checks = self._verify_generation(generation, challenge=challenge)
        if not checks["ok"]:
            raise RotationVerificationError(
                f"new generation {generation} failed unified confirmation", checks
            )

        confirmation = {
            "rotation_id": rotation_id,
            "generation": generation,
            "keyid": new_signer.public_key.keyid,
            "created_at": now_iso(),
            "status": "confirmed",
            "checks": checks,
        }
        self._put_json(self.confirmation_path(rotation_id), confirmation, restrict=True)
        self._crash(
            crash_hook,
            STAGE_AFTER_CONFIRM,
            {
                "rotation_id": rotation_id,
                "generation": generation,
                "confirmation_path": self.confirmation_path(rotation_id),
            },
        )

        # Commit the pointer switch: backup the old pointer, stage the new
        # pointer via the backend, then atomically replace.
        self._backup_pointer()
        pointer = self._make_pointer(generation, new_signer.public_key.keyid, rotation_id)
        temp_pointer = self.temp_pointer_path(rotation_id)
        self._put_json(temp_pointer, pointer, restrict=True)
        self._crash(
            crash_hook,
            STAGE_BEFORE_POINTER_SWAP,
            {
                "rotation_id": rotation_id,
                "generation": generation,
                "temp_pointer": temp_pointer,
            },
        )
        self._commit_replace(temp_pointer, self.pointer_path)
        self._crash(
            crash_hook,
            STAGE_AFTER_POINTER_SWAP,
            {
                "rotation_id": rotation_id,
                "generation": generation,
                "pointer_path": self.pointer_path,
            },
        )

        self._write_activated_marker(confirmation)
        active = self.resolve_active()
        return RotationResult(
            rotation_id=rotation_id,
            generation=generation,
            old_keyid=old_keyid,
            new_keyid=new_signer.public_key.keyid,
            confirmation=confirmation,
            active=active,
        )

    def activate_pending(self, rotation_id: str) -> ActiveKeyState:
        """Explicitly complete a confirmed rotation whose pointer was not
        switched (e.g. interruption after ``confirmation.json``)."""
        confirmation = self._get_json(self.confirmation_path(rotation_id))
        if confirmation.get("status") != "confirmed":
            raise RotationError(f"rotation {rotation_id} is not confirmed")
        generation = confirmation["generation"]
        checks = self._verify_generation(generation)
        if not checks["ok"]:
            raise RotationVerificationError(
                f"pending rotation {rotation_id} no longer verifies", checks
            )

        active = self.resolve_active(verify=False)
        if (
            active.pointer
            and active.pointer.get("rotation_id") == rotation_id
            and active.generation == generation
        ):
            if not self.exists(self.activated_path(rotation_id)):
                self._write_activated_marker(confirmation)
            return self.resolve_active()

        self._backup_pointer()
        pointer = self._make_pointer(generation, confirmation["keyid"], rotation_id)
        temp_pointer = self.temp_pointer_path(rotation_id)
        self._put_json(temp_pointer, pointer, restrict=True)
        self._commit_replace(temp_pointer, self.pointer_path)
        self._write_activated_marker(confirmation)
        return self.resolve_active()

    def _abort_rotation(self, rotation_id: str, report: RecoveryReport) -> None:
        report.aborted_rotations.append(rotation_id)
        staged_private = self.staging_private_path(rotation_id)
        if self.exists(staged_private):
            self._remove(staged_private)
            report.quarantined_paths.append(staged_private)

        request = self._read_json_or_none(self.request_path(rotation_id)) or {}
        generation = request.get("generation")
        if generation:
            for filename in (self.PRIVATE_NAME, self.PUBLIC_NAME, self.IDENTITY_NAME):
                path = os.path.join(self.generation_dir(generation), filename)
                if self.exists(path):
                    self._remove(path)
                    report.quarantined_paths.append(path)
        report.actions.append(
            f"rotation {rotation_id}: no valid confirmation; unconfirmed material "
            "quarantined and the committed pointer left untouched"
        )

    def _try_restore_backup(self, report: RecoveryReport) -> bool:
        backup_path = self.pointer_backup_path
        if not self.exists(backup_path):
            return False
        backup_pointer = self._read_json_or_none(backup_path)
        if not isinstance(backup_pointer, dict):
            report.actions.append("active pointer unusable and backup is unreadable")
            return False
        generation = backup_pointer.get("generation")
        if not generation or not self._verify_generation(generation)["ok"]:
            report.actions.append(
                f"backup pointer generation {generation} fails verification; not rolling back"
            )
            return False
        self._commit_replace(backup_path, self.pointer_path)
        self._put_bytes(backup_path, self._get_bytes(self.pointer_path), restrict=True)
        report.actions.append(
            f"active pointer restored atomically from active.json.bak -> "
            f"generation {generation} ({backup_pointer.get('keyid')})"
        )
        return True

    def _switch_to_confirmed(self, confirmation: dict[str, Any]) -> None:
        self._backup_pointer()
        pointer = self._make_pointer(
            confirmation["generation"], confirmation["keyid"], confirmation["rotation_id"]
        )
        temp_pointer = self.temp_pointer_path(confirmation["rotation_id"])
        self._put_json(temp_pointer, pointer, restrict=True)
        self._commit_replace(temp_pointer, self.pointer_path)
        self._write_activated_marker(confirmation)

    def recover(self, *, policy: str = "safe") -> RecoveryReport:
        """Reconcile the keystore after a restart or interrupted update.

        ``policy="safe"`` (default) keeps a verified active key and leaves
        fully confirmed-but-not-switched rotations pending for explicit
        :meth:`activate_pending`.  ``policy="auto"`` completes the newest
        confirmed rotation when the active pointer is unusable.
        """
        report = RecoveryReport(active=self.resolve_active(verify=False))

        # Sweep half-committed pointer temp files.
        for name in self._list(self.root):
            if name.startswith(f"{self.POINTER_NAME}.tmp-"):
                path = os.path.join(self.root, name)
                self._remove(path)
                report.cleaned_paths.append(path)
                report.actions.append(f"removed incomplete pointer temp file {name}")

        # Reconcile every rotation record against the material on disk.
        confirmed: dict[str, dict[str, Any]] = {}
        for rotation_id in sorted(self._list(self.rotations_dir)):
            if not self.exists(self.confirmation_path(rotation_id)):
                self._abort_rotation(rotation_id, report)
                continue
            confirmation = self._read_json_or_none(self.confirmation_path(rotation_id))
            if not isinstance(confirmation, dict) or confirmation.get("status") != "confirmed":
                self._abort_rotation(rotation_id, report)
                continue
            generation = confirmation.get("generation")
            checks = self._verify_generation(generation) if generation else {"ok": False}
            if not checks["ok"]:
                report.actions.append(
                    f"rotation {rotation_id}: confirmation re-verification failed; not activating"
                )
                continue
            confirmed[rotation_id] = confirmation

        active = self.resolve_active(verify=True)
        report.active = active
        pointer_rotation = active.pointer.get("rotation_id") if active.pointer else None

        if active.usable:
            # Crash window after the atomic pointer swap but before the
            # activated marker: finish the bookkeeping (roll-forward).
            if pointer_rotation in confirmed and not self.exists(
                self.activated_path(pointer_rotation)
            ):
                self._write_activated_marker(confirmed[pointer_rotation], recovered=True)
                report.recovered_activations.append(pointer_rotation)
                report.actions.append(
                    f"roll-forward: interrupted switch of {pointer_rotation} verified; "
                    "activation marker recorded"
                )
            for rotation_id, confirmation in confirmed.items():
                if rotation_id == pointer_rotation:
                    continue
                if not self.exists(self.activated_path(rotation_id)):
                    report.pending_activations.append(rotation_id)
        else:
            # The committed pointer names unusable material: prefer the backup.
            if self._try_restore_backup(report):
                report.rolled_back = True
                active = self.resolve_active(verify=True)
                report.active = active

            if not active.usable and policy == "auto" and confirmed:
                newest_id = sorted(
                    confirmed, key=lambda rid: confirmed[rid].get("created_at", "")
                )[-1]
                self._switch_to_confirmed(confirmed[newest_id])
                report.auto_activated.append(newest_id)
                report.actions.append(f"auto policy activated newest confirmed rotation {newest_id}")
                active = self.resolve_active(verify=True)
                report.active = active
            elif not active.usable:
                report.actions.append(
                    "active key is unusable and no valid backup/confirmation exists; "
                    "manual intervention required"
                )

        report.active = self.resolve_active(verify=True)
        return report

    def inspect_state(self) -> dict[str, Any]:
        """Produce a JSON-serializable forensic snapshot of the keystore."""
        snapshot: dict[str, Any] = {
            "root": self.root,
            "backend": type(self.backend).__name__,
            "root_mode_octal": oct(self._mode(self.root)) if self._mode(self.root) is not None else None,
            "entries": [],
            "generations": [],
            "rotations": [],
            "active": self.resolve_active(verify=True).to_dict(),
        }

        for name in sorted(self._list(self.root)):
            path = os.path.join(self.root, name)
            mode = self._mode(path)
            snapshot["entries"].append(
                {
                    "name": name,
                    "mode_octal": oct(mode) if mode is not None else None,
                    "size": self._size(path),
                }
            )

        for generation in sorted(self._list(self.keys_dir)):
            generation_dir = self.generation_dir(generation)
            generation_entry: dict[str, Any] = {
                "generation": generation,
                "dir_mode_octal": (
                    oct(self._mode(generation_dir)) if self._mode(generation_dir) is not None else None
                ),
                "files": [],
                "verification_ok": False,
                "keyid": None,
            }
            for name in sorted(self._list(generation_dir)):
                path = os.path.join(generation_dir, name)
                file_entry = {
                    "name": name,
                    "mode_octal": oct(self._mode(path)) if self._mode(path) is not None else None,
                    "size": self._size(path),
                }
                if name == self.PRIVATE_NAME and self.exists(path):
                    file_entry["sha256"] = sha256_hex(self._get_bytes(path))
                generation_entry["files"].append(file_entry)
            if self.exists(self.private_path(generation)):
                checks = self._verify_generation(generation)
                generation_entry["verification_ok"] = bool(checks["ok"])
                generation_entry["keyid"] = checks["identity"].get("keyid")
            snapshot["generations"].append(generation_entry)

        for rotation_id in sorted(self._list(self.rotations_dir)):
            rotation_directory = self.rotation_dir(rotation_id)
            snapshot["rotations"].append(
                {
                    "rotation_id": rotation_id,
                    "files": sorted(self._list(rotation_directory)),
                    "staging_files": sorted(self._list(self.staging_dir(rotation_id))),
                    "has_request": self.exists(self.request_path(rotation_id)),
                    "has_confirmation": self.exists(self.confirmation_path(rotation_id)),
                    "has_activated": self.exists(self.activated_path(rotation_id)),
                }
            )
        return snapshot

    def _size(self, path: str) -> int | None:
        try:
            return self.backend.getsize(path)
        except StorageError:
            return None


class KeyBridge:
    """Stable signing adapter ("bridge") used by the backend service.

    The bridge does not pin a key.  Every :meth:`sign` resolves the committed
    pointer through the storage backend and loads the exact material the
    signer reads, so a completed rotation takes effect without rewiring the
    service and a failed/interrupted rotation leaves the previous key in use.
    """

    def __init__(self, store: KeyRotationStore) -> None:
        self.store = store

    def identity(self) -> ActiveKeyState:
        return self.store.resolve_active()

    def sign(self, payload: bytes) -> Signature:
        signer, _state = self.store.load_active_signer()
        return signer.sign(payload)

    def verify(self, payload: bytes, signature: Signature) -> None:
        signer, _state = self.store.load_active_signer()
        signer.public_key.verify_signature(signature, payload)
