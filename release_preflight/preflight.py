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
Offline pre-flight staging for isolated release-machine signing material.

A release machine consumes a *pair* of materials that must work together:

* a signer configuration (which points at the issuer certificate/key and the
  root certificate to chain to), and
* the issuer certificate, issuer private key and root certificate themselves.

The two halves can arrive out of order. This tool keeps everything that has
not yet been proven compatible in a separate candidate area, never touching
the live ``current`` signer material or the forensic audit trail until a full
pair has passed local compatibility checks and carries a valid combined
approval.

State layout under ``--root`` (default ``./release-state``)::

    candidate/<label>/                 unverified material, one slot per pair
    releases/<pair-id>/                immutable promoted pairs
    current -> releases/<pair-id>      the live signer material
    previous -> releases/<pair-id>     the last live pair (rollback target)
    trust/approval-ed25519.{key,pub}   local combined-approval authority
    audit.log                          hash-chained forensic record
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

try:  # POSIX only; Windows falls back to no inter-process locking
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

#: Exit code when the local state itself is wrong (unknown label, no previous
#: pair to roll back to, unreadable store).
EXIT_STATE = 1
#: Exit code when a pair cannot be evaluated because material is missing.
EXIT_MISSING = 2
#: Exit code when a complete pair fails a local compatibility check.
EXIT_COMPAT = 3
#: Exit code when the combined approval is missing/expired/invalid.
EXIT_APPROVAL = 4

SIGNER_CONFIG = "signer_config"
ISSUER_CERT = "issuer_cert"
ISSUER_KEY = "issuer_key"
ROOT_CERT = "root_cert"
MATERIAL_KINDS = (SIGNER_CONFIG, ISSUER_CERT, ISSUER_KEY, ROOT_CERT)
_STORED_NAMES = {
    SIGNER_CONFIG: "signer_config.json",
    ISSUER_CERT: "issuer_cert.pem",
    ISSUER_KEY: "issuer_key.pem",
    ROOT_CERT: "root_cert.pem",
}
_APPROVAL_SCHEMA = "release-preflight.combined-approval/v1"


class PreflightError(Exception):
    """Base class for all pre-flight failures; carries a process exit code."""

    exit_code = EXIT_STATE


class StateError(PreflightError):
    """The local store or requested transition is invalid."""


class MissingMaterialError(PreflightError):
    """A pair cannot be judged because one or more materials are absent."""

    exit_code = EXIT_MISSING


class CompatibilityError(PreflightError):
    """A complete pair failed a local compatibility check."""

    exit_code = EXIT_COMPAT


class ApprovalError(PreflightError):
    """The combined approval is missing, malformed, expired or unverifiable."""

    exit_code = EXIT_APPROVAL


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def sha256_hex(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Canonical JSON encoding used for digests and approval signatures."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _atomic_symlink(link: Path, target: Path) -> None:
    """Point ``link`` at ``target`` atomically, replacing any existing link."""
    tmp = link.parent / f".{link.name}.tmp"
    tmp.unlink(missing_ok=True)
    os.symlink(target, tmp)
    os.replace(tmp, link)


@contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _load_certificate(data: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        try:
            return x509.load_der_x509_certificate(data)
        except ValueError as exc:
            raise CompatibilityError(
                "material is not a PEM/DER X.509 certificate"
            ) from exc


def _load_private_key(data: bytes) -> Any:
    try:
        return serialization.load_pem_private_key(data, password=None)
    except ValueError:
        try:
            return serialization.load_der_private_key(data, password=None)
        except ValueError as exc:
            raise CompatibilityError("material is not a PEM/DER private key") from exc


def _spki_der(public_key: Any) -> bytes:
    return cast(
        bytes,
        public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def _verify_certificate_signature(
    cert: x509.Certificate, issuer: x509.Certificate
) -> None:
    """Verify that ``cert`` was signed by ``issuer``'s public key."""
    public_key = issuer.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            assert isinstance(cert.signature_hash_algorithm, hashes.HashAlgorithm)
            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            assert isinstance(cert.signature_hash_algorithm, hashes.HashAlgorithm)
            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
        elif isinstance(public_key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            public_key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            raise CompatibilityError(
                f"unsupported issuer key type {type(public_key)!r}"
            )
    except InvalidSignature as exc:
        subject = cert.subject.rfc4514_string()
        raise CompatibilityError(
            f"certificate {subject!r} is not signed by its issuer"
        ) from exc


def _roundtrip_sign(private_key: Any) -> None:
    """Prove the private key can sign and its public half can verify."""
    message = b"release-preflight roundtrip probe"
    try:
        if isinstance(private_key, rsa.RSAPrivateKey):
            signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
            private_key.public_key().verify(
                signature, message, padding.PKCS1v15(), hashes.SHA256()
            )
        elif isinstance(private_key, ec.EllipticCurvePrivateKey):
            signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
            private_key.public_key().verify(
                signature, message, ec.ECDSA(hashes.SHA256())
            )
        elif isinstance(private_key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
            signature = private_key.sign(message)
            private_key.public_key().verify(signature, message)
        else:
            raise CompatibilityError(
                f"unsupported private key type {type(private_key)!r}"
            )
    except InvalidSignature as exc:
        raise CompatibilityError(
            "sign/verify round-trip failed for issuer key"
        ) from exc


@dataclasses.dataclass(frozen=True)
class Report:
    """Result of a pre-flight evaluation of one candidate pair."""

    label: str
    complete: bool
    missing: list[str]
    pair_id: str | None
    approval_verified: bool
    approval_detail: str
    checks: list[dict[str, str]]
    decision: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class Store:
    """Paths and operations for one offline release-machine state tree."""

    root: Path

    @classmethod
    def open(cls, root: str | os.PathLike[str]) -> Store:
        return cls(root=Path(root))

    @property
    def candidate_dir(self) -> Path:
        return self.root / "candidate"

    @property
    def releases_dir(self) -> Path:
        return self.root / "releases"

    @property
    def trust_dir(self) -> Path:
        return self.root / "trust"

    @property
    def current_link(self) -> Path:
        return self.root / "current"

    @property
    def previous_link(self) -> Path:
        return self.root / "previous"

    @property
    def audit_log(self) -> Path:
        return self.root / "audit.log"

    @property
    def lock_file(self) -> Path:
        return self.root / ".lock"

    @property
    def approval_key_path(self) -> Path:
        return self.trust_dir / "approval-ed25519.key"

    @property
    def approval_pub_path(self) -> Path:
        return self.trust_dir / "approval-ed25519.pub"

    def candidate_path(self, label: str) -> Path:
        return self.candidate_dir / label

    def material_path(self, label: str, kind: str) -> Path:
        return self.candidate_path(label) / _STORED_NAMES[kind]

    def manifest_path(self, label: str) -> Path:
        return self.candidate_path(label) / "manifest.json"

    def approval_path(self, label: str) -> Path:
        return self.candidate_path(label) / "approval.json"

    # -- state bootstrap -------------------------------------------------

    def init(self) -> None:
        for directory in (self.candidate_dir, self.releases_dir, self.trust_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.audit("store_initialized", root=str(self.root))

    def generate_approval_key(self) -> tuple[Path, Path]:
        """Create the local Ed25519 combined-approval authority if absent."""
        if self.approval_key_path.exists() or self.approval_pub_path.exists():
            raise StateError("approval authority already exists; refusing to overwrite")
        private_key = ed25519.Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _atomic_write(self.approval_key_path, private_pem)
        os.chmod(self.approval_key_path, 0o600)
        _atomic_write(self.approval_pub_path, public_pem)
        self.audit("approval_key_generated", public_key_sha256=sha256_hex(public_pem))
        return self.approval_key_path, self.approval_pub_path

    # -- forensic audit --------------------------------------------------

    def audit(self, event: str, **fields: Any) -> None:
        previous_hash = self._last_entry_hash()
        entry: dict[str, Any] = {
            "ts": _utc_now().isoformat(),
            "event": event,
            "prev_hash": previous_hash,
            **fields,
        }
        entry_hash = sha256_hex(canonical_json(entry))
        entry["entry_hash"] = entry_hash
        with self.audit_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def _last_entry_hash(self) -> str | None:
        if not self.audit_log.exists():
            return None
        last_line = ""
        with self.audit_log.open(encoding="utf-8") as handle:
            for line in handle:
                last_line = line
        if not last_line:
            return None
        return str(json.loads(last_line)["entry_hash"])

    def verify_audit_chain(self) -> bool:
        """Recompute the hash chain; return False if any entry was tampered."""
        previous_hash: str | None = None
        with self.audit_log.open(encoding="utf-8") as handle:
            for line in handle:
                entry = cast(dict[str, Any], json.loads(line))
                stored_hash = entry.pop("entry_hash")
                if entry["prev_hash"] != previous_hash:
                    return False
                if sha256_hex(canonical_json(entry)) != stored_hash:
                    return False
                previous_hash = stored_hash
        return True

    # -- candidate intake ------------------------------------------------

    def _read_manifest(self, label: str) -> dict[str, Any]:
        path = self.manifest_path(label)
        if not path.exists():
            raise StateError(f"unknown candidate pair {label!r}; intake material first")
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))

    def _write_manifest(self, label: str, manifest: dict[str, Any]) -> None:
        _atomic_write(self.manifest_path(label), canonical_json(manifest))

    def intake(
        self, label: str, kind: str, source: Path, version: str, note: str = ""
    ) -> str:
        """Validate and stage one material into the candidate area."""
        if kind not in MATERIAL_KINDS:
            raise StateError(f"unknown material kind {kind!r}")
        data = source.read_bytes()
        if kind == SIGNER_CONFIG:
            try:
                config = json.loads(data)
            except ValueError as exc:
                raise CompatibilityError("signer config is not valid JSON") from exc
            if not isinstance(config, dict):
                raise CompatibilityError("signer config must be a JSON object")
        elif kind == ISSUER_KEY:
            _load_private_key(data)
        else:
            _load_certificate(data)

        destination = self.material_path(label, kind)
        _atomic_write(destination, data)
        digest = sha256_hex(data)

        manifest: dict[str, Any] = {"label": label, "materials": {}}
        if self.manifest_path(label).exists():
            manifest = self._read_manifest(label)
        materials = cast(dict[str, Any], manifest["materials"])
        materials[kind] = {
            "version": version,
            "sha256": digest,
            "stored_as": _STORED_NAMES[kind],
            "note": note,
        }
        self._write_manifest(label, manifest)
        self.audit(
            "material_intake",
            label=label,
            kind=kind,
            version=version,
            sha256=digest,
        )
        return digest

    def _missing_kinds(self, label: str) -> list[str]:
        if not self.manifest_path(label).exists():
            raise StateError(f"unknown candidate pair {label!r}")
        manifest = self._read_manifest(label)
        present = set(manifest.get("materials", {}))
        return [kind for kind in MATERIAL_KINDS if kind not in present]

    def pair_id(self, label: str) -> str:
        """Stable identifier of a complete candidate pair, order independent."""
        manifest = self._read_manifest(label)
        materials = manifest["materials"]
        digest_map = {kind: materials[kind]["sha256"] for kind in MATERIAL_KINDS}
        return sha256_hex(canonical_json({"pair": digest_map}))

    # -- combined approval ----------------------------------------------

    def approve(
        self,
        label: str,
        approver: str,
        expires_at: datetime.datetime,
        approval_key_path: Path | None = None,
    ) -> dict[str, Any]:
        """Record a combined approval for a complete candidate pair."""
        missing = self._missing_kinds(label)
        if missing:
            raise MissingMaterialError(
                f"cannot approve {label!r}: missing {', '.join(missing)}"
            )
        key_path = approval_key_path or self.approval_key_path
        if not key_path.exists():
            raise StateError(f"approval key not found at {key_path}")
        private_key = _load_private_key(key_path.read_bytes())
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ApprovalError("approval authority must be an Ed25519 key")
        if self.approval_pub_path.exists():
            on_disk = serialization.load_pem_public_key(
                self.approval_pub_path.read_bytes()
            )
            if _spki_der(on_disk) != _spki_der(private_key.public_key()):
                raise ApprovalError("approval key does not match the stored public key")

        pair_id = self.pair_id(label)
        payload = {
            "schema": _APPROVAL_SCHEMA,
            "pair_id": pair_id,
            "label": label,
            "materials": {
                kind: self._read_manifest(label)["materials"][kind]["sha256"]
                for kind in MATERIAL_KINDS
            },
            "approver": approver,
            "issued_at": _utc_now().isoformat(),
            "expires_at": expires_at.astimezone(datetime.UTC).isoformat(),
        }
        signature = private_key.sign(canonical_json(payload))
        record = {"payload": payload, "signature": signature.hex()}
        _atomic_write(self.approval_path(label), canonical_json(record))
        self.audit(
            "combined_approval",
            label=label,
            pair_id=pair_id,
            approver=approver,
            expires_at=payload["expires_at"],
        )
        return payload

    def verify_approval(
        self, label: str, approval_pub_path: Path | None = None
    ) -> dict[str, Any]:
        """Verify the combined approval for ``label`` against the local authority."""
        pub_path = approval_pub_path or self.approval_pub_path
        path = self.approval_path(label)
        if not path.exists():
            raise ApprovalError(
                f"no combined approval recorded for candidate {label!r}"
            )
        if not pub_path.exists():
            raise ApprovalError(
                f"approval public key unavailable at {pub_path}; "
                "compatibility cannot be established offline"
            )
        record = json.loads(path.read_text(encoding="utf-8"))
        public_key = serialization.load_pem_public_key(pub_path.read_bytes())
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            raise ApprovalError("approval authority must be an Ed25519 public key")
        payload = record["payload"]
        try:
            public_key.verify(
                bytes.fromhex(record["signature"]), canonical_json(payload)
            )
        except InvalidSignature as exc:
            raise ApprovalError("combined approval signature is invalid") from exc
        if payload.get("schema") != _APPROVAL_SCHEMA:
            raise ApprovalError(
                f"unsupported approval schema {payload.get('schema')!r}"
            )
        expires_at = datetime.datetime.fromisoformat(payload["expires_at"])
        if _utc_now() > expires_at:
            raise ApprovalError("combined approval has expired")
        if payload.get("pair_id") != self.pair_id(label):
            raise ApprovalError("approval does not match the staged material digests")
        return payload  # type: ignore[no-any-return]

    # -- pre-flight compatibility ---------------------------------------

    def preflight(self, label: str) -> Report:
        """Run all local checks; never mutates ``current``/``previous``."""
        missing = self._missing_kinds(label)
        if missing:
            report = Report(
                label=label,
                complete=False,
                missing=missing,
                pair_id=None,
                approval_verified=False,
                approval_detail="not evaluated: pair incomplete",
                checks=[],
                decision="HOLD",
            )
            self.audit("preflight_hold", label=label, reason="missing", missing=missing)
            return report

        manifest = self._read_manifest(label)
        pair_id = self.pair_id(label)
        checks: list[dict[str, str]] = []

        def record_check(name: str, ok: bool, detail: str) -> None:
            checks.append(
                {"check": name, "status": "pass" if ok else "fail", "detail": detail}
            )

        compatible = True
        try:
            config = json.loads(self.material_path(label, SIGNER_CONFIG).read_bytes())
            signer_section = config.get("signer")
            if not isinstance(signer_section, dict):
                raise CompatibilityError("signer config missing a 'signer' object")
            for kind in (ISSUER_CERT, ISSUER_KEY, ROOT_CERT):
                referenced = signer_section.get(kind)
                if referenced != _STORED_NAMES[kind]:
                    raise CompatibilityError(
                        f"signer config references {referenced!r} for {kind}, "
                        f"stored material is {_STORED_NAMES[kind]!r}"
                    )
            record_check("signer_config_references", True, "all three paths resolve")
        except CompatibilityError as exc:
            compatible = False
            record_check("signer_config_references", False, str(exc))

        try:
            issuer_cert = _load_certificate(
                self.material_path(label, ISSUER_CERT).read_bytes()
            )
            issuer_key = _load_private_key(
                self.material_path(label, ISSUER_KEY).read_bytes()
            )
            root_cert = _load_certificate(
                self.material_path(label, ROOT_CERT).read_bytes()
            )

            if _spki_der(issuer_cert.public_key()) != _spki_der(
                issuer_key.public_key()
            ):
                raise CompatibilityError(
                    "issuer certificate does not match issuer key (SPKI)"
                )
            record_check(
                "issuer_key_cert_match", True, "subjectPublicKeyInfo identical"
            )

            _verify_certificate_signature(issuer_cert, root_cert)
            record_check(
                "issuer_chains_to_root", True, "issuer certificate signed by root"
            )
            _verify_certificate_signature(root_cert, root_cert)
            record_check("root_self_signed", True, "root certificate is self-signed")

            now = _utc_now()
            for cert, name in ((issuer_cert, "issuer"), (root_cert, "root")):
                if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
                    raise CompatibilityError(
                        f"{name} certificate is outside its validity window"
                    )
            record_check(
                "validity_windows", True, "issuer and root certificates are in date"
            )

            _roundtrip_sign(issuer_key)
            record_check("issuer_key_roundtrip", True, "sign/verify probe succeeded")
        except CompatibilityError as exc:
            compatible = False
            record_check("cryptographic_compatibility", False, str(exc))

        approval_verified = False
        approval_detail = ""
        try:
            payload = self.verify_approval(label)
            approval_verified = True
            approval_detail = (
                f"approved by {payload['approver']}, expires {payload['expires_at']}"
            )
        except ApprovalError as exc:
            approval_detail = str(exc)

        decision = "READY" if compatible and approval_verified else "HOLD"
        self.audit(
            "preflight_result",
            label=label,
            pair_id=pair_id,
            compatible=compatible,
            approval_verified=approval_verified,
            decision=decision,
            manifest_versions={
                kind: manifest["materials"][kind]["version"] for kind in MATERIAL_KINDS
            },
        )
        return Report(
            label=label,
            complete=True,
            missing=[],
            pair_id=pair_id,
            approval_verified=approval_verified,
            approval_detail=approval_detail,
            checks=checks,
            decision=decision,
        )

    # -- promotion and rollback -----------------------------------------

    def _resolved_target(self, link: Path) -> Path | None:
        if not link.is_symlink():
            return None
        target = os.readlink(link)
        return Path(target) if os.path.isabs(target) else (link.parent / target)

    def promote(self, label: str) -> Report:
        """Promote a READY candidate pair to ``current`` atomically."""
        with _exclusive_lock(self.lock_file):
            report = self.preflight(label)
            if report.missing:
                raise MissingMaterialError(
                    f"refusing promotion: {label!r} missing {', '.join(report.missing)}"
                )
            if not report.approval_verified:
                raise ApprovalError(f"refusing promotion: {report.approval_detail}")
            failed = [c for c in report.checks if c["status"] == "fail"]
            if failed:
                raise CompatibilityError(
                    f"refusing promotion: {failed[0]['check']} - {failed[0]['detail']}"
                )

            pair_id = report.pair_id
            assert pair_id is not None
            release_dir = self.releases_dir / pair_id
            if not release_dir.exists():
                release_dir.mkdir(parents=True)
                for kind in MATERIAL_KINDS:
                    _atomic_write(
                        release_dir / _STORED_NAMES[kind],
                        self.material_path(label, kind).read_bytes(),
                    )
                _atomic_write(
                    release_dir / "approval.json",
                    self.approval_path(label).read_bytes(),
                )
                release_record = {
                    "pair_id": pair_id,
                    "source": f"candidate/{label}",
                    "activated_at": _utc_now().isoformat(),
                    "versions": {
                        kind: self._read_manifest(label)["materials"][kind]["version"]
                        for kind in MATERIAL_KINDS
                    },
                }
                _atomic_write(
                    release_dir / "release.json", canonical_json(release_record)
                )

            old_current = self._resolved_target(self.current_link)
            if old_current != release_dir:
                if old_current is not None:
                    _atomic_symlink(self.previous_link, old_current)
                _atomic_symlink(self.current_link, release_dir)
            self.audit(
                "promote",
                label=label,
                pair_id=pair_id,
                release_dir=str(release_dir),
                previous_pair_id=old_current.name if old_current is not None else None,
            )
            return report

    def rollback(self) -> str:
        """Swap ``current`` back to the previous pair."""
        with _exclusive_lock(self.lock_file):
            old_current = self._resolved_target(self.current_link)
            previous = self._resolved_target(self.previous_link)
            if old_current is None:
                raise StateError("no current pair to roll back from")
            if previous is None or not previous.exists():
                raise StateError("no previous pair available to roll back to")
            _atomic_symlink(self.current_link, previous)
            _atomic_symlink(self.previous_link, old_current)
            self.audit(
                "rollback",
                from_pair_id=old_current.name,
                to_pair_id=previous.name,
            )
            return previous.name

    # -- read-only views -------------------------------------------------

    def status(self) -> dict[str, Any]:
        current = self._resolved_target(self.current_link)
        previous = self._resolved_target(self.previous_link)
        candidates: list[dict[str, Any]] = []
        if self.candidate_dir.exists():
            for candidate in sorted(self.candidate_dir.iterdir()):
                if not candidate.is_dir():
                    continue
                label = candidate.name
                missing = (
                    self._missing_kinds(label)
                    if self.manifest_path(label).exists()
                    else list(MATERIAL_KINDS)
                )
                entry: dict[str, Any] = {
                    "label": label,
                    "complete": not missing,
                    "missing": missing,
                    "has_approval": self.approval_path(label).exists(),
                }
                if not missing:
                    entry["pair_id"] = self.pair_id(label)
                candidates.append(entry)
        return {
            "current_pair_id": current.name if current is not None else None,
            "previous_pair_id": previous.name if previous is not None else None,
            "candidates": candidates,
            "audit_chain_intact": self.verify_audit_chain()
            if self.audit_log.exists()
            else True,
        }

    def provenance(self) -> dict[str, Any]:
        """Explain where the live signer material came from."""
        current = self._resolved_target(self.current_link)
        if current is None:
            raise StateError("no current signer pair has been promoted yet")
        release_record = json.loads(
            (current / "release.json").read_text(encoding="utf-8")
        )
        approval = json.loads((current / "approval.json").read_text(encoding="utf-8"))
        versions = {
            kind: {
                "version": release_record["versions"][kind],
                "sha256": sha256_hex((current / _STORED_NAMES[kind]).read_bytes()),
            }
            for kind in MATERIAL_KINDS
        }
        return {
            "current_pair_id": current.name,
            "source": release_record["source"],
            "activated_at": release_record["activated_at"],
            "versions": versions,
            "approval": approval["payload"],
            "audit_chain_intact": self.verify_audit_chain(),
        }


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="release-preflight",
        description="Offline pre-flight checks for isolated release signer material.",
    )
    parser.add_argument(
        "--root",
        default="release-state",
        help="state tree root (default: ./release-state)",
    )
    json_parser = argparse.ArgumentParser(add_help=False)
    json_parser.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", parents=[json_parser], help="initialize the state tree")

    sub.add_parser(
        "gen-approval-key",
        parents=[json_parser],
        help="generate the local combined-approval authority",
    )

    intake = sub.add_parser(
        "intake",
        parents=[json_parser],
        help="stage one material into candidate storage",
    )
    intake.add_argument("--label", required=True, help="candidate pair slot name")
    intake.add_argument(
        "--kind",
        required=True,
        choices=MATERIAL_KINDS,
        help="which material is being delivered",
    )
    intake.add_argument(
        "--file", required=True, type=Path, help="material file to stage"
    )
    intake.add_argument("--version", required=True, help="material version identifier")
    intake.add_argument("--note", default="", help="free-form provenance note")

    approve = sub.add_parser(
        "approve",
        parents=[json_parser],
        help="record a combined approval for a full pair",
    )
    approve.add_argument("--label", required=True)
    approve.add_argument("--approver", required=True)
    approve.add_argument(
        "--expires-at",
        required=True,
        help="ISO-8601 expiry, e.g. 2027-01-01T00:00:00+00:00",
    )
    approve.add_argument(
        "--approval-key",
        type=Path,
        default=None,
        help="override the approval authority key path",
    )

    preflight = sub.add_parser(
        "preflight",
        parents=[json_parser],
        help="check a candidate pair without promoting",
    )
    preflight.add_argument("--label", required=True)

    promote = sub.add_parser(
        "promote", parents=[json_parser], help="promote a READY pair to current"
    )
    promote.add_argument("--label", required=True)

    sub.add_parser(
        "rollback", parents=[json_parser], help="swap current back to the previous pair"
    )
    sub.add_parser(
        "status",
        parents=[json_parser],
        help="show current, previous and candidate slots",
    )
    sub.add_parser(
        "provenance",
        parents=[json_parser],
        help="explain the origin of the current signer pair",
    )
    return parser


def _print_human_report(report: Report) -> None:
    print(f"candidate: {report.label}")
    if not report.complete:
        print(f"decision:  HOLD (missing: {', '.join(report.missing)})")
        return
    print(f"pair id:   {report.pair_id}")
    for check in report.checks:
        marker = "ok " if check["status"] == "pass" else "FAIL"
        print(f"  [{marker}] {check['check']}: {check['detail']}")
    approval_marker = "ok " if report.approval_verified else "FAIL"
    print(f"  [{approval_marker}] combined_approval: {report.approval_detail}")
    print(f"decision:  {report.decision}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    store = Store.open(args.root)

    try:
        if args.command == "init":
            store.init()
            result: Any = {"initialized": str(store.root)}
        elif args.command == "gen-approval-key":
            key_path, pub_path = store.generate_approval_key()
            result = {"approval_key": str(key_path), "approval_pub": str(pub_path)}
        elif args.command == "intake":
            digest = store.intake(
                args.label, args.kind, args.file, args.version, args.note
            )
            result = {"label": args.label, "kind": args.kind, "sha256": digest}
        elif args.command == "approve":
            expires_at = datetime.datetime.fromisoformat(args.expires_at)
            payload = store.approve(
                args.label, args.approver, expires_at, args.approval_key
            )
            result = payload
        elif args.command == "preflight":
            report = store.preflight(args.label)
            if args.json:
                result = report.to_dict()
            else:
                _print_human_report(report)
                return (
                    0
                    if report.decision == "READY"
                    else (EXIT_MISSING if report.missing else EXIT_COMPAT)
                )
        elif args.command == "promote":
            report = store.promote(args.label)
            result = {"promoted": args.label, "pair_id": report.pair_id}
        elif args.command == "rollback":
            pair_id = store.rollback()
            result = {"rolled_back_to": pair_id}
        elif args.command == "status":
            result = store.status()
        elif args.command == "provenance":
            result = store.provenance()
        else:  # pragma: no cover - argparse rejects unknown commands
            raise StateError(f"unsupported command {args.command!r}")
    except PreflightError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code

    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
