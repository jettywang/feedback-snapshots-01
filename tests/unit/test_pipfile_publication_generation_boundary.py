"""Regression for the Pipfile/Pipfile.lock cross-generation publication boundary.

Scenario (CI reads both files from a second process right after a grouped
Pipenv update): a disk-write failure can interrupt the two-file publication
after the first file has become visible.  The on-disk pair then still parses
as TOML + JSON in both files, yet the two files may belong to *different
update generations*.  File existence and successful parsing are therefore not
completion criteria.

This module replays the boundary with two synthetic constraint generations,
each carried by a distinct PEP 440 local version marker on one probe package
per updated group (``[packages]``/``[dev-packages]`` -> lock
``default``/``develop``):

* generation ``gen1``: ``1.0.0+gen1`` -- the pre-incident legitimate old pair;
* generation ``gen2``: ``2.0.0+gen2`` -- the new update crossing both groups.

The acceptance policy is pinned with independent evidence:

1. **Byte digests** -- a real reader *subprocess* opens the published paths in
   binary mode and records the exact bytes plus sha256 of what it opened; the
   pairing gate judges those recorded bytes against trusted publication
   digest pairs (never by re-reading live paths).
2. **Actual sync inputs** -- the recorded lock bytes are turned into the exact
   requirement lines Pipenv's sync boundary uses
   (``pipenv.utils.dependencies.requirement_from_lockfile``, the same call
   ``do_install_dependencies`` derives ``deps_list`` from) and compared with
   the Pipfile constraints in every updated group.
3. **Native lock binding** -- the lock ``_meta.hash.sha256`` is verified with
   the real ``Pipfile.calculate_hash`` implementation against the recorded
   Pipfile bytes.

A ``ParseOnlyGate`` double (the naive "each file parses" checker) is run over
the same labeled snapshots; the soundness probe proves the regression oracle
catches that double falsely accepting mixed-generation input.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
from unittest.mock import patch

from pipenv.utils.dependencies import requirement_from_lockfile
from pipenv.utils.locking import atomic_open_for_write
from pipenv.utils.pipfile import Pipfile


# ---------------------------------------------------------------------------
# Synthetic two-generation domain (no network: probe packages never resolve)
# ---------------------------------------------------------------------------

UPDATE_ID = "UPD-PUBGEN-58274"
LEGACY_UPDATE_ID = "UPD-PUBGEN-G1-LEGACY"

PIPFILE_GROUP_DEFAULT = "packages"
PIPFILE_GROUP_DEV = "dev-packages"
PIPFILE_GROUPS: tuple[str, ...] = (PIPFILE_GROUP_DEFAULT, PIPFILE_GROUP_DEV)

# Pipfile category -> Pipfile.lock top-level category used by sync.
LOCK_CATEGORY: dict[str, str] = {
    PIPFILE_GROUP_DEFAULT: "default",
    PIPFILE_GROUP_DEV: "develop",
}

# One synthetic probe per group; the package names make the cross-group update
# observable in both the Pipfile and the lock's sync inputs.
PROBE_PACKAGE: dict[str, str] = {
    PIPFILE_GROUP_DEFAULT: "pubgen-default-probe",
    PIPFILE_GROUP_DEV: "pubgen-dev-probe",
}

GEN1 = "gen1"
GEN2 = "gen2"

# Distinct synthetic version markers ("two generations of constraints written
# into different synthetic version markers").  ``+genN`` is a valid PEP 440
# local segment, so the real Pipenv hash/requirement paths accept the bytes.
GEN_VERSION: dict[str, dict[str, str]] = {
    GEN1: {
        PIPFILE_GROUP_DEFAULT: "1.0.0+gen1",
        PIPFILE_GROUP_DEV: "1.0.0+gen1",
    },
    GEN2: {
        PIPFILE_GROUP_DEFAULT: "2.0.0+gen2",
        PIPFILE_GROUP_DEV: "2.0.0+gen2",
    },
}

MARKER_TAG_RE = re.compile(r"\+(gen\d+)(?![0-9A-Za-z])")

ACCEPT_PAIRED = "accept-paired"
ACCEPT_LEGACY = "accept-legacy"
INCOMPLETE = "incomplete"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifact_digest(package: str, generation: str) -> str:
    """Deterministic sha256 of the synthetic artifact bytes a lock entry claims."""
    payload = f"pubgen-synthetic-artifact|{package}|{generation}|wheel\n".encode()
    return sha256_hex(payload)


def marker_tag_from_version(version: Any) -> str | None:
    if not isinstance(version, str):
        return None
    match = MARKER_TAG_RE.search(version)
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# Fixture bytes: real Pipfile TOML and Pipfile.lock JSON shapes
# ---------------------------------------------------------------------------

def build_pipfile_text(generation: str) -> str:
    versions = GEN_VERSION[generation]
    return "\n".join(
        [
            "[[source]]",
            'url = "https://pypi.org/simple"',
            "verify_ssl = true",
            'name = "pypi"',
            "",
            f"[{PIPFILE_GROUP_DEFAULT}]",
            f'{PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]} = '
            f'"=={versions[PIPFILE_GROUP_DEFAULT]}"',
            "",
            f"[{PIPFILE_GROUP_DEV}]",
            f'{PROBE_PACKAGE[PIPFILE_GROUP_DEV]} = '
            f'"=={versions[PIPFILE_GROUP_DEV]}"',
            "",
            "[requires]",
            'python_version = "3.12"',
            "",
        ]
    )


def _source_block() -> list[dict[str, Any]]:
    return [
        {
            "name": "pypi",
            "url": "https://pypi.org/simple",
            "verify_ssl": True,
        }
    ]


def build_lock_dict(generation: str, pipfile_meta_hash: str) -> dict[str, Any]:
    versions = GEN_VERSION[generation]
    lock: dict[str, Any] = {
        "_meta": {
            "hash": {"sha256": pipfile_meta_hash},
            "pipfile-spec": 6,
            "sources": _source_block(),
            "requires": {"python_version": "3.12"},
        }
    }
    for pipfile_group in PIPFILE_GROUPS:
        lock_category = LOCK_CATEGORY[pipfile_group]
        package = PROBE_PACKAGE[pipfile_group]
        lock[lock_category] = {
            package: {
                "version": f"=={versions[pipfile_group]}",
                "hashes": [f"sha256:{artifact_digest(package, generation)}"],
            }
        }
    return lock


def encode_lock(lock_dict: dict[str, Any]) -> bytes:
    return (json.dumps(lock_dict, indent=2, sort_keys=False) + "\n").encode("utf-8")


def real_pipfile_meta_hash(pipfile_bytes: bytes, workdir: Path) -> str:
    """Compute Pipenv's native Pipfile binding hash via the real ``Pipfile``."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    pipfile_path = workdir / "Pipfile"
    pipfile_path.write_bytes(pipfile_bytes)
    # ``Pipfile`` only needs ``project.s.PIPENV_PIPFILE`` for location/hash.
    project = SimpleNamespace(
        s=SimpleNamespace(PIPENV_PIPFILE=str(pipfile_path), PIPENV_MAX_DEPTH=1)
    )
    return Pipfile(project).calculate_hash()


@dataclass(frozen=True)
class CandidatePair:
    """The in-memory candidate set produced by one grouped update."""

    update_id: str
    generation: str
    pipfile_bytes: bytes
    lock_bytes: bytes
    pipfile_digest: str
    lock_digest: str
    pipfile_meta_hash: str

    @classmethod
    def create(cls, update_id: str, generation: str, hash_root: Path) -> "CandidatePair":
        pipfile_bytes = build_pipfile_text(generation).encode("utf-8")
        meta_hash = real_pipfile_meta_hash(
            pipfile_bytes, Path(hash_root) / f"meta-{generation}"
        )
        lock_bytes = encode_lock(build_lock_dict(generation, meta_hash))
        return cls(
            update_id=update_id,
            generation=generation,
            pipfile_bytes=pipfile_bytes,
            lock_bytes=lock_bytes,
            pipfile_digest=sha256_hex(pipfile_bytes),
            lock_digest=sha256_hex(lock_bytes),
            pipfile_meta_hash=meta_hash,
        )


# ---------------------------------------------------------------------------
# Real reader subprocess: opens the published files as another process and
# records the exact bytes it actually opened (not a re-read by the gate).
# ---------------------------------------------------------------------------

READER_SCRIPT = r'''
import datetime
import hashlib
import json
import sys
from pathlib import Path


def record(path):
    data = Path(path).read_bytes()
    return {
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }, data


pipfile_arg, lock_arg, out_dir, label = sys.argv[1:5]
out = Path(out_dir)
out.mkdir(parents=True, exist_ok=True)

pipfile_meta, pipfile_data = record(pipfile_arg)
lock_meta, lock_data = record(lock_arg)

(out / (label + ".Pipfile.bin")).write_bytes(pipfile_data)
(out / (label + ".Pipfile.lock.bin")).write_bytes(lock_data)

sidecar = {
    "label": label,
    "read_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "reader": sys.executable,
    "pipfile": pipfile_meta,
    "lock": lock_meta,
}
(out / (label + ".json")).write_text(
    json.dumps(sidecar, indent=2, sort_keys=True), encoding="utf-8"
)
sys.stdout.write(json.dumps(sidecar, sort_keys=True))
'''


@dataclass(frozen=True)
class ReaderObservation:
    label: str
    pipfile_bytes: bytes  # exact bytes the reader opened and copied
    lock_bytes: bytes
    pipfile_digest: str
    lock_digest: str
    sidecar: dict[str, Any]


def run_reader(
    python_executable: str,
    script_path: Path,
    pipfile_path: Path,
    lock_path: Path,
    observation_dir: Path,
    label: str,
) -> ReaderObservation:
    proc = subprocess.run(
        [
            python_executable,
            str(script_path),
            str(pipfile_path),
            str(lock_path),
            str(observation_dir),
            label,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"reader subprocess failed at {label} rc={proc.returncode}\n"
            f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
        )
    sidecar_path = observation_dir / f"{label}.json"
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    pipfile_bytes = (observation_dir / f"{label}.Pipfile.bin").read_bytes()
    lock_bytes = (observation_dir / f"{label}.Pipfile.lock.bin").read_bytes()
    if sha256_hex(pipfile_bytes) != sidecar["pipfile"]["sha256"]:
        raise AssertionError(f"reader {label}: recorded Pipfile digest disagrees")
    if sha256_hex(lock_bytes) != sidecar["lock"]["sha256"]:
        raise AssertionError(f"reader {label}: recorded lock digest disagrees")
    return ReaderObservation(
        label=label,
        pipfile_bytes=pipfile_bytes,
        lock_bytes=lock_bytes,
        pipfile_digest=sidecar["pipfile"]["sha256"],
        lock_digest=sidecar["lock"]["sha256"],
        sidecar=sidecar,
    )


# ---------------------------------------------------------------------------
# Failure journal: append-only preservation of the interrupted scene's cause
# ---------------------------------------------------------------------------

class FailureJournal:
    """Append-only JSON evidence of publication failures and recovery."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.events: list[dict[str, Any]] = []
        if self.path.exists():
            self.events = json.loads(self.path.read_text(encoding="utf-8"))

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        recorded = {"at": _now_iso(), **event}
        self.events.append(recorded)
        self.path.write_text(
            json.dumps(self.events, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return recorded

    def record_disk_failure(
        self,
        *,
        update_id: str,
        stage: str,
        exc: BaseException,
        pipfile_digest: str,
        lock_digest: str,
    ) -> dict[str, Any]:
        return self.append(
            {
                "kind": "disk-write-failure",
                "update_id": update_id,
                "stage": stage,
                "error_type": type(exc).__name__,
                "errno": getattr(exc, "errno", None),
                "message": str(exc),
                "traceback": traceback.format_exc(),
                "pipfile_sha256": pipfile_digest,
                "lock_sha256": lock_digest,
            }
        )

    def resolve(
        self, *, update_id: str, pipfile_digest: str, lock_digest: str
    ) -> dict[str, Any]:
        return self.append(
            {
                "kind": "publication-recovered",
                "update_id": update_id,
                "verified_pipfile_sha256": pipfile_digest,
                "verified_lock_sha256": lock_digest,
            }
        )


# ---------------------------------------------------------------------------
# Independent criteria: digest pairing and real sync-input coherence
# ---------------------------------------------------------------------------

def digest_pairing(
    pipfile_bytes: bytes,
    lock_bytes: bytes,
    trusted_pairs: set[tuple[str, str]],
) -> tuple[bool, str, str, str]:
    pipfile_digest = sha256_hex(pipfile_bytes) if pipfile_bytes else ""
    lock_digest = sha256_hex(lock_bytes) if lock_bytes else ""
    ok = bool(pipfile_bytes and lock_bytes) and (pipfile_digest, lock_digest) in trusted_pairs
    detail = (
        f"digest pair=({pipfile_digest[:12]}, {lock_digest[:12]}) "
        f"{'matches a trusted publication pair' if ok else 'matches NO trusted publication pair'}"
    )
    return ok, detail, pipfile_digest, lock_digest


def pipfile_generation_map(pipfile_doc: dict[str, Any]) -> dict[str, str]:
    generations: dict[str, str] = {}
    for group in PIPFILE_GROUPS:
        spec = pipfile_doc.get(group, {}).get(PROBE_PACKAGE[group])
        tag = marker_tag_from_version(spec)
        if tag:
            generations[group] = tag
    return generations


def lock_generation_map(lock_doc: dict[str, Any]) -> dict[str, str]:
    generations: dict[str, str] = {}
    for group in PIPFILE_GROUPS:
        entry = lock_doc.get(LOCK_CATEGORY[group], {}).get(PROBE_PACKAGE[group])
        version = entry.get("version", "") if isinstance(entry, dict) else entry
        tag = marker_tag_from_version(version)
        if tag:
            generations[group] = tag
    return generations


@dataclass(frozen=True)
class SyncInput:
    pipfile_group: str
    lock_category: str
    name: str
    spec: str
    generation: str | None
    requirement_line: str


def extract_sync_inputs(lock_bytes: bytes) -> list[SyncInput]:
    """Materialise exactly the requirements sync would hand to pip.

    Uses Pipenv's own ``requirement_from_lockfile`` -- the same translator the
    legacy lockfile ``get_requirements`` path (used by ``do_install_dependencies``
    with ``skip_lock=False``) calls.
    """
    lock_doc = json.loads(lock_bytes.decode("utf-8"))
    inputs: list[SyncInput] = []
    for group in PIPFILE_GROUPS:
        category = LOCK_CATEGORY[group]
        for name, entry in lock_doc.get(category, {}).items():
            if isinstance(entry, str):
                spec = entry
                translator_input: Any = entry
            else:
                spec = entry.get("version", "") or ""
                translator_input = entry
            line = requirement_from_lockfile(
                name, translator_input, include_hashes=True, include_markers=True
            )
            inputs.append(
                SyncInput(
                    pipfile_group=group,
                    lock_category=category,
                    name=name,
                    spec=spec,
                    generation=marker_tag_from_version(spec),
                    requirement_line=line,
                )
            )
    return inputs


def sync_coherence(
    pipfile_bytes: bytes, lock_bytes: bytes
) -> tuple[bool, list[str], list[SyncInput]]:
    """Independent oracle: do the real sync inputs realise the Pipfile constraints?"""
    pipfile_doc = tomllib.loads(pipfile_bytes.decode("utf-8"))
    inputs = extract_sync_inputs(lock_bytes)
    problems: list[str] = []
    for group in PIPFILE_GROUPS:
        package = PROBE_PACKAGE[group]
        pipfile_spec = pipfile_doc.get(group, {}).get(package)
        if not isinstance(pipfile_spec, str):
            problems.append(f"{group}: Pipfile has no string constraint for {package}")
            continue
        matches = [item for item in inputs if item.pipfile_group == group and item.name == package]
        if not matches:
            problems.append(f"{group}: sync inputs contain no {package}")
            continue
        sync_input = matches[0]
        pipfile_tag = marker_tag_from_version(pipfile_spec)
        tag_mismatch = (
            pipfile_tag is not None and pipfile_tag != sync_input.generation
        )
        spec_mismatch = pipfile_spec.strip() != sync_input.spec.strip()
        if spec_mismatch or tag_mismatch:
            problems.append(
                f"{group}/{package}: Pipfile constraint {pipfile_spec!r} (marker "
                f"{pipfile_tag!r}) but the actual sync input from the lock is "
                f"{sync_input.spec!r} (marker {sync_input.generation!r}; pip line: "
                f"{sync_input.requirement_line})"
            )
    return not problems, problems, inputs


# ---------------------------------------------------------------------------
# Acceptance policy: the pairing gate and the parse-only double
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    detail: str
    sync_allowed: bool
    pipfile_generation: str | None
    lock_generation: str | None
    pipfile_digest: str | None
    lock_digest: str | None
    checks: dict[str, bool]


MetaHashProvider = Callable[[bytes], str]


class PairingGate:
    """Policy pinned by this regression: sync accepts only a paired publication.

    A state is sync-acceptable iff the recorded bytes (a) parse, (b) form a
    trusted byte-digest pair from one publication, (c) satisfy the native
    Pipenv lock->Pipfile hash binding, (d) agree on generation markers across
    groups when markers are present, and (e) yield real sync inputs matching
    every updated Pipfile group.  Anything else is explicitly incomplete.
    """

    def __init__(
        self,
        trusted_pairs: set[tuple[str, str]] | None = None,
        meta_hash_provider: MetaHashProvider | None = None,
        current_generation: str = GEN2,
    ) -> None:
        # Store the caller's set by reference so candidate pairs registered
        # after gate construction (the scenario prepares generations over
        # time) are visible to later evaluations.
        self.trusted_pairs: set[tuple[str, str]] = (
            trusted_pairs if trusted_pairs is not None else set()
        )
        self.meta_hash_provider = meta_hash_provider
        self.current_generation = current_generation

    def evaluate(
        self,
        pipfile_bytes: bytes | None,
        lock_bytes: bytes | None,
        *,
        failure_cause: str | None = None,
    ) -> Verdict:
        pf_digest = sha256_hex(pipfile_bytes) if pipfile_bytes else None
        lk_digest = sha256_hex(lock_bytes) if lock_bytes else None

        if not pipfile_bytes:
            return self._incomplete(
                "missing_pipfile", "Pipfile is absent or empty; no publication candidate",
                pf_digest, lk_digest, {},
            )
        if not lock_bytes:
            return self._incomplete(
                "missing_lockfile", "Pipfile.lock is absent or empty; publication never completed",
                pf_digest, lk_digest, {},
            )

        checks: dict[str, bool] = {}

        try:
            pipfile_doc = tomllib.loads(pipfile_bytes.decode("utf-8"))
            checks["pipfile_parses"] = True
        except Exception as exc:  # parse failure is evidence, not completion
            return self._incomplete(
                "unparseable_pipfile",
                f"Pipfile cannot be parsed: {type(exc).__name__}: {exc}",
                pf_digest, lk_digest, {"pipfile_parses": False},
            )

        try:
            lock_doc = json.loads(lock_bytes.decode("utf-8"))
            checks["lock_parses"] = True
        except Exception as exc:
            return self._incomplete(
                "unparseable_lockfile",
                f"Pipfile.lock cannot be parsed: {type(exc).__name__}: {exc}",
                pf_digest, lk_digest, {"lock_parses": False},
            )

        digest_ok, digest_detail, _, _ = digest_pairing(
            pipfile_bytes, lock_bytes, self.trusted_pairs
        )
        checks["byte_digest_pair_matches_publication"] = digest_ok

        meta_hash = (lock_doc.get("_meta") or {}).get("hash", {}).get("sha256")
        meta_ok = False
        if meta_hash and self.meta_hash_provider is not None:
            try:
                meta_ok = self.meta_hash_provider(pipfile_bytes) == meta_hash
            except Exception:
                meta_ok = False
        checks["lock_meta_hash_binds_pipfile"] = meta_ok

        pipfile_gens = pipfile_generation_map(pipfile_doc)
        lock_gens = lock_generation_map(lock_doc)
        pipfile_tags = set(pipfile_gens.values())
        lock_tags = set(lock_gens.values())
        if pipfile_tags or lock_tags:
            generation_ok = (
                pipfile_gens == lock_gens
                and len(pipfile_tags) == 1
                and pipfile_tags == lock_tags
            )
        else:
            # Unmarked legacy files are legitimate old combinations; the
            # digest pair, native hash and sync-input coherence establish them.
            generation_ok = True
        checks["generation_markers_pair_across_groups"] = generation_ok

        try:
            sync_ok, sync_problems, _inputs = sync_coherence(pipfile_bytes, lock_bytes)
        except Exception as exc:
            sync_ok = False
            sync_problems = [
                f"sync input extraction failed: {type(exc).__name__}: {exc}"
            ]
        checks["actual_sync_inputs_match_pipfile_groups"] = sync_ok

        if all(checks.values()):
            tag = next(iter(pipfile_tags), None)
            if tag == self.current_generation:
                status = ACCEPT_PAIRED
                reason = "paired_current_generation"
                detail = (
                    f"paired {self.current_generation} Pipfile+lock across "
                    f"{len(PIPFILE_GROUPS)} groups; byte digests, native hash and "
                    "actual sync inputs all agree"
                )
            else:
                status = ACCEPT_LEGACY
                reason = "paired_legacy_generation"
                detail = (
                    f"legitimate paired old combination (generation marker="
                    f"{tag or 'unmarked'}); sync may consume its own inputs"
                )
            return Verdict(
                status=status,
                reason=reason,
                detail=detail,
                sync_allowed=True,
                pipfile_generation=tag,
                lock_generation=next(iter(lock_tags), None),
                pipfile_digest=pf_digest,
                lock_digest=lk_digest,
                checks=checks,
            )

        if pipfile_tags or lock_tags:
            if pipfile_tags != lock_tags:
                reason = "mixed_generation"
                detail = (
                    "two parseable files belong to different update generations: "
                    f"Pipfile markers={sorted(pipfile_tags) or 'none'}, "
                    f"lock markers={sorted(lock_tags) or 'none'}"
                )
            elif not digest_ok:
                reason = "byte_digest_pair_mismatch"
                detail = digest_detail
            elif not meta_ok:
                reason = "lock_meta_hash_mismatch"
                detail = "Pipfile.lock _meta.hash.sha256 does not bind the recorded Pipfile"
            elif not generation_ok:
                reason = "generation_marker_mismatch"
                detail = (
                    "generation markers disagree across groups: "
                    f"pipfile={pipfile_gens}, lock={lock_gens}"
                )
            elif not sync_ok:
                reason = "sync_input_mismatch"
                detail = "actual sync inputs do not match the Pipfile groups: " + "; ".join(
                    sync_problems
                )
            else:
                reason = "incomplete_publication"
                detail = "pair fails publication acceptance checks"
        else:
            if not digest_ok:
                reason = "byte_digest_pair_mismatch"
                detail = digest_detail
            elif not meta_ok:
                reason = "lock_meta_hash_mismatch"
                detail = "Pipfile.lock _meta.hash.sha256 does not bind the recorded Pipfile"
            elif not sync_ok:
                reason = "sync_input_mismatch"
                detail = "actual sync inputs do not match the Pipfile groups: " + "; ".join(
                    sync_problems
                )
            else:
                reason = "incomplete_publication"
                detail = "pair fails publication acceptance checks"

        if failure_cause:
            detail = f"{detail} | preserved failure scene: {failure_cause}"
        return Verdict(
            status=INCOMPLETE,
            reason=reason,
            detail=detail,
            sync_allowed=False,
            pipfile_generation=next(iter(pipfile_tags), None),
            lock_generation=next(iter(lock_tags), None),
            pipfile_digest=pf_digest,
            lock_digest=lk_digest,
            checks=checks,
        )

    @staticmethod
    def _incomplete(
        reason: str,
        detail: str,
        pipfile_digest: str | None,
        lock_digest: str | None,
        checks: dict[str, bool],
    ) -> Verdict:
        return Verdict(
            status=INCOMPLETE,
            reason=reason,
            detail=detail,
            sync_allowed=False,
            pipfile_generation=None,
            lock_generation=None,
            pipfile_digest=pipfile_digest,
            lock_digest=lock_digest,
            checks=checks,
        )


class ParseOnlyGate:
    """The naive double under test: accept iff both files each parse.

    This is the checker the on-call was implicitly relying on after the disk
    failure.  It has no generation, digest or sync-input notion.
    """

    name = "parse-only-each-file"

    def evaluate(
        self,
        pipfile_bytes: bytes | None,
        lock_bytes: bytes | None,
        *,
        failure_cause: str | None = None,
    ) -> Verdict:
        pipfile_ok = True
        pipfile_error = ""
        try:
            tomllib.loads((pipfile_bytes or b"").decode("utf-8"))
        except Exception as exc:
            pipfile_ok = False
            pipfile_error = f"{type(exc).__name__}: {exc}"
        lock_ok = True
        lock_error = ""
        try:
            json.loads((lock_bytes or b"").decode("utf-8"))
        except Exception as exc:
            lock_ok = False
            lock_error = f"{type(exc).__name__}: {exc}"

        checks = {"pipfile_parses": pipfile_ok, "lock_parses": lock_ok}
        if pipfile_ok and lock_ok:
            return Verdict(
                status=ACCEPT_PAIRED,
                reason="both_files_parse",
                detail="double accepted because Pipfile and Pipfile.lock each parse",
                sync_allowed=True,
                pipfile_generation=None,
                lock_generation=None,
                pipfile_digest=sha256_hex(pipfile_bytes) if pipfile_bytes else None,
                lock_digest=sha256_hex(lock_bytes) if lock_bytes else None,
                checks=checks,
            )
        return Verdict(
            status=INCOMPLETE,
            reason="parse_failure",
            detail=f"parse-only double rejected: pipfile={pipfile_error or 'ok'} "
            f"lock={lock_error or 'ok'}",
            sync_allowed=False,
            pipfile_generation=None,
            lock_generation=None,
            pipfile_digest=sha256_hex(pipfile_bytes) if pipfile_bytes else None,
            lock_digest=sha256_hex(lock_bytes) if lock_bytes else None,
            checks=checks,
        )


@dataclass(frozen=True)
class LabeledSnapshot:
    label: str
    pipfile_bytes: bytes
    lock_bytes: bytes
    expected_complete: bool


def soundness_violations(
    gate: Any, snapshots: list[LabeledSnapshot]
) -> list[tuple[str, str, str]]:
    """Run a gate over labeled states; return false-rejects/false-accepts."""
    violations: list[tuple[str, str, str]] = []
    for snapshot in snapshots:
        verdict = gate.evaluate(snapshot.pipfile_bytes, snapshot.lock_bytes)
        if snapshot.expected_complete and not verdict.sync_allowed:
            violations.append((snapshot.label, "false-reject", verdict.reason))
        if not snapshot.expected_complete and verdict.sync_allowed:
            violations.append((snapshot.label, "false-accept", verdict.reason))
    return violations


def regression_passes(gate: Any, snapshots: list[LabeledSnapshot]) -> bool:
    return not soundness_violations(gate, snapshots)


# ---------------------------------------------------------------------------
# Sync executor double: records the real inputs sync is asked to install
# ---------------------------------------------------------------------------

class RecordingSync:
    def __init__(self) -> None:
        self.runs: list[tuple[str, tuple[SyncInput, ...]]] = []
        self.blocks: list[tuple[str, str]] = []

    def run(self, inputs: list[SyncInput]) -> None:
        self.runs.append(("sync", tuple(inputs)))

    def blocked(self, reason: str, label: str) -> None:
        self.blocks.append((label, reason))


# ---------------------------------------------------------------------------
# Scenario harness: real project directory, real atomic publication primitive,
# real reader subprocess, both gates and the sync double.
# ---------------------------------------------------------------------------

class BoundaryHarness:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.project_dir = self.root / "project"
        self.observation_dir = self.root / "observations"
        self.hash_dir = self.root / "hashcalc"
        self.project_dir.mkdir(parents=True, exist_ok=True)
        self.observation_dir.mkdir(parents=True, exist_ok=True)
        self.hash_dir.mkdir(parents=True, exist_ok=True)

        self.reader_script = self.root / "reader_subprocess.py"
        self.reader_script.write_text(READER_SCRIPT, encoding="utf-8")

        self.pipfile_path = self.project_dir / "Pipfile"
        self.lock_path = self.project_dir / "Pipfile.lock"
        self.journal = FailureJournal(self.project_dir / "publication-journal.json")

        self.trusted_pairs: set[tuple[str, str]] = set()
        self.gate = PairingGate(
            trusted_pairs=self.trusted_pairs,
            meta_hash_provider=self._meta_hash_provider,
            current_generation=GEN2,
        )
        self.parse_gate = ParseOnlyGate()
        self.sync = RecordingSync()

        self.observations: dict[str, ReaderObservation] = {}
        self.verdicts: dict[str, tuple[Verdict, Verdict]] = {}

    def _meta_hash_provider(self, pipfile_bytes: bytes) -> str:
        return real_pipfile_meta_hash(pipfile_bytes, self.hash_dir / "gate-meta")

    def make_candidate(self, update_id: str, generation: str) -> CandidatePair:
        candidate = CandidatePair.create(update_id, generation, self.hash_dir)
        self.trusted_pairs.add((candidate.pipfile_digest, candidate.lock_digest))
        return candidate

    @staticmethod
    def atomic_publish(target: Path, data: bytes) -> None:
        """Publish through Pipenv's real atomic-write boundary (temp+replace)."""
        with atomic_open_for_write(target, binary=True) as stream:
            stream.write(data)

    def checkpoint(
        self, label: str, *, failure_cause: str | None = None
    ) -> tuple[ReaderObservation, Verdict, Verdict]:
        observation = run_reader(
            sys.executable,
            self.reader_script,
            self.pipfile_path,
            self.lock_path,
            self.observation_dir,
            label,
        )
        self.observations[label] = observation
        verdict = self.gate.evaluate(
            observation.pipfile_bytes,
            observation.lock_bytes,
            failure_cause=failure_cause,
        )
        parse_verdict = self.parse_gate.evaluate(
            observation.pipfile_bytes, observation.lock_bytes
        )
        self.verdicts[label] = (verdict, parse_verdict)
        if verdict.sync_allowed:
            self.sync.run(extract_sync_inputs(observation.lock_bytes))
        else:
            self.sync.blocked(verdict.reason, label)
        return observation, verdict, parse_verdict


@dataclass
class HappyReport:
    harness: BoundaryHarness
    legacy: CandidatePair
    current: CandidatePair
    observation: ReaderObservation
    verdict: Verdict
    parse_verdict: Verdict


def run_happy_scenario(root: Path) -> HappyReport:
    """Clean normal publication: old G1 pair -> G2 candidates paired and published."""
    harness = BoundaryHarness(root)
    legacy = harness.make_candidate(LEGACY_UPDATE_ID, GEN1)
    harness.atomic_publish(harness.pipfile_path, legacy.pipfile_bytes)
    harness.atomic_publish(harness.lock_path, legacy.lock_bytes)
    harness.journal.append(
        {
            "kind": "publication-committed",
            "update_id": legacy.update_id,
            "generation": GEN1,
            "pipfile_sha256": legacy.pipfile_digest,
            "lock_sha256": legacy.lock_digest,
        }
    )

    current = harness.make_candidate(UPDATE_ID, GEN2)
    # Real grouped update publishes the Pipfile first, then the lock.
    harness.atomic_publish(harness.pipfile_path, current.pipfile_bytes)
    harness.atomic_publish(harness.lock_path, current.lock_bytes)
    harness.journal.append(
        {
            "kind": "publication-committed",
            "update_id": current.update_id,
            "generation": GEN2,
            "pipfile_sha256": current.pipfile_digest,
            "lock_sha256": current.lock_digest,
        }
    )

    observation, verdict, parse_verdict = harness.checkpoint("happy_paired")
    return HappyReport(harness, legacy, current, observation, verdict, parse_verdict)


@dataclass
class InterruptedReport:
    harness: BoundaryHarness
    legacy: CandidatePair
    current: CandidatePair
    failure_event: dict[str, Any]
    recovery_errors: list[BaseException]
    checkpoint_labels: tuple[str, ...]
    post_failure_lock_digest: str
    post_failure_temp_litter: tuple[str, ...]


CP1 = "cp1_candidate_prepared"
CP2 = "cp2_first_file_visible"
CP3 = "cp3_recovery_started_reader_entered"
CP4 = "cp4_recovered_paired"


def run_interrupted_scenario(root: Path) -> InterruptedReport:
    """Replay the three required stop points with a real interleaved reader."""
    harness = BoundaryHarness(root)

    # The already-deployed legitimate old combination (generation 1).
    legacy = harness.make_candidate(LEGACY_UPDATE_ID, GEN1)
    harness.atomic_publish(harness.pipfile_path, legacy.pipfile_bytes)
    harness.atomic_publish(harness.lock_path, legacy.lock_bytes)
    harness.journal.append(
        {
            "kind": "publication-committed",
            "update_id": legacy.update_id,
            "generation": GEN1,
            "pipfile_sha256": legacy.pipfile_digest,
            "lock_sha256": legacy.lock_digest,
        }
    )

    # Candidate preparation for the cross-group gen2 update: bytes are rendered
    # and digested but nothing on the published paths has changed yet.
    current = harness.make_candidate(UPDATE_ID, GEN2)

    # Stop 1: after candidate preparation -- the reader opens the old valid pair.
    harness.checkpoint(CP1)

    # First file becomes visible: the gen2 Pipfile is atomically replaced.
    harness.atomic_publish(harness.pipfile_path, current.pipfile_bytes)

    # Stop 2: after the first file is visible -- Pipfile is gen2, lock still gen1.
    harness.checkpoint(CP2)

    # The second file's publication hits the disk-write failure (ENOSPC).  The
    # real atomic primitive must preserve the previous (gen1) lock and drop
    # its temp file; the cause is preserved in the append-only journal.
    failure_event: dict[str, Any] = {}
    try:
        with atomic_open_for_write(harness.lock_path, binary=True) as stream:
            stream.write(current.lock_bytes)
            stream.flush()
            raise OSError(
                errno.ENOSPC,
                "simulated disk write failure: No space left on device",
            )
    except OSError as exc:
        failure_event = harness.journal.record_disk_failure(
            update_id=UPDATE_ID,
            stage="publish:Pipfile.lock",
            exc=exc,
            pipfile_digest=current.pipfile_digest,
            lock_digest=current.lock_digest,
        )
    else:  # pragma: no cover - the injected fault must always fire
        raise AssertionError("injected disk-write failure did not propagate")

    # Capture the failure scene immediately: the atomic primitive must have
    # left the previously published (gen1) lock byte-for-byte in place.
    post_failure_lock_digest = sha256_hex(harness.lock_path.read_bytes())
    post_failure_temp_litter = list(harness.project_dir.glob(".__atomic-write*"))

    # Recovery call starts.  Synchronize the third reader at the replace
    # boundary of the recovery lock commit: the new lock bytes are staged in
    # the temp file but the published Pipfile.lock path still shows gen1 when
    # the reader process opens it.
    replace_entered = threading.Event()
    reader_finished = threading.Event()
    original_path_replace = Path.replace

    def gated_replace(self: Path, target: Path) -> Any:
        if self.name.startswith(".__atomic-write") and Path(target).name == "Pipfile.lock":
            replace_entered.set()
            if not reader_finished.wait(timeout=20):
                raise RuntimeError("timed out waiting for the interleaved reader")
        return original_path_replace(self, target)

    recovery_errors: list[BaseException] = []

    def recovery() -> None:
        try:
            harness.journal.append({"kind": "recovery-started", "update_id": UPDATE_ID})
            with patch.object(Path, "replace", new=gated_replace):
                harness.atomic_publish(harness.lock_path, current.lock_bytes)
            harness.journal.append(
                {
                    "kind": "recovery-committed",
                    "update_id": UPDATE_ID,
                    "pipfile_sha256": current.pipfile_digest,
                    "lock_sha256": current.lock_digest,
                }
            )
        except BaseException as exc:  # captured so the test can fail loudly
            recovery_errors.append(exc)

    recovery_thread = threading.Thread(target=recovery, name="pubgen-recovery")
    recovery_thread.start()
    if not replace_entered.wait(timeout=20):
        recovery_thread.join(timeout=5)
        raise AssertionError("recovery never reached the atomic replace boundary")

    # Stop 3: recovery has started (and is parked at replace); a *different
    # process* enters and records what it actually opens.
    errno_value = failure_event.get("errno")
    errno_name = errno.errorcode.get(errno_value, "") if isinstance(errno_value, int) else ""
    cause_summary = (
        f"{failure_event.get('error_type')}[errno={errno_value} {errno_name}]: "
        f"{failure_event.get('message')}"
    )
    harness.checkpoint(CP3, failure_cause=cause_summary)
    reader_finished.set()
    recovery_thread.join(timeout=20)
    if recovery_thread.is_alive():
        raise AssertionError("recovery thread did not finish after reader release")
    if recovery_errors:
        raise recovery_errors[0]

    # Recovery completes the pair; a final reader confirms the repaired scene.
    harness.checkpoint(CP4)
    harness.journal.resolve(
        update_id=UPDATE_ID,
        pipfile_digest=current.pipfile_digest,
        lock_digest=current.lock_digest,
    )

    return InterruptedReport(
        harness=harness,
        legacy=legacy,
        current=current,
        failure_event=failure_event,
        recovery_errors=recovery_errors,
        checkpoint_labels=(CP1, CP2, CP3, CP4),
        post_failure_lock_digest=post_failure_lock_digest,
        post_failure_temp_litter=tuple(path.name for path in post_failure_temp_litter),
    )


# ---------------------------------------------------------------------------
# Labeled snapshot matrix shared by the policy and double-catch tests
# ---------------------------------------------------------------------------

@dataclass
class SnapshotMatrix:
    snapshots: list[LabeledSnapshot]
    trusted_pairs: set[tuple[str, str]]
    gate_provider: MetaHashProvider


def build_snapshot_matrix(tmp_path: Path) -> SnapshotMatrix:
    root = Path(tmp_path) / "matrix"
    g1 = CandidatePair.create("MATRIX-G1", GEN1, root / "hash")
    g2 = CandidatePair.create("MATRIX-G2", GEN2, root / "hash")
    trusted = {
        (g1.pipfile_digest, g1.lock_digest),
        (g2.pipfile_digest, g2.lock_digest),
    }

    # A genuinely legitimate OLD combination that predates the gen-marker
    # convention: plain pinned versions, native hash binding intact.
    unmarked_pipfile = (
        "[[source]]\n"
        'url = "https://pypi.org/simple"\n'
        "verify_ssl = true\n"
        'name = "pypi"\n\n'
        f"[{PIPFILE_GROUP_DEFAULT}]\n"
        f'{PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]} = "==1.0.0"\n\n'
        f"[{PIPFILE_GROUP_DEV}]\n"
        f'{PROBE_PACKAGE[PIPFILE_GROUP_DEV]} = "==1.0.0"\n\n'
        "[requires]\n"
        'python_version = "3.12"\n'
    ).encode("utf-8")
    unmarked_meta = real_pipfile_meta_hash(unmarked_pipfile, root / "hash" / "unmarked")
    unmarked_lock = encode_lock(
        {
            "_meta": {
                "hash": {"sha256": unmarked_meta},
                "pipfile-spec": 6,
                "sources": _source_block(),
                "requires": {"python_version": "3.12"},
            },
            "default": {
                PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]: {
                    "version": "==1.0.0",
                    "hashes": ["sha256:" + "a" * 64],
                }
            },
            "develop": {
                PROBE_PACKAGE[PIPFILE_GROUP_DEV]: {
                    "version": "==1.0.0",
                    "hashes": ["sha256:" + "b" * 64],
                }
            },
        }
    )
    trusted.add((sha256_hex(unmarked_pipfile), sha256_hex(unmarked_lock)))

    # Same generation markers but one lock byte/value changed after the fact.
    tampered_lock = g2.lock_bytes.replace(
        artifact_digest(PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT], GEN2).encode("utf-8"),
        b"0" * 64,
        1,
    )
    meta_tampered_lock = g2.lock_bytes.replace(
        g2.pipfile_meta_hash.encode("utf-8"), b"0" * 64, 1
    )

    snapshots = [
        LabeledSnapshot("legacy_g1_pair", g1.pipfile_bytes, g1.lock_bytes, True),
        LabeledSnapshot("current_g2_pair", g2.pipfile_bytes, g2.lock_bytes, True),
        LabeledSnapshot(
            "unmarked_legitimate_old_pair", unmarked_pipfile, unmarked_lock, True
        ),
        LabeledSnapshot("mixed_pf_g2_lock_g1", g2.pipfile_bytes, g1.lock_bytes, False),
        LabeledSnapshot("mixed_pf_g1_lock_g2", g1.pipfile_bytes, g2.lock_bytes, False),
        LabeledSnapshot("missing_lockfile", g2.pipfile_bytes, b"", False),
        LabeledSnapshot("missing_pipfile", b"", g2.lock_bytes, False),
        LabeledSnapshot("garbage_pipfile", b"this is not valid = [toml", g2.lock_bytes, False),
        LabeledSnapshot("garbage_lockfile", g2.pipfile_bytes, b"{not valid json", False),
        LabeledSnapshot("digest_tampered_lock", g2.pipfile_bytes, tampered_lock, False),
        LabeledSnapshot(
            "meta_hash_tampered_lock", g2.pipfile_bytes, meta_tampered_lock, False
        ),
    ]

    def provider(pipfile_bytes: bytes) -> str:
        return real_pipfile_meta_hash(pipfile_bytes, root / "gate-meta")

    return SnapshotMatrix(snapshots, trusted, provider)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_synthetic_generation_markers_are_distinct_valid_and_cross_two_groups():
    from pipenv.vendor.packaging.version import Version

    g1_pipfile = build_pipfile_text(GEN1).encode("utf-8")
    g2_pipfile = build_pipfile_text(GEN2).encode("utf-8")
    assert g1_pipfile != g2_pipfile

    for generation, pipfile_bytes in ((GEN1, g1_pipfile), (GEN2, g2_pipfile)):
        document = tomllib.loads(pipfile_bytes.decode("utf-8"))
        for group in PIPFILE_GROUPS:
            spec = document[group][PROBE_PACKAGE[group]]
            assert marker_tag_from_version(spec) == generation
            # The synthetic marker version is a real PEP 440 version.
            Version(GEN_VERSION[generation][group])

    g1_lock = encode_lock(build_lock_dict(GEN1, "0" * 64))
    g2_lock = encode_lock(build_lock_dict(GEN2, "0" * 64))
    assert lock_generation_map(json.loads(g1_lock)) == {
        PIPFILE_GROUP_DEFAULT: GEN1,
        PIPFILE_GROUP_DEV: GEN1,
    }
    assert lock_generation_map(json.loads(g2_lock)) == {
        PIPFILE_GROUP_DEFAULT: GEN2,
        PIPFILE_GROUP_DEV: GEN2,
    }


def test_normal_publication_pairs_both_new_files(tmp_path):
    """First acceptance proof: a clean update publishes a matching gen2 pair."""
    report = run_happy_scenario(tmp_path / "happy")
    observation = report.observation
    verdict = report.verdict

    assert verdict.status == ACCEPT_PAIRED
    assert verdict.sync_allowed is True
    assert verdict.reason == "paired_current_generation"
    assert observation.pipfile_digest == report.current.pipfile_digest
    assert observation.lock_digest == report.current.lock_digest
    assert verdict.checks == {
        "pipfile_parses": True,
        "lock_parses": True,
        "byte_digest_pair_matches_publication": True,
        "lock_meta_hash_binds_pipfile": True,
        "generation_markers_pair_across_groups": True,
        "actual_sync_inputs_match_pipfile_groups": True,
    }
    # The reader's copied bytes are exactly what the digests describe.
    assert sha256_hex(observation.pipfile_bytes) == observation.pipfile_digest
    assert sha256_hex(observation.lock_bytes) == observation.lock_digest

    # The real sync boundary receives both groups' gen2 inputs.
    assert len(report.harness.sync.runs) == 1
    sync_inputs = report.harness.sync.runs[0][1]
    lines = [item.requirement_line for item in sync_inputs]
    assert len(lines) == 2
    assert any(
        item.pipfile_group == PIPFILE_GROUP_DEFAULT
        and item.name == PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]
        and item.generation == GEN2
        and f"{PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]}==2.0.0+gen2" in item.requirement_line
        and "--hash=sha256:" in item.requirement_line
        for item in sync_inputs
    )
    assert any(
        item.pipfile_group == PIPFILE_GROUP_DEV
        and item.name == PROBE_PACKAGE[PIPFILE_GROUP_DEV]
        and item.generation == GEN2
        and f"{PROBE_PACKAGE[PIPFILE_GROUP_DEV]}==2.0.0+gen2" in item.requirement_line
        for item in sync_inputs
    )
    # The naive parse-only double also says yes here -- the contrast is the
    # mixed-generation scene covered below.
    assert report.parse_verdict.sync_allowed is True


def test_legitimate_old_combination_remains_sync_accepted(tmp_path):
    """Backward compatibility: a consistent gen1 pair is accepted with its inputs."""
    harness = BoundaryHarness(tmp_path / "legacy")
    legacy = harness.make_candidate(LEGACY_UPDATE_ID, GEN1)
    harness.atomic_publish(harness.pipfile_path, legacy.pipfile_bytes)
    harness.atomic_publish(harness.lock_path, legacy.lock_bytes)

    observation, verdict, parse_verdict = harness.checkpoint("legacy_reader")

    assert verdict.status == ACCEPT_LEGACY
    assert verdict.reason == "paired_legacy_generation"
    assert verdict.sync_allowed is True
    assert verdict.pipfile_generation == GEN1
    assert verdict.lock_generation == GEN1
    assert verdict.checks["byte_digest_pair_matches_publication"] is True
    assert verdict.checks["lock_meta_hash_binds_pipfile"] is True
    assert parse_verdict.sync_allowed is True

    assert len(harness.sync.runs) == 1
    lines = [item.requirement_line for item in harness.sync.runs[0][1]]
    assert len(lines) == 2
    assert all("+gen1" in line for line in lines)
    assert harness.sync.blocks == []


def test_interrupted_update_three_checkpoints_record_what_reader_opened(tmp_path):
    """The core regression: stop at the three boundaries and judge reader bytes."""
    report = run_interrupted_scenario(tmp_path / "interrupted")
    harness = report.harness

    assert report.recovery_errors == []
    assert set(report.checkpoint_labels) == {CP1, CP2, CP3, CP4}

    # ---- preserved failure cause -------------------------------------------
    failure = report.failure_event
    assert failure["kind"] == "disk-write-failure"
    assert failure["update_id"] == UPDATE_ID
    assert failure["stage"] == "publish:Pipfile.lock"
    assert failure["error_type"] == "OSError"
    assert failure["errno"] == errno.ENOSPC
    assert "No space left on device" in failure["message"]
    assert "OSError" in failure["traceback"]
    assert "[Errno 28]" in failure["traceback"]
    assert failure["pipfile_sha256"] == report.current.pipfile_digest
    # The append-only journal still carries the failure after recovery.
    journal_kinds = [event["kind"] for event in harness.journal.events]
    assert "disk-write-failure" in journal_kinds
    assert "recovery-started" in journal_kinds
    assert "recovery-committed" in journal_kinds
    assert "publication-recovered" in journal_kinds
    persisted = json.loads(harness.journal.path.read_text(encoding="utf-8"))
    assert any(event["kind"] == "disk-write-failure" for event in persisted)

    # Immediately after the failed atomic lock publish the previous gen1 lock
    # was preserved byte-for-byte and the failed temp file was cleaned up.
    assert report.post_failure_lock_digest == report.legacy.lock_digest
    assert report.post_failure_temp_litter == ()
    # After the full scenario the live lock is the recovered gen2 pair.
    assert sha256_hex(harness.lock_path.read_bytes()) == report.current.lock_digest

    # ---- stop 1: after candidate preparation -------------------------------
    cp1_obs = harness.observations[CP1]
    cp1_verdict, cp1_parse = harness.verdicts[CP1]
    assert cp1_obs.pipfile_digest == report.legacy.pipfile_digest
    assert cp1_obs.lock_digest == report.legacy.lock_digest
    assert cp1_verdict.sync_allowed is True
    assert cp1_verdict.status == ACCEPT_LEGACY
    assert cp1_parse.sync_allowed is True

    # ---- stop 2: after the first file (Pipfile) is visible -----------------
    cp2_obs = harness.observations[CP2]
    cp2_verdict, cp2_parse = harness.verdicts[CP2]
    assert cp2_obs.pipfile_digest == report.current.pipfile_digest  # new gen2 Pipfile
    assert cp2_obs.lock_digest == report.legacy.lock_digest  # old gen1 lock
    assert cp2_verdict.status == INCOMPLETE
    assert cp2_verdict.reason == "mixed_generation"
    assert cp2_verdict.sync_allowed is False
    assert cp2_verdict.pipfile_generation == GEN2
    assert cp2_verdict.lock_generation == GEN1
    assert cp2_verdict.checks["byte_digest_pair_matches_publication"] is False
    assert cp2_verdict.checks["lock_meta_hash_binds_pipfile"] is False
    assert cp2_verdict.checks["generation_markers_pair_across_groups"] is False
    assert cp2_verdict.checks["actual_sync_inputs_match_pipfile_groups"] is False
    # The naive parse-only double wrongly accepts this exact recorded scene.
    assert cp2_parse.sync_allowed is True
    assert cp2_parse.reason == "both_files_parse"

    # ---- stop 3: recovery started, reader already entered ------------------
    cp3_obs = harness.observations[CP3]
    cp3_verdict, cp3_parse = harness.verdicts[CP3]
    # The reader opened the published paths while the recovery replace was
    # parked: Pipfile gen2 + the still-visible gen1 lock.
    assert cp3_obs.pipfile_digest == report.current.pipfile_digest
    assert cp3_obs.lock_digest == report.legacy.lock_digest
    assert cp3_verdict.status == INCOMPLETE
    assert cp3_verdict.reason == "mixed_generation"
    assert cp3_verdict.sync_allowed is False
    assert "preserved failure scene" in cp3_verdict.detail
    assert "ENOSPC" in cp3_verdict.detail
    assert cp3_parse.sync_allowed is True  # the double again mis-accepts

    # The recorded CP3 bytes are immutable evidence: after recovery the live
    # lock is gen2, but the reader's CP3 copy remains the gen1 bytes it opened.
    assert cp3_obs.lock_bytes == report.legacy.lock_bytes
    assert sha256_hex(harness.lock_path.read_bytes()) == report.current.lock_digest

    # ---- stop 4 / final: recovery paired the two gen2 files -----------------
    cp4_obs = harness.observations[CP4]
    cp4_verdict, cp4_parse = harness.verdicts[CP4]
    assert cp4_obs.pipfile_digest == report.current.pipfile_digest
    assert cp4_obs.lock_digest == report.current.lock_digest
    assert cp4_verdict.status == ACCEPT_PAIRED
    assert cp4_verdict.sync_allowed is True
    assert cp4_parse.sync_allowed is True

    # ---- sync dispatch policy ---------------------------------------------
    blocked_labels = {label: reason for label, reason in harness.sync.blocks}
    assert blocked_labels[CP2] == "mixed_generation"
    assert blocked_labels[CP3] == "mixed_generation"
    assert CP1 not in blocked_labels and CP4 not in blocked_labels
    assert len(harness.sync.runs) == 2  # CP1 legacy inputs + CP4 recovered inputs
    recovered_lines = [
        item.requirement_line for item in harness.sync.runs[1][1]
    ]
    assert sum("==2.0.0+gen2" in line for line in recovered_lines) == 2
    legacy_lines = [item.requirement_line for item in harness.sync.runs[0][1]]
    assert sum("==1.0.0+gen1" in line for line in legacy_lines) == 2

    # Every checkpoint left the reader's exact opened bytes on disk as evidence.
    for label in report.checkpoint_labels:
        assert (harness.observation_dir / f"{label}.json").is_file()
        assert (harness.observation_dir / f"{label}.Pipfile.bin").is_file()
        assert (harness.observation_dir / f"{label}.Pipfile.lock.bin").is_file()


def test_byte_digest_criterion_independently_rejects_cross_generation(tmp_path):
    g1 = CandidatePair.create("DIGEST-G1", GEN1, tmp_path / "h1")
    g2 = CandidatePair.create("DIGEST-G2", GEN2, tmp_path / "h2")
    trusted = {(g1.pipfile_digest, g1.lock_digest), (g2.pipfile_digest, g2.lock_digest)}

    ok_pair, _, pf_digest, lock_digest = digest_pairing(
        g2.pipfile_bytes, g2.lock_bytes, trusted
    )
    assert ok_pair is True
    assert pf_digest == sha256_hex(g2.pipfile_bytes)
    assert lock_digest == sha256_hex(g2.lock_bytes)

    mixed_ok, detail, _, _ = digest_pairing(g2.pipfile_bytes, g1.lock_bytes, trusted)
    assert mixed_ok is False
    assert "NO trusted publication pair" in detail

    # A one-value tamper inside an otherwise parseable gen2 lock breaks the
    # digest pairing even though markers and versions still look correct.
    tampered = g2.lock_bytes.replace(
        artifact_digest(PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT], GEN2).encode(),
        b"0" * 64,
        1,
    )
    tampered_ok, _, _, _ = digest_pairing(g2.pipfile_bytes, tampered, trusted)
    assert tampered_ok is False


def test_actual_sync_input_criterion_uses_real_pipenv_boundary(tmp_path):
    g1 = CandidatePair.create("SYNC-G1", GEN1, tmp_path / "h1")
    g2 = CandidatePair.create("SYNC-G2", GEN2, tmp_path / "h2")

    inputs_g2 = extract_sync_inputs(g2.lock_bytes)
    assert {item.pipfile_group for item in inputs_g2} == set(PIPFILE_GROUPS)
    default_input = next(
        item for item in inputs_g2 if item.pipfile_group == PIPFILE_GROUP_DEFAULT
    )
    assert default_input.lock_category == "default"
    assert default_input.requirement_line == (
        f"{PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]}==2.0.0+gen2 "
        f"--hash=sha256:{artifact_digest(PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT], GEN2)}"
    )
    assert "requirement_from_lockfile" not in default_input.requirement_line

    coherent, problems, _ = sync_coherence(g2.pipfile_bytes, g2.lock_bytes)
    assert coherent is True
    assert problems == []

    # Mixed generations: the real sync inputs materialise gen1 while the
    # Pipfile constraints demand gen2 in both groups.
    mixed_coherent, mixed_problems, mixed_inputs = sync_coherence(
        g2.pipfile_bytes, g1.lock_bytes
    )
    assert mixed_coherent is False
    assert len(mixed_problems) == 2
    assert all("gen2" in problem and "gen1" in problem for problem in mixed_problems)
    assert all(item.generation == GEN1 for item in mixed_inputs)


def test_extracted_sync_inputs_match_real_legacy_lockfile_sync_path(tmp_path):
    """The extracted lines equal what ``Lockfile.get_requirements`` yields to sync.

    ``do_install_dependencies`` (skip_lock=False) calls the legacy
    ``pipenv.utils.locking.Lockfile.get_requirements`` for each lock category;
    this test drives that exact code with the recorded gen2 lock bytes.
    """
    from pipenv.utils.locking import Lockfile as LegacyLockfile

    g2 = CandidatePair.create("SYNC-PATH-G2", GEN2, tmp_path / "hash")
    lock_data = json.loads(g2.lock_bytes.decode("utf-8"))
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    legacy_lock = LegacyLockfile.from_data(
        str(project_dir / "Pipfile.lock"), lock_data, meta_from_project=False
    )
    yielded = list(
        legacy_lock.get_requirements(dev=True, only=False, categories=["default", "develop"])
    )

    assert len(yielded) == 2
    extracted = {item.name: item.requirement_line for item in extract_sync_inputs(g2.lock_bytes)}
    for install_req, pip_line in yielded:
        assert install_req.name in PROBE_PACKAGE.values()
        assert pip_line == extracted[install_req.name]
        assert f"==2.0.0+gen2" in pip_line
        assert "--hash=sha256:" in pip_line


MATRIX_EXPECTED: dict[str, tuple[bool, str]] = {
    "legacy_g1_pair": (True, ACCEPT_LEGACY),
    "current_g2_pair": (True, ACCEPT_PAIRED),
    "unmarked_legitimate_old_pair": (True, ACCEPT_LEGACY),
    "mixed_pf_g2_lock_g1": (False, "mixed_generation"),
    "mixed_pf_g1_lock_g2": (False, "mixed_generation"),
    "missing_lockfile": (False, "missing_lockfile"),
    "missing_pipfile": (False, "missing_pipfile"),
    "garbage_pipfile": (False, "unparseable_pipfile"),
    "garbage_lockfile": (False, "unparseable_lockfile"),
    "digest_tampered_lock": (False, "byte_digest_pair_mismatch"),
    "meta_hash_tampered_lock": (False, "byte_digest_pair_mismatch"),
}


def test_state_acceptance_matrix_pins_sync_policy(tmp_path):
    matrix = build_snapshot_matrix(tmp_path)
    gate = PairingGate(matrix.trusted_pairs, matrix.gate_provider)

    for snapshot in matrix.snapshots:
        expected_allowed, expected_code = MATRIX_EXPECTED[snapshot.label]
        verdict = gate.evaluate(snapshot.pipfile_bytes, snapshot.lock_bytes)
        assert verdict.sync_allowed is expected_allowed, (
            snapshot.label, verdict.reason, verdict.detail
        )
        if expected_allowed:
            assert verdict.status == expected_code, (snapshot.label, verdict)
        else:
            assert verdict.status == INCOMPLETE
            assert verdict.reason == expected_code, (
                snapshot.label, verdict.reason, verdict.detail
            )


def test_regression_oracle_catches_parse_only_double_misaccepting_mixed(tmp_path):
    """Negative control: the parse-only stub must fail the regression soundness."""
    matrix = build_snapshot_matrix(tmp_path)
    real_gate = PairingGate(matrix.trusted_pairs, matrix.gate_provider)

    # The real policy passes every labeled state.
    assert regression_passes(real_gate, matrix.snapshots) is True
    assert soundness_violations(real_gate, matrix.snapshots) == []

    # The substitute that only checks each file parses:
    parse_double = ParseOnlyGate()
    assert parse_double.name == "parse-only-each-file"
    violations = soundness_violations(parse_double, matrix.snapshots)
    false_accepts = {
        label for label, kind, _reason in violations if kind == "false-accept"
    }
    # It explicitly mis-accepts both mixed-generation combinations and the
    # parseable-but-tampered pairs -- the exact incident failure mode.
    assert "mixed_pf_g2_lock_g1" in false_accepts
    assert "mixed_pf_g1_lock_g2" in false_accepts
    assert "digest_tampered_lock" in false_accepts
    assert "meta_hash_tampered_lock" in false_accepts
    # And the regression predicate distinguishes the two policies.
    assert regression_passes(parse_double, matrix.snapshots) is False


def test_reader_subprocess_records_exact_opened_bytes(tmp_path):
    root = tmp_path / "reader-unit"
    root.mkdir()
    pipfile = root / "Pipfile"
    lock = root / "Pipfile.lock"
    pipfile_payload = build_pipfile_text(GEN2).encode("utf-8")
    lock_payload = encode_lock(build_lock_dict(GEN2, "f" * 64))
    pipfile.write_bytes(pipfile_payload)
    lock.write_bytes(lock_payload)
    script = root / "reader.py"
    script.write_text(READER_SCRIPT, encoding="utf-8")
    observation_dir = root / "observations"

    observation = run_reader(
        sys.executable, script, pipfile, lock, observation_dir, "unit_read"
    )

    assert observation.pipfile_bytes == pipfile_payload
    assert observation.lock_bytes == lock_payload
    assert observation.pipfile_digest == sha256_hex(pipfile_payload)
    assert observation.lock_digest == sha256_hex(lock_payload)
    assert observation.sidecar["reader"] == sys.executable
    # The reader is a separate process entry point, not an in-process read.
    assert script.read_text(encoding="utf-8").startswith("\nimport datetime")


def test_failure_journal_persists_cause_across_reload(tmp_path):
    journal_path = tmp_path / "journal.json"
    journal = FailureJournal(journal_path)
    fault = OSError(errno.EIO, "simulated I/O error while writing lock")
    record = journal.record_disk_failure(
        update_id=UPDATE_ID,
        stage="publish:Pipfile.lock",
        exc=fault,
        pipfile_digest="a" * 64,
        lock_digest="b" * 64,
    )
    assert record["error_type"] == "OSError"
    assert record["errno"] == errno.EIO

    reloaded = FailureJournal(journal_path)
    assert len(reloaded.events) == 1
    assert reloaded.events[0]["message"] == str(fault)
    reloaded.resolve(
        update_id=UPDATE_ID, pipfile_digest="a" * 64, lock_digest="b" * 64
    )
    assert len(FailureJournal(journal_path).events) == 2


def test_gate_rejects_when_sync_inputs_would_install_other_version(tmp_path):
    """Markers can agree while the real sync line pins a different version."""
    g2 = CandidatePair.create("SYNC-MISMATCH-G2", GEN2, tmp_path / "h2")
    # Hand-build a lock that keeps the gen2 marker tag on every group but
    # resolves the default probe to a different base version than the Pipfile
    # pins (a candidate whose sync inputs no longer realise the update).
    lock_doc = build_lock_dict(GEN2, g2.pipfile_meta_hash)
    lock_doc["default"][PROBE_PACKAGE[PIPFILE_GROUP_DEFAULT]]["version"] = (
        "==2.1.0+gen2"
    )
    bad_lock = encode_lock(lock_doc)
    trusted = {
        (g2.pipfile_digest, g2.lock_digest),
        (g2.pipfile_digest, sha256_hex(bad_lock)),
    }
    gate = PairingGate(
        trusted, lambda data: real_pipfile_meta_hash(data, tmp_path / "m")
    )
    verdict = gate.evaluate(g2.pipfile_bytes, bad_lock)
    assert verdict.sync_allowed is False
    assert verdict.reason == "sync_input_mismatch"
    assert verdict.checks["byte_digest_pair_matches_publication"] is True
    assert verdict.checks["lock_meta_hash_binds_pipfile"] is True
    assert verdict.checks["generation_markers_pair_across_groups"] is True
    assert verdict.checks["actual_sync_inputs_match_pipfile_groups"] is False
    assert "==2.0.0+gen2" in verdict.detail and "==2.1.0+gen2" in verdict.detail


# ---------------------------------------------------------------------------
# Manual evidence runner:  .venv/bin/python tests/unit/test_...py
# ---------------------------------------------------------------------------

def _demo() -> int:
    evidence_root = Path(
        tempfile.mkdtemp(prefix="pubgen-boundary-", dir=os.environ.get("TMPDIR") or None)
    )
    happy = run_happy_scenario(evidence_root / "happy")
    interrupted = run_interrupted_scenario(evidence_root / "interrupted")

    report: dict[str, Any] = {
        "evidence_root": str(evidence_root),
        "happy": {
            "label": happy.observation.label,
            "pipfile_sha256": happy.observation.pipfile_digest,
            "lock_sha256": happy.observation.lock_digest,
            "gate": f"{happy.verdict.status}/{happy.verdict.reason}",
            "sync_allowed": happy.verdict.sync_allowed,
            "parse_double_allowed": happy.parse_verdict.sync_allowed,
            "sync_lines": [
                item.requirement_line for item in happy.harness.sync.runs[0][1]
            ],
        },
        "checkpoints": {},
        "journal_events": interrupted.harness.journal.events,
        "sync_blocks": interrupted.harness.sync.blocks,
    }
    for label in interrupted.checkpoint_labels:
        observation = interrupted.harness.observations[label]
        verdict, parse_verdict = interrupted.harness.verdicts[label]
        report["checkpoints"][label] = {
            "pipfile_sha256": observation.pipfile_digest,
            "lock_sha256": observation.lock_digest,
            "gate": f"{verdict.status}/{verdict.reason}",
            "sync_allowed": verdict.sync_allowed,
            "checks": verdict.checks,
            "parse_double_allowed": parse_verdict.sync_allowed,
            "detail": verdict.detail,
        }
    out_path = evidence_root / "evidence-report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nEVIDENCE_REPORT={out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_demo())
