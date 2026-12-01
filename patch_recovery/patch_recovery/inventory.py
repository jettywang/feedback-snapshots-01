"""Inventory adapters for the interpreter basis.

Two adapters expose the same :class:`Inventory` shape:

* :class:`TreeInventory` reads the on-disk ``.dist-info`` fixture trees built
  by :mod:`patch_recovery.manifest` (deterministic drill, no interpreter run);
* :func:`scan_python_interpreter` asks a real Python interpreter to enumerate
  its distributions with ``importlib.metadata`` -- the same mechanism
  ``pipenv/environment.py`` uses (``importlib_metadata.distributions(path=[libdir])``)
  -- and reads ``direct_url.json`` / ``INSTALLER`` evidence.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .manifest import FixtureEnv, site_packages_for
from .model import EnvRef, InstalledDist, SourceEvidence, canonical_name, normalize_hash


@dataclass
class Inventory:
    env: EnvRef
    dists: list[InstalledDist]

    def by_name(self, canonical: str) -> list[InstalledDist]:
        key = canonical_name(canonical)
        return [dist for dist in self.dists if dist.canonical == key]

    def find_fp(self, fp: str) -> InstalledDist | None:
        for dist in self.dists:
            if dist.fp == fp:
                return dist
        return None

    def names(self) -> set[str]:
        return {dist.canonical for dist in self.dists}


def _read_metadata_fields(dist_info: Path) -> dict[str, str]:
    metadata = dist_info / "METADATA"
    fields: dict[str, str] = {}
    if not metadata.exists():
        return fields
    for line in metadata.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" in line and not line.startswith(" "):
            key, value = line.split(":", 1)
            fields[key.strip().lower()] = value.strip()
    return fields


def _read_source_evidence(dist_info: Path, installer: str | None) -> SourceEvidence:
    direct_path = dist_info / "direct_url.json"
    if direct_path.exists():
        try:
            payload = json.loads(direct_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            payload = {}
        url = payload.get("url")
        archive_hash = None
        archive_artifact = None
        archive_info = payload.get("archive_info") or {}
        if isinstance(archive_info, dict):
            archive_hash = archive_info.get("hash")
            archive_artifact = archive_info.get("artifact")
        kind = "index"
        source_id = ""
        artifact = None
        if isinstance(url, str):
            if url.startswith("file://") or url.startswith("local:"):
                kind = "local_wheel"
                source_id = f"local:{url}"
            elif any(token in payload for token in ("vcs_info",)):
                kind = "vcs"
                source_id = f"vcs:{url}"
            elif url.endswith(".whl") or url.endswith(".tar.gz") or "/wheels/" in url:
                kind = "local_wheel" if url.startswith("file://") else "index"
                artifact = url.rsplit("/", 1)[-1]
                source_id = f"artifact:{url.rsplit('/', 1)[0]}" if "/wheels/" in url else f"index:{url.rstrip('/')}"
            else:
                source_id = f"index:{url.rstrip('/')}"
        return SourceEvidence(
            kind=kind,
            source_id=source_id,
            url=url,
            artifact=artifact or archive_artifact,
            sha256=normalize_hash(archive_hash),
            direct_url_present=True,
            installer=installer,
        )
    return SourceEvidence(
        kind="unknown", source_id="", url=None, artifact=None,
        sha256=None, direct_url_present=False, installer=installer,
    )


class TreeInventory:
    """Scan a fixture environment's site-packages ``.dist-info`` trees."""

    @staticmethod
    def scan(env: FixtureEnv) -> Inventory:
        dists: list[InstalledDist] = []
        sp = env.site_packages
        if sp.exists():
            for dist_info in sorted(sp.glob("*.dist-info")):
                fields = _read_metadata_fields(dist_info)
                raw_name = fields.get("name", dist_info.name.split("-")[0])
                version = fields.get("version", "0")
                installer_file = dist_info / "INSTALLER"
                installer = (
                    installer_file.read_text(encoding="utf-8").strip()
                    if installer_file.exists()
                    else None
                )
                source = _read_source_evidence(dist_info, installer)
                dists.append(
                    InstalledDist.from_parts(
                        name=raw_name,
                        version=version,
                        env=env.ref,
                        dist_info=str(dist_info),
                        source=source,
                    )
                )
        return Inventory(env=env.ref, dists=dists)


INVENTORY_SCRIPT = r'''
import importlib.metadata as im
import json
import sys

def evidence(dist):
    direct = None
    try:
        text = dist.read_text("direct_url.json")
        if text:
            direct = json.loads(text)
    except Exception:
        direct = None
    installer = None
    try:
        installer = dist.read_text("INSTALLER").strip() or None
    except Exception:
        installer = None
    return direct, installer

out = {"python_executable": sys.executable, "prefix": sys.prefix,
       "base_prefix": getattr(sys, "base_prefix", sys.prefix),
       "python_version": sys.version.split()[0], "dists": []}
for dist in im.distributions():
    name = dist.metadata.get("Name") if dist.metadata else None
    version = dist.version
    direct, installer = evidence(dist)
    out["dists"].append({
        "name": name or dist._path.name if hasattr(dist, "_path") else "unknown",
        "version": version,
        "dist_info": str(dist._path) if getattr(dist, "_path", None) else None,
        "installer": installer,
        "direct_url": direct,
    })
print(json.dumps(out, ensure_ascii=False))
'''


def _source_from_interpreter_record(record: dict[str, Any], installer: str | None) -> SourceEvidence:
    direct = record.get("direct_url")
    if isinstance(direct, dict) and direct:
        url = direct.get("url")
        archive_hash = None
        archive_artifact = None
        archive_info = direct.get("archive_info") or {}
        if isinstance(archive_info, dict):
            archive_hash = archive_info.get("hash")
            archive_artifact = archive_info.get("artifact")
        kind = "index"
        source_id = ""
        artifact = None
        if isinstance(url, str):
            if url.startswith("file://"):
                kind = "local_wheel"
                source_id = f"local:{url}"
            elif direct.get("vcs_info"):
                kind = "vcs"
                source_id = f"vcs:{url}"
            elif url.endswith((".whl", ".tar.gz")) or "/wheels/" in url:
                artifact = url.rsplit("/", 1)[-1]
                source_id = f"artifact:{url.rsplit('/', 1)[0]}" if "/wheels/" in url else f"index:{url.rstrip('/')}"
                kind = "local_wheel" if url.startswith("file://") else "index"
            else:
                source_id = f"index:{url.rstrip('/')}"
        return SourceEvidence(
            kind=kind, source_id=source_id, url=url,
            artifact=artifact or archive_artifact,
            sha256=normalize_hash(archive_hash),
            direct_url_present=True, installer=installer,
        )
    return SourceEvidence(
        kind="unknown", source_id="", url=None, artifact=None,
        sha256=None, direct_url_present=False, installer=installer,
    )


def scan_python_interpreter(
    python_executable: str,
    *,
    env_id: str = "interpreter",
    label: str | None = None,
    timeout: int = 60,
) -> Inventory:
    """Enumerate distributions of a real interpreter via importlib.metadata."""
    completed = subprocess.run(
        [python_executable, "-c", INVENTORY_SCRIPT],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"inventory probe failed for {python_executable}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"inventory probe emitted non-JSON: {exc}") from exc

    env = EnvRef(
        env_id=env_id,
        label=label or f"interpreter:{python_executable}",
        prefix=payload.get("prefix", ""),
        python_executable=payload.get("python_executable", python_executable),
        python_version=payload.get("python_version", ""),
    )
    dists: list[InstalledDist] = []
    for record in payload.get("dists", []):
        source = _source_from_interpreter_record(record, record.get("installer"))
        dists.append(
            InstalledDist.from_parts(
                name=record.get("name") or "unknown",
                version=record.get("version") or "0",
                env=env,
                dist_info=record.get("dist_info") or "",
                source=source,
            )
        )
    return Inventory(env=env, dists=dists)


def inventory_for_env(bundle: Any, env_id: str) -> Inventory:
    """Convenience: scan a fixture env from a :class:`WorldBundle`."""
    return TreeInventory.scan(bundle.env(env_id))
