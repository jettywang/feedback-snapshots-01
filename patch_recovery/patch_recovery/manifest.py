"""Fixed local distribution manifest and deterministic fixture-world builder.

The manifest (``manifest.json``) is the single source of truth for the drill:
it pins every distribution identity, the Pipfile.lock shape, the approval
registry, revoked sources and the scripted interruption timeline.

Building a world materializes real on-disk ``.dist-info`` trees (METADATA,
WHEEL, INSTALLER, direct_url.json, RECORD) plus small package directories under
a temp root, so the inventory and the recording uninstaller exercise real
filesystem effects instead of in-memory mocks.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import EnvRef, SourceEvidence, canonical_name

MANIFEST_FILENAME = "manifest.json"
PACKAGE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST_PATH = PACKAGE_DIR / MANIFEST_FILENAME


def load_manifest(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    manifest_path = Path(path) if path else DEFAULT_MANIFEST_PATH
    with manifest_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    data["_manifest_path"] = str(manifest_path)
    return data


def env_ref_from_manifest(env_spec: dict[str, Any], world_root: Path) -> EnvRef:
    env_root = world_root / "worlds" / env_spec["env_id"]
    return EnvRef(
        env_id=env_spec["env_id"],
        label=env_spec.get("label", env_spec["env_id"]),
        prefix=env_spec["prefix"],
        python_executable=env_spec["python_executable"],
        python_version=env_spec.get("python_version", "3.12"),
        site_packages_dir=env_spec.get(
            "site_packages_dir", "lib/python3.12/site-packages"
        ),
        root=str(env_root),
    )


def site_packages_for(ref: EnvRef) -> Path:
    assert ref.root is not None
    return Path(ref.root) / ref.site_packages_dir


def source_from_spec(spec: dict[str, Any]) -> SourceEvidence:
    return SourceEvidence(
        kind=spec.get("source_kind", "unknown"),
        source_id=spec.get("source_id", "") or "",
        url=spec.get("source_url"),
        artifact=spec.get("artifact"),
        sha256=spec.get("sha256"),
        direct_url_present=bool(spec.get("write_direct_url", True))
        and bool(spec.get("source_id")),
        installer=spec.get("installer", "pip"),
    )


@dataclass
class FixtureEnv:
    ref: EnvRef
    site_packages: Path
    env_root: Path
    # dist_id -> materialized dist-info directory
    dist_dirs: dict[str, Path] = field(default_factory=dict)

    def dist_dir_for_fp(self, fp: str) -> Path | None:
        """Locate a materialized dist-info by computed fingerprint."""
        from .model import identity_fingerprint

        for dist_id, dist_dir in self.dist_dirs.items():
            spec = self._specs.get(dist_id) if hasattr(self, "_specs") else None
            if spec is None:
                continue
            source = source_from_spec(spec)
            actual_fp = identity_fingerprint(
                spec["name"], spec["version"], source.source_id,
                source.artifact, source.sha256,
            )
            if actual_fp == fp:
                return dist_dir
        return None

    _specs: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)


@dataclass
class WorldBundle:
    root: Path
    envs: dict[str, FixtureEnv]
    project_dir: Path

    def env(self, env_id: str) -> FixtureEnv:
        return self.envs[env_id]


def _metadata_text(spec: dict[str, Any]) -> str:
    raw_name = spec.get("metadata_name") or spec["name"]
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {raw_name}",
        f"Version: {spec['version']}",
        "Summary: fixture distribution for patch-recovery drill",
        "Generator: patch_recovery.manifest",
    ]
    return "\n".join(lines) + "\n"


def _direct_url_text(spec: dict[str, Any]) -> str | None:
    if not spec.get("write_direct_url", True) or not spec.get("source_id"):
        return None
    payload: dict[str, Any] = {"url": spec.get("source_url") or spec["source_id"]}
    archive_info: dict[str, Any] = {}
    if spec.get("sha256"):
        archive_info["hash"] = f"sha256={spec['sha256']}"
    if spec.get("artifact"):
        # Fixture provenance enrichment: the artifact filename bound to this
        # identity (real PEP 610 records carry the hash; the drill manifest
        # additionally pins the artifact name for deterministic identity).
        archive_info["artifact"] = spec["artifact"]
    if archive_info:
        payload["archive_info"] = archive_info
    return json.dumps(payload, sort_keys=True) + "\n"


def materialize_dist(env: FixtureEnv, spec: dict[str, Any]) -> Path:
    """Write one fixture distribution tree and return its dist-info path."""
    canonical = canonical_name(spec["name"])
    dist_info_name = f"{canonical.replace('-', '_')}-{spec['version']}.dist-info"
    dist_info = env.site_packages / dist_info_name
    if dist_info.exists():
        shutil.rmtree(dist_info)
    dist_info.mkdir(parents=True, exist_ok=True)

    written_files: list[Path] = []

    metadata_path = dist_info / "METADATA"
    metadata_path.write_text(_metadata_text(spec), encoding="utf-8")
    written_files.append(metadata_path)

    wheel_path = dist_info / "WHEEL"
    wheel_path.write_text(
        "Wheel-Version: 1.0\nGenerator: patch-recovery-fixture\n"
        "Root-Is-Purelib: true\nTag: py3-none-any\n",
        encoding="utf-8",
    )
    written_files.append(wheel_path)

    installer = spec.get("installer", "pip")
    installer_path = dist_info / "INSTALLER"
    installer_path.write_text(f"{installer}\n", encoding="utf-8")
    written_files.append(installer_path)

    direct_text = _direct_url_text(spec)
    if direct_text is not None:
        direct_path = dist_info / "direct_url.json"
        direct_path.write_text(direct_text, encoding="utf-8")
        written_files.append(direct_path)

    # A small real importable package so uninstall has package files to remove.
    package_name = canonical.replace("-", "_")
    package_init = env.site_packages / package_name / "__init__.py"
    package_init.parent.mkdir(parents=True, exist_ok=True)
    package_init.write_text(
        f'"""Fixture package {canonical} {spec["version"]}."""\n'
        f'__version__ = "{spec["version"]}"\n',
        encoding="utf-8",
    )
    written_files.append(package_init)

    # RECORD lists every installed file (paths relative to site-packages).
    record_lines = []
    for path in written_files:
        rel = path.relative_to(env.site_packages).as_posix()
        record_lines.append(f"{rel},,")
    record_path = dist_info / "RECORD"
    record_path.write_text("\n".join(record_lines) + "\n", encoding="utf-8")

    env.dist_dirs[spec["dist_id"]] = dist_info
    env._specs[spec["dist_id"]] = spec
    return dist_info


def materialize_pyvenv_cfg(env: FixtureEnv, env_spec: dict[str, Any]) -> None:
    cfg = env.env_root / "pyvenv.cfg"
    cfg.write_text(
        "\n".join(
            [
                f"home = /usr/local/bin",
                "implementation = CPython",
                f"version_info = {env_spec.get('python_version', '3.12.11')}",
                f"uv = fixture-{env_spec['env_id']}",
                "include-system-site-packages = false",
                f"fixture_env_id = {env_spec['env_id']}",
                f"fixture_prefix = {env_spec['prefix']}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def materialize_lockfile(manifest: dict[str, Any], project_dir: Path) -> Path:
    project_dir.mkdir(parents=True, exist_ok=True)
    lock_path = project_dir / "Pipfile.lock"
    lock_path.write_text(
        json.dumps(manifest["pipfile_lock"], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return lock_path


def build_worlds(
    manifest: dict[str, Any],
    root: str | Path,
    *,
    include_seed: bool = True,
) -> WorldBundle:
    """Create a fresh fixture world root and materialize the seed roster."""
    root_path = Path(root)
    if root_path.exists():
        shutil.rmtree(root_path)
    root_path.mkdir(parents=True, exist_ok=True)

    envs: dict[str, FixtureEnv] = {}
    for env_spec in manifest["environments"]:
        ref = env_ref_from_manifest(env_spec, root_path)
        site_packages = site_packages_for(ref)
        site_packages.mkdir(parents=True, exist_ok=True)
        env_root = Path(ref.root)  # type: ignore[arg-type]
        env = FixtureEnv(ref=ref, site_packages=site_packages, env_root=env_root)
        materialize_pyvenv_cfg(env, env_spec)
        envs[env_spec["env_id"]] = env

    if include_seed:
        for spec in manifest["distributions"]:
            env = envs[spec["env_id"]]
            materialize_dist(env, spec)

    project_dir = root_path / "project"
    materialize_lockfile(manifest, project_dir)

    return WorldBundle(root=root_path, envs=envs, project_dir=project_dir)


def materialize_dist_in_bundle(bundle: WorldBundle, spec: dict[str, Any]) -> Path:
    return materialize_dist(bundle.env(spec["env_id"]), spec)
