"""Offline fixture projects for the sync attribution diagnostic.

Two logical projects share the SAME package names but carry deliberately
different lock payloads (versions + sha256 hashes + lock meta hash):

* ``alpha`` — in-project environment: ``<case>/projects/alpha/.venv`` with a
  real ``bin/activate`` layout and a ``bin/python`` symlink to the interpreter
  running the diagnostic.  Selected with ``PIPENV_VENV_IN_PROJECT=1`` and no
  ``VIRTUAL_ENV`` hint.
* ``beta`` — external active environment: ``<case>/envs/beta-external-venv``
  selected through a plain ``VIRTUAL_ENV`` hint (the shape of a shell that
  ran ``source .../bin/activate``; ``PIPENV_ACTIVE`` is deliberately unset,
  because that variable is set by ``pipenv shell``, not by a normal activate).

Everything on disk is synthetic: the "interpreters" are symlinks to the local
Python that runs the harness (only used by pipenv's local version/path probes),
and the install boundary is faked by the recorder.  No package is installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The two locks pin exactly the same package names.  The distinguishing
# evidence is the version + hash + meta hash, never the package set.
SHARED_PACKAGES: tuple[str, ...] = ("diag-kit", "diag-utils", "diag-core")

SOURCE_URL = "https://pypi.org/simple"
SOURCE_NAME = "pypi"
PYTHON_VERSION = "3.12"

VARIANTS: dict[str, dict[str, Any]] = {
    "alpha": {
        "project_id": "alpha",
        "display": "项目 Alpha（项目内环境 .venv）",
        "env_kind": "in-project",
        "versions": {
            "diag-kit": "1.0.0",
            "diag-utils": "1.2.0",
            "diag-core": "0.9.0",
        },
        "hash_seed": "ci-sync-diag/alpha/lock-v1",
        "meta_seed": "ci-sync-diag/alpha/pipfile-hash",
        "venv_dirname": ".venv",
    },
    "beta": {
        "project_id": "beta",
        "display": "项目 Beta（外部活动环境 VIRTUAL_ENV）",
        "env_kind": "external-active",
        "versions": {
            "diag-kit": "2.4.1",
            "diag-utils": "3.0.7",
            "diag-core": "1.8.2",
        },
        "hash_seed": "ci-sync-diag/beta/lock-v2",
        "meta_seed": "ci-sync-diag/beta/pipfile-hash",
        "venv_dirname": "beta-external-venv",
    },
}


def stable_sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def lock_hashes(variant_id: str, package: str) -> list[str]:
    variant = VARIANTS[variant_id]
    version = variant["versions"][package]
    digest = stable_sha256(f"{variant['hash_seed']}|{package}|{version}")
    return [f"sha256:{digest}"]


def build_lock_dict(variant_id: str) -> dict[str, Any]:
    variant = VARIANTS[variant_id]
    default_section: dict[str, dict[str, Any]] = {}
    for package in SHARED_PACKAGES:
        version = variant["versions"][package]
        default_section[package] = {
            "version": f"=={version}",
            "hashes": lock_hashes(variant_id, package),
            "index": SOURCE_NAME,
        }
    return {
        "_meta": {
            "hash": {"sha256": stable_sha256(variant["meta_seed"])},
            "pipfile-spec": 6,
            "requires": {"python_version": PYTHON_VERSION},
            "sources": [
                {"name": SOURCE_NAME, "url": SOURCE_URL, "verify_ssl": True}
            ],
            # Diagnostic marker carried inside the lock record so that a
            # parsed lock can be attributed to a variant even if file bytes
            # are later copied over another path.  pipenv's tolerant lock
            # reader (invalid_ok=True) preserves unknown keys.
            "x-diag-variant": variant_id,
            "x-diag-note": "synthetic diagnostic lock; no real packages",
        },
        "default": default_section,
        "develop": {},
    }


def build_pipfile_text(variant_id: str, *, pipenv_venv_in_project: bool) -> str:
    variant = VARIANTS[variant_id]
    lines = [
        "[[source]]",
        f'name = "{SOURCE_NAME}"',
        f'url = "{SOURCE_URL}"',
        "verify_ssl = true",
        "",
        "[packages]",
    ]
    for package in SHARED_PACKAGES:
        lines.append(f'{package} = "=={variant["versions"][package]}"')
    lines.extend(
        [
            "",
            "[requires]",
            f'python_version = "{PYTHON_VERSION}"',
            "",
        ]
    )
    if pipenv_venv_in_project:
        lines.extend(
            [
                "[pipenv]",
                "venv_in_project = true",
                "",
            ]
        )
    lines.append("# synthetic diagnostic Pipfile for ci-sync-trace")
    return "\n".join(lines) + "\n"


def write_lock_file(path: Path, variant_id: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = build_lock_dict(variant_id)
    path.write_text(
        json.dumps(data, indent=4, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def write_pipfile(path: Path, variant_id: str, *, venv_in_project: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        build_pipfile_text(variant_id, pipenv_venv_in_project=venv_in_project),
        encoding="utf-8",
    )


def write_activate_script(activate_path: Path, venv_root: Path, marker: dict[str, str]) -> None:
    """Write a minimal but real POSIX activate script (evidence target)."""
    activate_path.parent.mkdir(parents=True, exist_ok=True)
    marker_json = json.dumps(marker, ensure_ascii=False)
    script = f"""# Synthetic diagnostic activate script for ci-sync-trace
# This file exists so pipenv's VenvLocator.exists() sees a valid venv layout.
# It does not activate anything; the install subprocess is faked.
VIRTUAL_ENV={str(venv_root)!r}
export VIRTUAL_ENV
PATH="{venv_root}/bin:$PATH"
export PATH
DIAG_VENV_MARKER='{marker_json}'
export DIAG_VENV_MARKER
"""
    activate_path.write_text(script, encoding="utf-8")
    activate_path.chmod(0o755)


def make_fake_venv(venv_root: Path, variant_id: str, kind: str, harness_python: str) -> dict[str, str]:
    """Create a fake-but-recognisable venv layout.

    ``bin/python`` / ``bin/python3`` are executable shell wrappers that forward
    to the interpreter running the diagnostic.  The install call itself is
    recorded by the boundary fake and never executes these files; pipenv's local
    version/path probes do run them, so forwarding keeps those probes truthful
    (a bare symlink plus a synthetic ``pyvenv.cfg`` would hijack prefix
    discovery and crash with ``No module named 'encodings'``).  The path
    recorded as the install interpreter is always the synthetic venv path
    pipenv resolves, never the forwarded target.
    """
    import shlex

    bin_dir = venv_root / "bin"
    site_packages = venv_root / "lib" / f"python{PYTHON_VERSION}" / "site-packages"
    bin_dir.mkdir(parents=True, exist_ok=True)
    site_packages.mkdir(parents=True, exist_ok=True)

    marker = {
        "diag_variant": variant_id,
        "diag_env_kind": kind,
        "diag_interpreter_path": str(bin_dir / "python"),
        "diag_python_target": harness_python,
    }
    write_activate_script(bin_dir / "activate", venv_root, marker)

    wrapper = (
        "#!/bin/sh\n"
        "# ci-sync-trace synthetic interpreter entrypoint (not a real Python build).\n"
        f"exec {shlex.quote(harness_python)} \"$@\"\n"
    )
    for name in ("python", "python3"):
        link = bin_dir / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.write_text(wrapper, encoding="utf-8")
        link.chmod(0o755)

    cfg = venv_root / "pyvenv.cfg"
    cfg.write_text(
        f"home = {str(Path(harness_python).parent)}\n"
        f"implementation = CPython\n"
        f"version-info = {PYTHON_VERSION}\n"
        f"virtualenv = ci-sync-trace-synthetic\n"
        f"diag-variant = {variant_id}\n"
        "# NOTE: bin/python is a forwarding wrapper; this cfg is layout evidence only.\n",
        encoding="utf-8",
    )
    (site_packages / "DIAG_VENV_PLACEHOLDER").write_text(
        f"synthetic site-packages for {variant_id} ({kind})\n",
        encoding="utf-8",
    )
    (venv_root / "venv-identity.json").write_text(
        json.dumps(marker, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return marker


@dataclass
class ProjectFixture:
    variant_id: str
    project_dir: Path
    pipfile_path: Path
    lock_path: Path
    venv_root: Path
    env_kind: str
    marker: dict[str, str] = field(default_factory=dict)

    @property
    def venv_python(self) -> Path:
        return self.venv_root / "bin" / "python"

    def lock_fingerprint(self) -> dict[str, Any]:
        return fingerprint_lock(self.lock_path)


@dataclass
class FixtureSet:
    root: Path
    projects: dict[str, ProjectFixture]
    workon_home: Path
    cache_dir: Path
    home_dir: Path

    def project(self, variant_id: str) -> ProjectFixture:
        return self.projects[variant_id]


def fingerprint_lock(lock_path: Path) -> dict[str, Any]:
    """Independent fingerprint of a lock file (bytes + parsed payload)."""
    path = Path(lock_path)
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    packages: dict[str, dict[str, Any]] = {}
    for name, entry in (data.get("default") or {}).items():
        packages[name] = {
            "version": entry.get("version"),
            "hashes": list(entry.get("hashes") or []),
            "index": entry.get("index"),
        }
    meta = data.get("_meta") or {}
    return {
        "lock_path": str(path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "meta_hash_sha256": (meta.get("hash") or {}).get("sha256"),
        "x_diag_variant": meta.get("x-diag-variant"),
        "packages": packages,
    }


def build_fixture_set(case_dir: Path, harness_python: str) -> FixtureSet:
    """Materialise a complete, pristine pair of projects for one case."""
    root = Path(case_dir) / "fixtures"
    projects_root = root / "projects"
    external_envs_root = root / "envs"
    workon_home = Path(case_dir) / "workon-home"
    cache_dir = Path(case_dir) / "pipenv-cache"
    home_dir = Path(case_dir) / "home"
    for directory in (projects_root, external_envs_root, workon_home, cache_dir, home_dir):
        directory.mkdir(parents=True, exist_ok=True)

    projects: dict[str, ProjectFixture] = {}

    # Alpha: project directory contains its own .venv (in-project env).
    alpha_dir = projects_root / "alpha"
    alpha_venv = alpha_dir / ".venv"
    write_pipfile(alpha_dir / "Pipfile", "alpha", venv_in_project=True)
    write_lock_file(alpha_dir / "Pipfile.lock", "alpha")
    alpha_marker = make_fake_venv(alpha_venv, "alpha", "in-project", harness_python)
    projects["alpha"] = ProjectFixture(
        variant_id="alpha",
        project_dir=alpha_dir,
        pipfile_path=alpha_dir / "Pipfile",
        lock_path=alpha_dir / "Pipfile.lock",
        venv_root=alpha_venv,
        env_kind="in-project",
        marker=alpha_marker,
    )

    # Beta: project directory has no .venv; its active env lives outside.
    beta_dir = projects_root / "beta"
    beta_external_venv = external_envs_root / "beta-external-venv"
    write_pipfile(beta_dir / "Pipfile", "beta", venv_in_project=False)
    write_lock_file(beta_dir / "Pipfile.lock", "beta")
    beta_marker = make_fake_venv(
        beta_external_venv, "beta", "external-active", harness_python
    )
    projects["beta"] = ProjectFixture(
        variant_id="beta",
        project_dir=beta_dir,
        pipfile_path=beta_dir / "Pipfile",
        lock_path=beta_dir / "Pipfile.lock",
        venv_root=beta_external_venv,
        env_kind="external-active",
        marker=beta_marker,
    )

    return FixtureSet(
        root=root,
        projects=projects,
        workon_home=workon_home,
        cache_dir=cache_dir,
        home_dir=home_dir,
    )


def copy_fixture_template(template_root: Path, case_dir: Path, harness_python: str) -> FixtureSet:
    """Build a per-case copy of a pristine template (keeps symlinks)."""
    case_fixtures = Path(case_dir) / "fixtures"
    if case_fixtures.exists():
        shutil.rmtree(case_fixtures)
    shutil.copytree(template_root, case_fixtures, symlinks=True)
    workon_home = Path(case_dir) / "workon-home"
    cache_dir = Path(case_dir) / "pipenv-cache"
    home_dir = Path(case_dir) / "home"
    for directory in (workon_home, cache_dir, home_dir):
        directory.mkdir(parents=True, exist_ok=True)

    projects: dict[str, ProjectFixture] = {}
    alpha_dir = case_fixtures / "projects" / "alpha"
    projects["alpha"] = ProjectFixture(
        variant_id="alpha",
        project_dir=alpha_dir,
        pipfile_path=alpha_dir / "Pipfile",
        lock_path=alpha_dir / "Pipfile.lock",
        venv_root=alpha_dir / ".venv",
        env_kind="in-project",
        marker=json.loads((alpha_dir / ".venv" / "venv-identity.json").read_text()),
    )
    beta_dir = case_fixtures / "projects" / "beta"
    beta_venv = case_fixtures / "envs" / "beta-external-venv"
    projects["beta"] = ProjectFixture(
        variant_id="beta",
        project_dir=beta_dir,
        pipfile_path=beta_dir / "Pipfile",
        lock_path=beta_dir / "Pipfile.lock",
        venv_root=beta_venv,
        env_kind="external-active",
        marker=json.loads((beta_venv / "venv-identity.json").read_text()),
    )
    return FixtureSet(
        root=case_fixtures,
        projects=projects,
        workon_home=workon_home,
        cache_dir=cache_dir,
        home_dir=home_dir,
    )


def build_template(root: Path, harness_python: str) -> Path:
    """Create the pristine two-project template once per run."""
    template_case_dir = Path(root) / "fixture-template"
    if template_case_dir.exists():
        shutil.rmtree(template_case_dir)
    build_fixture_set(template_case_dir, harness_python)
    return template_case_dir / "fixtures"
