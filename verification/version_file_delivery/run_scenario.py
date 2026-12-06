#!/usr/bin/env python3
"""End-to-end verification of build-scoped version-file delivery.

Runs one src-layout package through four builds on the *same* fixture tree:

1. ``r1-legacy-write-to`` -- old ``write_to`` config, ordinary wheel at tag
   ``v0.9.0``; the inference phase writes ``src/<pkg>/_version.py``.
2. ``r2-version-file-wheel`` -- migrated to the new ``version_file`` config,
   ordinary wheel at tag ``v1.0.0``; the wheel must carry
   ``<pkg>/_version.py`` (``src/`` prefix stripped by build_py).
3. ``r3-editable-strict`` (+ ``r3b-editable-compat``) -- new ``version_file``
   config, PEP 660 editable builds at tag ``v1.1.0``; the strict wheel is
   installed into a clean venv and the package is imported, proving the
   version file served from the persistent ``__editable__`` auxiliary tree
   (compat instead serves the source-tree file via a ``.pth``).
4. ``r4-failed-after-staging`` -- tag ``v1.2.0``, source writes disabled and
   an env-gated custom ``bdist_wheel`` that raises *after* ``build_py`` has
   staged the version file in ``build/lib``.  The build must fail, the
   staged file must contain ``1.2.0``, no wheel may be produced, and the
   source tree must still hold the previous round's ``1.1.0`` file.

Every build is a real subprocess driven through ``setuptools.build_meta``
(no ``build``/``pip``/network required).  The refactored ledger mirror
(``SETUPTOOLS_SCM_VERSION_FILE_RECORD``) is collected per round and
cross-checked against ground truth from the wheels, the editable installs
and the disk.

Outputs:
    records/scenario-record.json   full machine-readable provenance record
    records/REPORT.md              human-readable report
    records/rounds/<id>/           per-round ledger + build log copies

Exit code is 0 only when every acceptance assertion passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[1]
RECORDS_DIR = SCRIPT_DIR / "records"
BUILD_DRIVER = SCRIPT_DIR / "build_driver.py"

DIST_NAME = "demo-delivery-pkg"
IMPORT_NAME = "demo_delivery"
VERSION_REL = Path("src") / IMPORT_NAME / "_version.py"
PACKAGE_REL = Path("src") / IMPORT_NAME

VERSION_RE = re.compile(
    r"(?m)^\s*__version__\s*=\s*(?:version\s*=\s*)?['\"]([^'\"]+)['\"]"
)
INJECTED_MARKER = "VF_INJECTED_FAILURE"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def version_of_content(content: str) -> str | None:
    match = VERSION_RE.search(content)
    return match.group(1) if match else None


def snapshot_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    content = path.read_text(encoding="utf-8", errors="replace")
    return {
        "path": str(path),
        "relative": str(path),
        "exists": True,
        "version": version_of_content(content),
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


def run_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            f"$ {' '.join(command)}\n\n--- stdout ---\n{result.stdout}\n"
            f"--- stderr ---\n{result.stderr}\n"
            f"--- returncode {result.returncode} ---\n",
            encoding="utf-8",
        )
    return result


def git(proj: Path, *args: str) -> None:
    result = run_command(
        ["git", *args],
        cwd=proj,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed in {proj}:\n{result.stderr or result.stdout}"
        )


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------


GITIGNORE = """\
__pycache__/
*.py[cod]
build/
dist/
dist-r*/
*.egg-info/
src/demo_delivery/_version.py
.venv/
"""

PACKAGE_INIT = '''\
"""Src-layout package used by the version-file delivery scenario."""

from __future__ import annotations

try:  # pragma: no cover - exercised by the editable/wheel imports
    from ._version import __version__
except ImportError:  # pragma: no cover - fallback for metadata-only checkouts
    from importlib.metadata import version as _metadata_version

    __version__ = _metadata_version("demo-delivery-pkg")

__all__ = ["__version__"]
'''

SETUP_PY = '''\
"""Fixture setup.py: optionally inject a failure right after build_py staging."""

from __future__ import annotations

import os
from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel


class _FailAfterVersionWrite(_bdist_wheel):
    """Run build_py (which stages the version file) then abort packaging."""

    def run(self) -> None:
        self.run_command("build_py")
        build_py = self.distribution.get_command_obj("build_py")
        staged = Path(build_py.build_lib) / "demo_delivery" / "_version.py"
        if not staged.is_file():
            raise RuntimeError(
                f"@@VF_MARKER@@: expected staged version file at {staged}"
            )
        raise RuntimeError(
            f"@@VF_MARKER@@: version file staged in build_lib at {staged}; "
            "wheel packaging aborted on purpose"
        )


cmdclass = {}
if os.environ.get("VF_FAIL_AFTER_WRITE") == "1":
    cmdclass["bdist_wheel"] = _FailAfterVersionWrite

setup(name="demo-delivery-pkg", cmdclass=cmdclass)
'''.replace("@@VF_MARKER@@", INJECTED_MARKER)


def pyproject(scm_config: str) -> str:
    return f"""\
[build-system]
requires = ["setuptools>=64", "setuptools-scm"]
build-backend = "setuptools.build_meta"

[project]
name = "demo-delivery-pkg"
dynamic = ["version"]

[tool.setuptools.packages.find]
where = ["src"]

[tool.setuptools_scm]
{scm_config}
"""


LEGACY_CONFIG = 'write_to = "src/demo_delivery/_version.py"'
NEW_CONFIG = 'version_file = "src/demo_delivery/_version.py"'


def create_fixture(root: Path) -> Path:
    proj = root / "proj"
    if proj.exists():
        shutil.rmtree(proj)
    (proj / PACKAGE_REL).mkdir(parents=True)
    write_text(proj / ".gitignore", GITIGNORE)
    write_text(proj / "setup.py", SETUP_PY)
    write_text(proj / "pyproject.toml", pyproject(LEGACY_CONFIG))
    write_text(proj / PACKAGE_REL / "__init__.py", PACKAGE_INIT)

    git(proj, "init", "-b", "main")
    git(proj, "config", "user.name", "Version Delivery Scenario")
    git(proj, "config", "user.email", "scenario@example.invalid")
    git(proj, "add", ".")
    git(proj, "commit", "-m", "scaffold src layout with legacy write_to")
    git(proj, "tag", "v0.9.0")
    return proj


def migrate_to_version_file(proj: Path, tag: str, commit_message: str) -> None:
    write_text(proj / "pyproject.toml", pyproject(NEW_CONFIG))
    git(proj, "add", "pyproject.toml")
    git(proj, "commit", "-m", commit_message)
    git(proj, "tag", tag)


def empty_release_commit(proj: Path, tag: str, message: str) -> None:
    git(proj, "commit", "--allow-empty", "-m", message)
    git(proj, "tag", tag)


# ---------------------------------------------------------------------------
# Build rounds and observation
# ---------------------------------------------------------------------------


def inspect_wheel(wheel_path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {
        "path": str(wheel_path),
        "name": wheel_path.name,
        "members": [],
        "version_files": [],
    }
    with zipfile.ZipFile(wheel_path) as archive:
        for member in archive.namelist():
            if member.endswith("_version.py") and IMPORT_NAME in member.split("/"):
                data = archive.read(member)
                text = data.decode("utf-8", errors="replace")
                entry = {
                    "member": member,
                    "version": version_of_content(text),
                    "sha256": sha256_bytes(data),
                    "bytes": len(data),
                    "content": text,
                }
                info["version_files"].append(entry)
                info["members"].append(member)
            if member.endswith(".pth") or member.endswith("finder.py"):
                info.setdefault("editable_scripts", []).append(
                    {
                        "member": member,
                        "content": archive.read(member).decode(
                            "utf-8", errors="replace"
                        ),
                    }
                )
    return info


def find_wheels(out_dir: Path) -> list[Path]:
    if not out_dir.is_dir():
        return []
    return sorted(out_dir.glob("*.whl"))


def snapshot_all_version_files(proj: Path) -> list[dict[str, Any]]:
    """Snapshot every ``_version.py`` under the build staging/aux trees."""
    snapshots: list[dict[str, Any]] = []
    build_dir = proj / "build"
    if build_dir.is_dir():
        for path in sorted(build_dir.rglob("_version.py")):
            snap = snapshot_file(path)
            if snap is not None:
                snap["relative_to_proj"] = str(path.relative_to(proj))
                snapshots.append(snap)
    return snapshots


def load_ledger(sink: Path) -> dict[str, Any] | None:
    if not sink.is_file():
        return None
    return json.loads(sink.read_text(encoding="utf-8"))


def run_build_round(
    *,
    round_id: str,
    proj: Path,
    root: Path,
    build_python: str,
    kind: str,
    out_name: str,
    config_settings: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    expect_success: bool,
) -> dict[str, Any]:
    round_dir = root / "rounds" / round_id
    round_dir.mkdir(parents=True, exist_ok=True)
    sink = round_dir / "ledger.json"
    if sink.exists():
        sink.unlink()
    out_dir = proj / out_name
    out_dir.mkdir(parents=True, exist_ok=True)

    env = {
        **os.environ,
        "SETUPTOOLS_SCM_VERSION_FILE_RECORD": str(sink),
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra_env:
        env.update(extra_env)

    settings_arg = json.dumps(config_settings) if config_settings else ""
    result = run_command(
        [build_python, str(BUILD_DRIVER), kind, str(out_dir), settings_arg],
        cwd=proj,
        env=env,
        log_path=round_dir / "build.log",
        timeout=600,
    )

    wheels = [inspect_wheel(wheel) for wheel in find_wheels(out_dir)]
    source_snapshot = snapshot_file(proj / VERSION_REL)
    if source_snapshot is not None:
        source_snapshot["relative_to_proj"] = str(VERSION_REL)

    record = {
        "id": round_id,
        "kind": kind,
        "out_dir": str(out_dir),
        "expected_success": expect_success,
        "returncode": result.returncode,
        "stdout_tail": result.stdout[-2000:],
        "stderr_tail": result.stderr[-4000:],
        "injected_marker_seen": INJECTED_MARKER in result.stderr
        or INJECTED_MARKER in result.stdout,
        "ledger": load_ledger(sink),
        "ledger_sink": str(sink),
        "source_version_file": source_snapshot,
        "build_tree_version_files": snapshot_all_version_files(proj),
        "wheels": wheels,
        "wheel_paths": [str(w) for w in find_wheels(out_dir)],
    }

    records_copy = RECORDS_DIR / "rounds" / round_id
    records_copy.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sink, records_copy / "ledger.json") if sink.exists() else None
    shutil.copy2(round_dir / "build.log", records_copy / "build.log")

    return record


# ---------------------------------------------------------------------------
# Clean-venv editable import verification
# ---------------------------------------------------------------------------

IMPORT_PROBE = """\
import importlib.util
import sys

import demo_delivery as pkg

print("VF_IMPORT_VERSION", getattr(pkg, "__version__", None))
version_module = getattr(pkg, "_version", None)
print("VF_IMPORT_VERSION_FILE", getattr(version_module, "__file__", None))
spec = importlib.util.find_spec("demo_delivery")
print("VF_IMPORT_SPEC_ORIGIN", getattr(spec, "origin", None))
print("VF_IMPORT_SYS_PATH_0", sys.path[0])
"""


def verify_editable_import(
    *,
    label: str,
    wheel_path: Path,
    root: Path,
    build_python: str,
) -> dict[str, Any]:
    venv_dir = root / "venvs" / label
    site_packages = (
        venv_dir
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    if venv_dir.exists():
        shutil.rmtree(venv_dir)

    venv_result = run_command(
        [build_python, "-m", "venv", str(venv_dir), "--without-pip"],
        cwd=root,
        timeout=180,
    )
    if venv_result.returncode != 0:
        return {
            "label": label,
            "wheel": str(wheel_path),
            "ok": False,
            "method": "venv-create-failed",
            "error": venv_result.stderr[-2000:],
        }

    site_packages.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel_path) as archive:
        archive.extractall(site_packages)

    venv_python = venv_dir / "bin" / "python"
    probe = run_command(
        [str(venv_python), "-c", IMPORT_PROBE],
        cwd=root,
        env={**os.environ, "PYTHONPATH": "", "GIT_TERMINAL_PROMPT": "0"},
        timeout=180,
    )

    output = probe.stdout
    parsed: dict[str, Any] = {}
    for line in output.splitlines():
        if line.startswith("VF_IMPORT_"):
            key, _, value = line.partition(" ")
            parsed[key.removeprefix("VF_IMPORT_").lower()] = value

    return {
        "label": label,
        "wheel": str(wheel_path),
        "venv_python": str(venv_python),
        "ok": probe.returncode == 0 and "version" in parsed,
        "returncode": probe.returncode,
        "parsed": parsed,
        "stdout": output[-2000:],
        "stderr": probe.stderr[-3000:],
        "method": "fresh-venv-extracted-wheel",
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def build_classification(
    rounds: list[dict[str, Any]], imports: list[dict[str, Any]]
) -> dict[str, Any]:
    packaged: list[dict[str, Any]] = []
    written_not_packaged: list[dict[str, Any]] = []
    stale_previous: list[dict[str, Any]] = []

    packaged_hashes: set[str] = set()

    for round_record in rounds:
        rid = round_record["id"]
        for wheel in round_record["wheels"]:
            for vf in wheel["version_files"]:
                packaged.append(
                    {
                        "state": "packaged",
                        "round": rid,
                        "artifact_kind": "wheel",
                        "artifact": wheel["path"],
                        "member": vf["member"],
                        "version": vf["version"],
                        "sha256": vf["sha256"],
                    }
                )
                packaged_hashes.add(vf["sha256"])
        for snap in round_record["build_tree_version_files"]:
            rel = snap.get("relative_to_proj", "")
            if (
                rel.startswith("build/__editable__")
                and snap["sha256"] not in packaged_hashes
            ):
                aux_dir = Path(snap["path"]).parents[1]
                packaged.append(
                    {
                        "state": "packaged",
                        "round": rid,
                        "artifact_kind": "editable-aux",
                        "artifact": str(aux_dir),
                        "member": rel.split("build/", 1)[1],
                        "path": snap["path"],
                        "version": snap["version"],
                        "sha256": snap["sha256"],
                    }
                )
                packaged_hashes.add(snap["sha256"])

    # The failed round's build-lib staging write is the canonical
    # "written but never packaged" occurrence.
    failed_round = next(
        (r for r in rounds if r["id"] == "r4-failed-after-staging"), None
    )
    if failed_round is not None:
        for snap in failed_round["build_tree_version_files"]:
            rel = snap.get("relative_to_proj", "")
            if rel == str(Path("build/lib") / IMPORT_NAME / "_version.py"):
                written_not_packaged.append(
                    {
                        "state": "written-not-packaged",
                        "round": failed_round["id"],
                        "destination": "build-lib staging (temp build directory)",
                        "path": snap["path"],
                        "relative_to_proj": rel,
                        "version": snap["version"],
                        "sha256": snap["sha256"],
                        "ledger_status": _ledger_status_for(
                            failed_round, config_entry="version_file", phase="build_py"
                        ),
                    }
                )

    # Final source-tree residue is the previous successful editable round's
    # product because the failed round disabled source writes.
    final_source = None
    if rounds:
        final_source = rounds[-1]["source_version_file"]
    if final_source is not None:
        stale_previous.append(
            {
                "state": "stale-previous-artifact",
                "location": "source tree",
                "path": final_source["path"],
                "version": final_source["version"],
                "sha256": final_source["sha256"],
                "note": "Last written by the successful r3 editable inference; "
                "r4 used SETUPTOOLS_SCM_WRITE_TO_SOURCE=0 and did not touch it.",
            }
        )

    import_verified = [
        {
            "label": item["label"],
            "ok": item["ok"],
            "version": item.get("parsed", {}).get("version"),
            "version_file": item.get("parsed", {}).get("version_file"),
        }
        for item in imports
    ]

    return {
        "packaged": packaged,
        "written_not_packaged": written_not_packaged,
        "stale_previous": stale_previous,
        "import_verified": import_verified,
    }


def _ledger_status_for(
    round_record: dict[str, Any], *, config_entry: str, phase: str
) -> dict[str, Any] | None:
    ledger = round_record.get("ledger")
    if not ledger:
        return None
    for record in ledger["records"]:
        if record["config_entry"] == config_entry and record["phase"] == phase:
            return {
                "record_id": record["record_id"],
                "status": record["status"],
                "delivery": record["delivery"],
                "artifact_member": record["artifact_member"],
                "resolved_path": record["resolved_path"],
                "version": record["version"],
            }
    return None


def evaluate_assertions(
    rounds: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    classification: dict[str, Any],
) -> list[dict[str, Any]]:
    by_id = {r["id"]: r for r in rounds}
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    r1 = by_id["r1-legacy-write-to"]
    r2 = by_id["r2-version-file-wheel"]
    r3 = by_id["r3-editable-strict"]
    r3b = by_id["r3b-editable-compat"]
    r4 = by_id["r4-failed-after-staging"]

    check(
        "r1 legacy write_to build succeeds",
        r1["returncode"] == 0 and r1["wheel_paths"],
        f"rc={r1['returncode']}, wheels={r1['wheel_paths']}",
    )
    r1_wf = r1["wheels"][0]["version_files"] if r1["wheels"] else []
    check(
        "r1 wheel ships demo_delivery/_version.py with 0.9.0",
        any(
            vf["member"] == f"{IMPORT_NAME}/_version.py" and vf["version"] == "0.9.0"
            for vf in r1_wf
        ),
        json.dumps([(v["member"], v["version"]) for v in r1_wf]),
    )
    check(
        "r1 legacy write_to wrote the source-tree file with 0.9.0",
        r1["source_version_file"] and r1["source_version_file"]["version"] == "0.9.0",
        str(r1["source_version_file"]),
    )
    r1_ledger = _ledger_status_for(r1, config_entry="write_to", phase="inference")
    check(
        "r1 ledger records inference write_to source-tree record",
        r1_ledger is not None and r1_ledger["status"] == "written",
        str(r1_ledger),
    )

    check(
        "r2 version_file wheel build succeeds",
        r2["returncode"] == 0 and r2["wheel_paths"],
        f"rc={r2['returncode']}",
    )
    r2_wf = r2["wheels"][0]["version_files"] if r2["wheels"] else []
    check(
        "r2 wheel strips src/ prefix and ships 1.0.0 at package path",
        any(
            vf["member"] == f"{IMPORT_NAME}/_version.py" and vf["version"] == "1.0.0"
            for vf in r2_wf
        )
        and not any("src/" in vf["member"] for vf in r2_wf),
        json.dumps([(v["member"], v["version"]) for v in r2_wf]),
    )
    check(
        "r2 source-tree file migrated to version_file content 1.0.0",
        r2["source_version_file"] and r2["source_version_file"]["version"] == "1.0.0",
        str(r2["source_version_file"]),
    )
    r2_inf = _ledger_status_for(r2, config_entry="version_file", phase="inference")
    r2_build = _ledger_status_for(r2, config_entry="version_file", phase="build_py")
    check(
        "r2 ledger separates inference(source) from build_py(staging)",
        r2_inf is not None
        and r2_inf["status"] == "written"
        and r2_build is not None
        and r2_build["status"] == "delivered"
        and r2_build["delivery"] == "wheel",
        f"inference={r2_inf} build_py={r2_build}",
    )

    check(
        "r3 strict editable build succeeds",
        r3["returncode"] == 0 and r3["wheel_paths"],
        f"rc={r3['returncode']}, wheels={r3['wheel_paths']}",
    )
    aux_files = [
        s
        for s in r3["build_tree_version_files"]
        if s.get("relative_to_proj", "").startswith("build/__editable__")
        and s["version"] == "1.1.0"
    ]
    check(
        "r3 strict editable aux tree carries _version.py 1.1.0",
        len(aux_files) >= 1,
        json.dumps([(s["relative_to_proj"], s["version"]) for s in aux_files]),
    )
    r3_build = _ledger_status_for(r3, config_entry="version_file", phase="build_py")
    check(
        "r3 ledger marks build_py record delivered into editable aux",
        r3_build is not None
        and r3_build["status"] == "delivered"
        and r3_build["delivery"] == "editable-aux",
        str(r3_build),
    )
    r3_import = next((i for i in imports if i["label"] == "r3-strict"), None)
    check(
        "r3 clean-venv editable import reports 1.1.0 from __editable__ aux",
        bool(r3_import and r3_import["ok"])
        and r3_import["parsed"].get("version") == "1.1.0"
        and "__editable__" in (r3_import["parsed"].get("version_file") or ""),
        json.dumps(r3_import and r3_import.get("parsed"), ensure_ascii=False),
    )

    check(
        "r3b compat editable build succeeds and pth points at src",
        r3b["returncode"] == 0 and r3b["wheels"],
        f"rc={r3b['returncode']}",
    )
    compat_pth = ""
    if r3b["wheels"]:
        for script in r3b["wheels"][0].get("editable_scripts", []):
            if script["member"].endswith(".pth"):
                compat_pth = script["content"]
    check(
        "r3b compat editable .pth references the src layout directory",
        str(PACKAGE_REL.parent) in compat_pth.replace("\\", "/")
        or "/src" in compat_pth.replace("\\", "/"),
        compat_pth.strip(),
    )
    r3b_import = next((i for i in imports if i["label"] == "r3b-compat"), None)
    check(
        "r3b clean-venv compat import reads source-tree _version.py 1.1.0",
        bool(r3b_import and r3b_import["ok"])
        and r3b_import["parsed"].get("version") == "1.1.0"
        and (r3b_import["parsed"].get("version_file") or "").endswith(str(VERSION_REL)),
        json.dumps(r3b_import and r3b_import.get("parsed"), ensure_ascii=False),
    )

    check(
        "r4 build fails normally with the injected post-write error",
        r4["returncode"] != 0 and r4["injected_marker_seen"] and not r4["wheel_paths"],
        f"rc={r4['returncode']}, marker={r4['injected_marker_seen']}, "
        f"wheels={r4['wheel_paths']}",
    )
    r4_staging = next(
        (
            s
            for s in r4["build_tree_version_files"]
            if s.get("relative_to_proj")
            == str(Path("build/lib") / IMPORT_NAME / "_version.py")
        ),
        None,
    )
    check(
        "r4 staged _version.py 1.2.0 exists in the build temp directory",
        r4_staging is not None and r4_staging["version"] == "1.2.0",
        str(r4_staging),
    )
    r4_build = _ledger_status_for(r4, config_entry="version_file", phase="build_py")
    check(
        "r4 ledger records the staged write as written (never delivered)",
        r4_build is not None
        and r4_build["status"] == "written"
        and r4_build["delivery"] is None
        and r4_build["version"] == "1.2.0",
        str(r4_build),
    )
    r4_ledger = r4.get("ledger") or {"records": []}
    check(
        "r4 ledger has no inference source-write records (WRITE_TO_SOURCE=0)",
        all(r["phase"] != "inference" for r in r4_ledger["records"]),
        json.dumps([(r["phase"], r["config_entry"]) for r in r4_ledger["records"]]),
    )
    check(
        "r4 source tree still holds the previous r3 1.1.0 artifact",
        r4["source_version_file"] is not None
        and r4["source_version_file"]["version"] == "1.1.0"
        and r4["source_version_file"]["sha256"] == r3["source_version_file"]["sha256"],
        f"r4={r4['source_version_file']} r3_sha="
        f"{r3['source_version_file'] and r3['source_version_file']['sha256']}",
    )

    check(
        "classification has packaged / written-not-packaged / stale buckets",
        len(classification["packaged"]) >= 3
        and len(classification["written_not_packaged"]) == 1
        and len(classification["stale_previous"]) == 1,
        json.dumps(
            {
                "packaged": len(classification["packaged"]),
                "written_not_packaged": len(classification["written_not_packaged"]),
                "stale_previous": len(classification["stale_previous"]),
            }
        ),
    )
    return checks


def render_report(
    *,
    root: Path,
    build_python: str,
    rounds: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    classification: dict[str, Any],
    checks: list[dict[str, Any]],
) -> str:
    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    lines: list[str] = []
    lines.append("# Version-file delivery scenario record")
    lines.append("")
    lines.append(
        f"- Result: **{'PASS' if passed == total else 'FAIL'}** "
        f"({passed}/{total} assertions passed)"
    )
    lines.append(f"- Scenario root (fixture + per-round logs): `{root}`")
    lines.append(f"- Build interpreter: `{build_python}`")
    lines.append(f"- Generated at: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    lines.append("## Round timeline")
    lines.append("")
    lines.append(
        "| Round | Config entry | Target / tag | Build | Source `src/.../_version.py` after | Artifact version(s) | Ledger delivery |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    target_tags = {
        "r1-legacy-write-to": ("`write_to`", "wheel / v0.9.0"),
        "r2-version-file-wheel": ("`version_file`", "wheel / v1.0.0"),
        "r3-editable-strict": ("`version_file`", "editable strict / v1.1.0"),
        "r3b-editable-compat": ("`version_file`", "editable compat / v1.1.0"),
        "r4-failed-after-staging": (
            "`version_file`",
            "wheel (injected failure) / v1.2.0",
        ),
    }
    for r in rounds:
        entry, target = target_tags.get(r["id"], (r["id"], r["kind"]))
        build_state = "ok" if r["returncode"] == 0 else f"FAILED(rc={r['returncode']})"
        src = r["source_version_file"]
        src_text = f"{src['version']} `{src['sha256'][:12]}`" if src else "absent"
        artifact_versions: list[str] = []
        for wheel in r["wheels"]:
            for vf in wheel["version_files"]:
                artifact_versions.append(
                    f"{wheel['name']}:{vf['member']}={vf['version']}"
                )
        ledger = r.get("ledger")
        for rec in (ledger or {}).get("records", []):
            if rec.get("delivery") == "editable-aux":
                member = rec.get("artifact_member") or rec.get("relative_path")
                artifact_versions.append(f"aux:{member}={rec['version']}")
        ledger_states = []
        if ledger:
            for rec in ledger["records"]:
                ledger_states.append(
                    f"{rec['phase']}/{rec['config_entry']}={rec['status']}"
                    + (f"->{rec['delivery']}" if rec.get("delivery") else "")
                )
        lines.append(
            f"| `{r['id']}` | {entry} | {target} | {build_state} | {src_text} | "
            f"{'; '.join(artifact_versions) or '—'} | {'; '.join(ledger_states) or '—'} |"
        )
    lines.append("")

    lines.append("## Editable import verification")
    lines.append("")
    for item in imports:
        parsed = item.get("parsed", {})
        lines.append(
            f"- `{item['label']}`: ok={item['ok']} version=`{parsed.get('version')}` "
            f"file=`{parsed.get('version_file')}`"
        )
    lines.append("")

    lines.append("## Three-way provenance classification")
    lines.append("")
    lines.append("### Packaged into artifacts")
    lines.append("")
    lines.append("| Round | Kind | Artifact | Member / location | Version | SHA-256 |")
    lines.append("|---|---|---|---|---|---|")
    for item in classification["packaged"]:
        location = item.get("member") or item.get("path", "")
        lines.append(
            f"| {item['round']} | {item['artifact_kind']} | `{item['artifact']}` | "
            f"`{location}` | {item['version']} | `{item['sha256'][:16]}` |"
        )
    lines.append("")
    lines.append("### Written to a build temp dir but never packaged")
    lines.append("")
    for item in classification["written_not_packaged"]:
        lines.append(
            f"- `{item['round']}` {item['destination']}: `{item['path']}` "
            f"version={item['version']} sha=`{item['sha256'][:16]}` "
            f"ledger={item['ledger_status']}"
        )
    if not classification["written_not_packaged"]:
        lines.append("- none")
    lines.append("")
    lines.append("### Still only a previous product on disk (source residue)")
    lines.append("")
    for item in classification["stale_previous"]:
        lines.append(
            f"- {item['location']}: `{item['path']}` version={item['version']} "
            f"sha=`{item['sha256'][:16]}` — {item['note']}"
        )
    lines.append("")

    lines.append("## Acceptance assertions")
    lines.append("")
    for check in checks:
        mark = "PASS" if check["passed"] else "FAIL"
        lines.append(f"- **[{mark}]** {check['name']}")
        if not check["passed"] or check["detail"]:
            lines.append(f"    - detail: `{check['detail'][:500]}`")
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```sh")
    lines.append(
        f"{WORKSPACE / '.venv' / 'bin' / 'python'} " f"{SCRIPT_DIR / 'run_scenario.py'}"
    )
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python",
        default=os.environ.get("VF_BUILD_PYTHON", str(Path(sys.executable))),
        help="Python interpreter with editable setuptools-scm/vcs-versioning",
    )
    parser.add_argument(
        "--root",
        default=os.environ.get(
            "VF_SCENARIO_ROOT",
            str(
                Path(os.environ.get("TMPDIR", "/tmp"))
                / "vf-version-file-delivery"
                / time.strftime("%Y%m%d-%H%M%S")
            ),
        ),
        help="Scenario working root (fixture + round logs)",
    )
    args = parser.parse_args()

    root = Path(args.root)
    root.mkdir(parents=True, exist_ok=True)
    RECORDS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[scenario] root={root}")
    print(f"[scenario] build python={args.python}")

    proj = create_fixture(root)

    rounds: list[dict[str, Any]] = []

    rounds.append(
        run_build_round(
            round_id="r1-legacy-write-to",
            proj=proj,
            root=root,
            build_python=args.python,
            kind="wheel",
            out_name="dist-r1",
            expect_success=True,
        )
    )

    migrate_to_version_file(
        proj, tag="v1.0.0", commit_message="migrate write_to to version_file"
    )
    rounds.append(
        run_build_round(
            round_id="r2-version-file-wheel",
            proj=proj,
            root=root,
            build_python=args.python,
            kind="wheel",
            out_name="dist-r2",
            expect_success=True,
        )
    )

    empty_release_commit(proj, tag="v1.1.0", message="release v1.1.0 editable rounds")
    r3 = run_build_round(
        round_id="r3-editable-strict",
        proj=proj,
        root=root,
        build_python=args.python,
        kind="editable",
        out_name="dist-r3",
        config_settings={"editable_mode": "strict"},
        expect_success=True,
    )
    rounds.append(r3)

    r3b = run_build_round(
        round_id="r3b-editable-compat",
        proj=proj,
        root=root,
        build_python=args.python,
        kind="editable",
        out_name="dist-r3b",
        config_settings={"editable_mode": "compat"},
        expect_success=True,
    )
    rounds.append(r3b)

    imports: list[dict[str, Any]] = []
    if r3["wheel_paths"]:
        imports.append(
            verify_editable_import(
                label="r3-strict",
                wheel_path=Path(r3["wheel_paths"][0]),
                root=root,
                build_python=args.python,
            )
        )
    if r3b["wheel_paths"]:
        imports.append(
            verify_editable_import(
                label="r3b-compat",
                wheel_path=Path(r3b["wheel_paths"][0]),
                root=root,
                build_python=args.python,
            )
        )

    empty_release_commit(proj, tag="v1.2.0", message="release v1.2.0 failure round")
    rounds.append(
        run_build_round(
            round_id="r4-failed-after-staging",
            proj=proj,
            root=root,
            build_python=args.python,
            kind="wheel",
            out_name="dist-r4",
            extra_env={
                "VF_FAIL_AFTER_WRITE": "1",
                "SETUPTOOLS_SCM_WRITE_TO_SOURCE": "0",
            },
            expect_success=False,
        )
    )

    classification = build_classification(rounds, imports)
    checks = evaluate_assertions(rounds, imports, classification)
    overall = all(check["passed"] for check in checks)

    record = {
        "scenario": "version-file-delivery",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "root": str(root),
        "build_python": args.python,
        "workspace": str(WORKSPACE),
        "package": {"distribution": DIST_NAME, "import_name": IMPORT_NAME},
        "overall_passed": overall,
        "assertions": checks,
        "classification": classification,
        "rounds": rounds,
        "import_checks": imports,
    }

    record_json = RECORDS_DIR / "scenario-record.json"
    record_json.write_text(
        json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    report = render_report(
        root=root,
        build_python=args.python,
        rounds=rounds,
        imports=imports,
        classification=classification,
        checks=checks,
    )
    report_path = RECORDS_DIR / "REPORT.md"
    report_path.write_text(report, encoding="utf-8")

    print(f"[scenario] record: {record_json}")
    print(f"[scenario] report:  {report_path}")
    for check in checks:
        print(f"[{'PASS' if check['passed'] else 'FAIL'}] {check['name']}")
    print(f"[scenario] OVERALL: {'PASS' if overall else 'FAIL'}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
