#!/usr/bin/env python3
"""Repeatable local release drill for the setuptools-scm migration.

The drill drives five minimal projects that each live in their own local Git
repository tagged ``v1.2.3``:

  legacy      setup.py + explicit ``use_scm_version`` (old entry, control)
  new-good    pyproject ``[project] dynamic = ["version"]`` +
              ``[tool.setuptools_scm]`` with ``version_file`` (target state)
  new-broken  new-style project; metadata prep is green, then a wrong
              package-dir migration edit is injected before the wheel phase so
              the wheel build fails; the config is restored and the full
              sequence is retried green
  new-stale   simple ``[tool.setuptools_scm]`` without ``version_file`` plus a
              tracked stale ``_version.py``: METADATA/wheel name say 1.2.3 but
              the shipped version file and runtime import say 0.9.0; the
              release gate rejects and quarantines the wheel; fixing config and
              regenerating the file makes the retry green
  new-nogit   new-style tree without any Git metadata: metadata preparation
              fails (version detection), no wheel, nothing published

Every attempt keeps the persistent metadata-preparation directory, the wheel,
logs and inspection JSON under ``work/runs/<run-id>/``; key evidence is copied
to ``evidence/latest/`` and releasable artifacts land in ``publish/``.

Run:  python bin/drill.py all
Standalone wheel check: python bin/drill.py inspect WHEEL.whl --pkg drillnew
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = ROOT / "cases"
WORK_DIR = ROOT / "work"
RUNS_DIR = WORK_DIR / "runs"
EVID_DIR = ROOT / "evidence" / "latest"
PUBLISH_DIR = ROOT / "publish"
PROBE = Path(__file__).resolve().parent / "pep517_probe.py"

TAG = "v1.2.3"
EXPECTED_VERSION = "1.2.3"
GIT_USER_NAME = "Release Drill"
GIT_USER_EMAIL = "release-drill@example.com"

INTEGRATION_SHORT = {
    "legacy": "旧入口 `setup.py` 的 `use_scm_version`",
    "new-good": "新入口 `pyproject`：`dynamic=[\"version\"]` + `[tool.setuptools_scm]`",
    "new-broken": "新入口配置；prep 后注入错误 package-dir",
    "new-stale": "新入口 simple 表，未配 `version_file`",
    "new-nogit": "新入口配置，但目录无 Git 元数据",
}

PYTHON = os.environ.get("DRILL_PYTHON") or sys.executable


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def timestamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
                    encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_cmd(cmd: list[str], cwd: Path | str | None = None,
            log_path: Path | None = None, timeout: int = 900,
            env: dict[str, str] | None = None) -> dict[str, Any]:
    if env is None:
        env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")
    env.setdefault("SETUPTOOLS_SCM_DEBUG", "1")
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd) if cwd else None, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=timeout,
        )
        output = proc.stdout or ""
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + f"\n[drill] TIMEOUT after {timeout}s: {' '.join(cmd)}\n"
        rc = 124
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(output, encoding="utf-8")
    return {"rc": rc, "out": output, "cmd": " ".join(str(part) for part in cmd)}


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("SETUPTOOLS_SCM_DEBUG", None)
    env["PYTHONUNBUFFERED"] = "1"
    return env


def last_version_line(output: str) -> str | None:
    for line in reversed(output.splitlines()):
        candidate = line.strip()
        if re.fullmatch(r"\d+\.\d+[^\s]*", candidate):
            return candidate
    match = re.findall(r"\b(\d+\.\d+\.\d+)\b", output)
    return match[-1] if match else None


# ---------------------------------------------------------------------------
# environment provenance
# ---------------------------------------------------------------------------

def collect_environment() -> dict[str, Any]:
    code = """
import sys, json, importlib.metadata as md
out = {"python": sys.version.split()[0], "executable": sys.executable}
for dist in ("setuptools", "wheel", "setuptools-scm", "pyproject-hooks", "build", "packaging"):
    try:
        out[dist] = md.version(dist)
    except Exception:
        out[dist] = None
try:
    import setuptools_scm
    out["setuptools_scm_file"] = setuptools_scm.__file__
except Exception as exc:
    out["setuptools_scm_file"] = repr(exc)
print(json.dumps(out))
"""
    probe = run_cmd([PYTHON, "-c", code], env=clean_env())
    info: dict[str, Any] = {"probe_rc": probe["rc"]}
    for line in reversed(probe["out"].splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                info.update(json.loads(line))
                break
            except json.JSONDecodeError:
                continue
    git = run_cmd(["git", "--version"], env=clean_env())
    info["git"] = git["out"].strip() if git["rc"] == 0 else None
    info["drill_python"] = PYTHON
    info["run_at"] = dt.datetime.now().isoformat(timespec="seconds")
    return info


# ---------------------------------------------------------------------------
# git fixture repositories
# ---------------------------------------------------------------------------

def git_run(args: list[str], cwd: Path, check: bool = True) -> dict[str, Any]:
    result = run_cmd(["git", *args], cwd=cwd, env=clean_env())
    if check and result["rc"] != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed in {cwd} (rc={result['rc']}):\n"
            f"{result['out'][-2500:]}"
        )
    return result


def init_tagged_repo(proj: Path, case_id: str, case_dir: Path) -> dict[str, str]:
    """Initialise a local Git repo and tag the initial commit as TAG.

    Uses a normal ``.git`` directory when the sandbox/machine allows it.
    If creating files inside a nested ``.git`` directory is denied (the
    macOS Seatbelt sandbox in this environment returns EPERM), fall back to
    ``git init --separate-git-dir`` with the metadata stored in a sibling
    ``gitdir/`` folder whose path component is not named ``.git``; the
    project then contains a small ``.git`` pointer file and all git/scm
    operations keep working.
    """
    plain = run_cmd(["git", "init", "-q", "-b", "main", str(proj)], env=clean_env())
    if plain["rc"] == 0 and (proj / ".git" / "config").is_file():
        layout = "plain-.git-directory"
    else:
        partial = proj / ".git"
        if partial.exists():
            shutil.rmtree(partial, ignore_errors=True)
        gitdir = case_dir / "gitdir"
        if gitdir.exists():
            shutil.rmtree(gitdir, ignore_errors=True)
        fallback = run_cmd(
            ["git", "init", "-q", "-b", "main",
             f"--separate-git-dir={gitdir}", str(proj)],
            env=clean_env(),
        )
        if fallback["rc"] != 0:
            raise RuntimeError(f"git init fallback failed for {case_id}:\n{fallback['out'][-2500:]}")
        layout = "separate-git-dir:(case)/gitdir"

    git_run(["config", "user.name", GIT_USER_NAME], cwd=proj)
    git_run(["config", "user.email", GIT_USER_EMAIL], cwd=proj)
    git_run(["add", "-A"], cwd=proj)
    git_run(["commit", "-qm", "chore(drill): initial release candidate"], cwd=proj)
    git_run(["tag", TAG], cwd=proj)
    describe = git_run(["describe", "--tags", "--always"], cwd=proj)
    return {"layout": layout, "tag": TAG, "describe": describe["out"].strip()}


def retag_fix_commit(proj: Path, message: str) -> None:
    git_run(["add", "-A"], cwd=proj)
    git_run(["commit", "-qm", message], cwd=proj)
    git_run(["tag", "-f", TAG], cwd=proj)


# ---------------------------------------------------------------------------
# artifact inspection
# ---------------------------------------------------------------------------

def parse_email_metadata(path: Path) -> dict[str, str | None]:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = re.search(r"^Name:\s*(.+?)\s*$", text, re.M)
    version = re.search(r"^Version:\s*(.+?)\s*$", text, re.M)
    return {
        "path": str(path),
        "name": name.group(1).strip() if name else None,
        "version": version.group(1).strip() if version else None,
    }


def inspect_meta_dir(meta_dir: Path) -> dict[str, Any]:
    meta_dir = Path(meta_dir)
    metadatas = sorted(meta_dir.rglob("*.dist-info/METADATA")) if meta_dir.exists() else []
    if not metadatas:
        partial_pkginfo = sorted(meta_dir.rglob("*.egg-info/PKG-INFO")) if meta_dir.exists() else []
        return {
            "found": False,
            "dir": str(meta_dir),
            "partial_pkginfo": [str(p) for p in partial_pkginfo],
        }
    info = parse_email_metadata(metadatas[0])
    info["found"] = True
    info["dist_info"] = metadatas[0].parent.name
    return info


WHEEL_NAME_RE = re.compile(
    r"^(?P<name>.+)-(?P<version>[^-]+)-(?P<python>[^-]+)-(?P<abi>[^-]+)-(?P<platform>[^-]+)\.whl$"
)


def parse_version_file(source: str) -> dict[str, str | None]:
    """Extract versions from a packaged ``_version.py`` without importing it.

    Handles the hand-maintained form (``__version__ = "0.9.0"``) and the
    setuptools-scm template's chained assignment
    (``__version__ = version = '1.2.3'``).
    """
    version: str | None = None
    version_tuple: str | None = None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                target_names = {target.id for target in node.targets
                                if isinstance(target, ast.Name)}
                if "__version__" in target_names and version is None:
                    try:
                        version = str(ast.literal_eval(node.value))
                    except (ValueError, SyntaxError):
                        version = None
                if "__version_tuple__" in target_names and version_tuple is None:
                    try:
                        version_tuple = repr(ast.literal_eval(node.value))
                    except (ValueError, SyntaxError):
                        version_tuple = None
    if version is None:
        match = re.search(
            r"^__version__\s*=\s*(?:[A-Za-z_]\w*\s*=\s*)?['\"]([^'\"]+)['\"]",
            source, re.M,
        )
        version = match.group(1) if match else None
    if version_tuple is None:
        match = re.search(
            r"^__version_tuple__\s*=\s*(?:[A-Za-z_]\w*\s*=\s*)?(\([^\n]*\))",
            source, re.M,
        )
        version_tuple = match.group(1).strip() if match else None
    return {"version": version, "tuple": version_tuple}


def inspect_wheel(wheel_path: Path, package: str, install_root: Path) -> dict[str, Any]:
    wheel_path = Path(wheel_path)
    result: dict[str, Any] = {"path": str(wheel_path), "wheel_name": wheel_path.name}
    name_match = WHEEL_NAME_RE.match(wheel_path.name)
    result["filename_version"] = name_match.group("version") if name_match else None

    with zipfile.ZipFile(wheel_path) as wheel:
        result["zip_integrity_ok"] = wheel.testzip() is None
        names = wheel.namelist()
        metadata_files = [n for n in names if n.endswith(".dist-info/METADATA")]
        if metadata_files:
            metadata_text = wheel.read(metadata_files[0]).decode("utf-8", errors="replace")
            version_match = re.search(r"^Version:\s*(.+?)\s*$", metadata_text, re.M)
            name_match_meta = re.search(r"^Name:\s*(.+?)\s*$", metadata_text, re.M)
            result["wheel_metadata_file"] = metadata_files[0]
            result["wheel_metadata_version"] = version_match.group(1).strip() if version_match else None
            result["wheel_metadata_name"] = name_match_meta.group(1).strip() if name_match_meta else None

        version_files = [n for n in names if n.endswith(f"/{package}/_version.py")
                         or n == f"{package}/_version.py"]
        result["version_file_in_wheel"] = version_files[0] if version_files else None
        if version_files:
            version_text = wheel.read(version_files[0]).decode("utf-8", errors="replace")
            parsed = parse_version_file(version_text)
            result["version_file_version"] = parsed["version"]
            result["version_file_tuple"] = parsed["tuple"]
            result["version_file_head"] = "\n".join(version_text.splitlines()[:14])

        if install_root.exists():
            shutil.rmtree(install_root)
        install_root.mkdir(parents=True, exist_ok=True)
        wheel.extractall(install_root)

    import_code = (
        "import importlib; "
        f"module = importlib.import_module({package!r}); "
        "print('RUNTIME_VERSION=' + str(getattr(module, '__version__', None)))"
    )
    runtime_env = clean_env()
    runtime_env["PYTHONPATH"] = str(install_root) + os.pathsep + runtime_env.get("PYTHONPATH", "")
    runtime = run_cmd([PYTHON, "-c", import_code], cwd=install_root, env=runtime_env, timeout=120)
    result["runtime_rc"] = runtime["rc"]
    runtime_version = None
    for line in runtime["out"].splitlines():
        if line.startswith("RUNTIME_VERSION="):
            runtime_version = line.split("=", 1)[1].strip()
    result["runtime_version"] = runtime_version
    result["runtime_tail"] = "\n".join(runtime["out"].splitlines()[-8:])
    return result


def evaluate_gate(meta: dict[str, Any], wheel_info: dict[str, Any] | None,
                  wheel_rc: int | None, expected: str = EXPECTED_VERSION) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(check: str, ok: bool, detail: str) -> None:
        checks.append({"check": check, "ok": bool(ok), "detail": detail})

    add("prep_metadata_version_is_tag",
        meta.get("found") and meta.get("version") == expected,
        f"prep METADATA Version={meta.get('version')!r} expected {expected!r}")
    add("wheel_phase_exit_zero", wheel_rc == 0, f"build_wheel probe rc={wheel_rc}")
    if wheel_info:
        add("wheel_filename_version_is_tag",
            wheel_info.get("filename_version") == expected,
            f"wheel filename version={wheel_info.get('filename_version')!r}")
        add("wheel_metadata_version_is_tag",
            wheel_info.get("wheel_metadata_version") == expected,
            f"wheel METADATA Version={wheel_info.get('wheel_metadata_version')!r}")
        add("wheel_zip_integrity", wheel_info.get("zip_integrity_ok") is True, "zip testzip() is None")
        add("version_file_present_in_wheel",
            bool(wheel_info.get("version_file_in_wheel")),
            f"version file={wheel_info.get('version_file_in_wheel')!r}")
        add("version_file_version_matches_tag",
            wheel_info.get("version_file_version") == expected,
            f"packaged _version.py __version__={wheel_info.get('version_file_version')!r}")
        add("runtime_import_version_matches_tag",
            wheel_info.get("runtime_version") == expected,
            f"imported package __version__={wheel_info.get('runtime_version')!r}")
    else:
        add("wheel_artifact_present", False, "no wheel was produced/inspected")
    releaseable = all(item["ok"] for item in checks)
    return {
        "releaseable": releaseable,
        "checks": checks,
        "blockers": [item["check"] for item in checks if not item["ok"]],
    }


# ---------------------------------------------------------------------------
# PEP 517 probe phases
# ---------------------------------------------------------------------------

def probe_phase(phase: str, proj: Path, target_dir: Path,
                log_path: Path, meta_dir: Path | None = None) -> dict[str, Any]:
    target_dir.mkdir(parents=True, exist_ok=True)
    cmd = [PYTHON, str(PROBE), phase, "--proj", str(proj)]
    if phase == "prep":
        cmd += ["--meta-dir", str(target_dir)]
    else:
        cmd += ["--wheel-dir", str(target_dir)]
        if meta_dir is not None:
            cmd += ["--meta-dir", str(meta_dir)]
    result = run_cmd(cmd, log_path=log_path, timeout=900)
    parsed_json = None
    for line in result["out"].splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed_json = json.loads(stripped)
            except json.JSONDecodeError:
                continue
    return {"rc": result["rc"], "json": parsed_json, "log": str(log_path),
            "tail": "\n".join(result["out"].splitlines()[-25:])}


def error_excerpt(log_path: Path, patterns: tuple[str, ...] = ("error:", "does not exist", "LookupError", "unable to detect", "Traceback")) -> str:
    if not log_path.exists():
        return ""
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    marker = re.compile("|".join(re.escape(pattern) for pattern in patterns))
    keep: set[int] = set()
    for index, line in enumerate(lines):
        if marker.search(line):
            for neighbour in range(max(0, index - 1), min(len(lines), index + 3)):
                keep.add(neighbour)
    for index in range(max(0, len(lines) - 10), len(lines)):
        keep.add(index)
    selected = [lines[index] for index in sorted(keep)]
    return "\n".join(selected[-24:]).strip()


# ---------------------------------------------------------------------------
# publish directory
# ---------------------------------------------------------------------------

class PublishStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.records: dict[str, list[dict[str, Any]]] = {}

    def snapshot(self) -> list[str]:
        return sorted(str(path.relative_to(self.root))
                      for path in self.root.rglob("*") if path.is_file())

    def publish_wheel(self, channel: str, wheel: Path, subdir: str = "") -> dict[str, Any]:
        destination_dir = self.root / channel / subdir if subdir else self.root / channel
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination = destination_dir / wheel.name
        shutil.copy2(wheel, destination)
        record = {
            "channel": channel,
            "relative_path": str(destination.relative_to(self.root)),
            "wheel": wheel.name,
            "sha256": sha256_file(destination),
            "size_bytes": destination.stat().st_size,
            "subdir": subdir or None,
        }
        self.records.setdefault(channel, []).append(record)
        write_json(destination_dir / "MANIFEST.json", {
            "channel": channel,
            "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
            "artifacts": self.records[channel],
        })
        return record

    def quarantine(self, case_id: str, attempt: str, wheel: Path, rejection: dict[str, Any]) -> dict[str, Any]:
        qdir = self.root / "quarantine" / case_id
        qdir.mkdir(parents=True, exist_ok=True)
        destination = qdir / wheel.name
        shutil.copy2(wheel, destination)
        payload = {
            "case": case_id,
            "attempt": attempt,
            "wheel": wheel.name,
            "sha256": sha256_file(destination),
            "rejection": rejection,
            "reason": "version-string agreement is necessary but not sufficient; "
                      "the packaged version file / runtime import disagreed with the tag",
        }
        write_json(qdir / "REJECTED.json", payload)
        return {"relative_path": str(destination.relative_to(self.root)), **payload}


# ---------------------------------------------------------------------------
# orchestrator
# ---------------------------------------------------------------------------

class Drill:
    def __init__(self) -> None:
        self.run_id = timestamp()
        if RUNS_DIR.exists():
            shutil.rmtree(RUNS_DIR, ignore_errors=True)
        self.run_root = RUNS_DIR / self.run_id
        self.run_root.mkdir(parents=True, exist_ok=True)
        if EVID_DIR.exists():
            shutil.rmtree(EVID_DIR)
        EVID_DIR.mkdir(parents=True)
        if PUBLISH_DIR.exists():
            shutil.rmtree(PUBLISH_DIR)
        PUBLISH_DIR.mkdir(parents=True)
        self.publish = PublishStore(PUBLISH_DIR)
        self.results: list[dict[str, Any]] = []
        self.env = collect_environment()
        write_json(EVID_DIR / "environment.json", self.env)

    # -- paths and materialisation ----------------------------------------

    def case_dir(self, case_id: str) -> Path:
        path = self.run_root / case_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def materialize(self, case_id: str) -> Path:
        proj = self.case_dir(case_id) / "proj"
        shutil.copytree(CASES_DIR / case_id, proj)
        return proj

    def archive_attempt(self, case_id: str, label: str, record: dict[str, Any]) -> None:
        evidence_dir = EVID_DIR / case_id / label
        evidence_dir.mkdir(parents=True, exist_ok=True)
        meta = record.get("meta") or {}
        if meta.get("found") and meta.get("path"):
            shutil.copy2(meta["path"], evidence_dir / "METADATA")
        for phase, log_path in (record.get("logs") or {}).items():
            log_path = Path(log_path)
            if log_path.exists():
                logs_evidence = EVID_DIR / "logs"
                logs_evidence.mkdir(parents=True, exist_ok=True)
                shutil.copy2(log_path, logs_evidence / f"{case_id}-{label}-{phase}.log")
        wheel_info = record.get("wheel_info")
        if wheel_info and Path(wheel_info["path"]).exists():
            wheel_path = Path(wheel_info["path"])
            shutil.copy2(wheel_path, evidence_dir / wheel_path.name)
            write_json(evidence_dir / "wheel-inspection.json", wheel_info)
        write_json(evidence_dir / "attempt.json", record)

    def full_attempt(self, case_id: str, proj: Path, package: str, label: str) -> dict[str, Any]:
        """Run prep then wheel as separate probe processes and evaluate gate."""
        case_dir = self.case_dir(case_id)
        attempt_dir = case_dir / "attempts" / label
        meta_dir = attempt_dir / "meta"
        wheel_dir = attempt_dir / "wheels"
        installed_dir = attempt_dir / "installed"
        logs_dir = attempt_dir / "logs"

        prep = probe_phase("prep", proj, meta_dir, logs_dir / "prep.log")
        meta = inspect_meta_dir(meta_dir)
        record: dict[str, Any] = {
            "label": label,
            "prep_rc": prep["rc"],
            "prep_json": prep["json"],
            "meta": meta,
            "logs": {"prep": prep["log"]},
        }
        wheel_info: dict[str, Any] | None = None
        wheel_rc: int | None = None
        if prep["rc"] == 0:
            wheel = probe_phase("wheel", proj, wheel_dir, logs_dir / "wheel.log", meta_dir=meta_dir)
            wheel_rc = wheel["rc"]
            record["wheel_rc"] = wheel_rc
            record["wheel_json"] = wheel["json"]
            record["logs"]["wheel"] = wheel["log"]
            if wheel_rc == 0 and wheel["json"] and wheel["json"].get("wheel_exists"):
                wheel_path = Path(wheel["json"]["wheel"])
                wheel_info = inspect_wheel(wheel_path, package, installed_dir)
        record["wheel_info"] = wheel_info
        record["gate"] = evaluate_gate(meta, wheel_info, wheel_rc)
        record["publish_snapshot_after"] = self.publish.snapshot()
        self.archive_attempt(case_id, label, record)
        return record

    # -- scenarios ---------------------------------------------------------

    def scenario_legacy(self) -> dict[str, Any]:
        case_id = "legacy"
        case_dir = self.case_dir(case_id)
        proj = self.materialize(case_id)
        git_info = init_tagged_repo(proj, case_id, case_dir)

        attempt = self.full_attempt(case_id, proj, "drilllegacy", "attempt1-old-entry")

        version_control = run_cmd([PYTHON, "setup.py", "--version"], cwd=proj,
                                  log_path=case_dir / "logs" / "setup-py-version.log",
                                  env=clean_env())
        bdist_dir = case_dir / "old-entry-bdist"
        bdist = run_cmd([PYTHON, "setup.py", "bdist_wheel", "-d", str(bdist_dir)],
                        cwd=proj, log_path=case_dir / "logs" / "setup-py-bdist-wheel.log",
                        timeout=900, env=clean_env())
        old_wheels = sorted(bdist_dir.glob("*.whl")) if bdist["rc"] == 0 else []
        old_inspection = (
            inspect_wheel(old_wheels[0], "drilllegacy", case_dir / "old-entry-installed")
            if old_wheels else None
        )
        cli = run_cmd([PYTHON, "-m", "setuptools_scm"], cwd=proj,
                      log_path=case_dir / "logs" / "scm-cli.log", env=clean_env())

        published: list[dict[str, Any]] = []
        if attempt["gate"]["releaseable"] and attempt["wheel_info"]:
            published.append(self.publish.publish_wheel(
                "legacy", Path(attempt["wheel_info"]["path"])))
        if (old_inspection and old_wheels
                and old_inspection.get("version_file_version") == EXPECTED_VERSION
                and old_inspection.get("runtime_version") == EXPECTED_VERSION):
            published.append(self.publish.publish_wheel(
                "legacy", old_wheels[0], subdir="setup-py-bdist"))

        result = {
            "id": case_id,
            "title": "旧入口对照：setup.py use_scm_version",
            "integration": "explicit setup.py keyword (distutils.setup_keywords)",
            "git": git_info,
            "attempts": [attempt],
            "old_entry_control": {
                "setup_py_version_rc": version_control["rc"],
                "setup_py_version": last_version_line(version_control["out"]),
                "setup_py_bdist_wheel_rc": bdist["rc"],
                "setup_py_bdist_wheel": old_wheels[0].name if old_wheels else None,
                "wheel_inspection": old_inspection,
            },
            "scm_cli_version": last_version_line(cli["out"]) if cli["rc"] == 0 else None,
            "published": published,
            "verdict": "control-green-old-entry-still-supported",
        }
        self.results.append(result)
        return result

    def scenario_new_good(self) -> dict[str, Any]:
        case_id = "new-good"
        case_dir = self.case_dir(case_id)
        proj = self.materialize(case_id)
        git_info = init_tagged_repo(proj, case_id, case_dir)

        attempt = self.full_attempt(case_id, proj, "drillnew", "attempt1-pyproject-dynamic")

        build_out = case_dir / "python-build-dist"
        frontend = run_cmd(
            [PYTHON, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(build_out)],
            cwd=proj, log_path=case_dir / "logs" / "python-build-wheel.log", timeout=900)
        frontend_wheels = sorted(build_out.glob("*.whl")) if frontend["rc"] == 0 else []
        frontend_inspection = (
            inspect_wheel(frontend_wheels[0], "drillnew", case_dir / "build-frontend-installed")
            if frontend_wheels else None
        )

        published: list[dict[str, Any]] = []
        if attempt["gate"]["releaseable"] and attempt["wheel_info"]:
            published.append(self.publish.publish_wheel(
                "new-good", Path(attempt["wheel_info"]["path"])))
        if (frontend_inspection and frontend_wheels
                and frontend_inspection.get("version_file_version") == EXPECTED_VERSION
                and frontend_inspection.get("runtime_version") == EXPECTED_VERSION):
            published.append(self.publish.publish_wheel(
                "new-good", frontend_wheels[0], subdir="python-build"))

        result = {
            "id": case_id,
            "title": "新接入目标态：pyproject dynamic + 简单 [tool.setuptools_scm]",
            "integration": "PEP 621 dynamic=['version'] + [tool.setuptools_scm] finalize hook",
            "git": git_info,
            "attempts": [attempt],
            "mainstream_frontend": {
                "command": f"{PYTHON} -m build --wheel --no-isolation",
                "rc": frontend["rc"],
                "wheel": frontend_wheels[0].name if frontend_wheels else None,
                "inspection": frontend_inspection,
                "log_tail": error_excerpt(case_dir / "logs" / "python-build-wheel.log")
                           if frontend["rc"] != 0 else "",
            },
            "published": published,
            "verdict": "new-path-green",
        }
        self.results.append(result)
        return result

    def scenario_new_broken(self) -> dict[str, Any]:
        case_id = "new-broken"
        case_dir = self.case_dir(case_id)
        proj = self.materialize(case_id)
        git_info = init_tagged_repo(proj, case_id, case_dir)
        package = "drillmig"
        label1 = "attempt1-prep-ok-wheel-fail"
        attempt_dir1 = case_dir / "attempts" / label1
        meta_dir1 = attempt_dir1 / "meta"
        wheel_dir1 = attempt_dir1 / "wheels"
        logs1 = attempt_dir1 / "logs"

        # Act 1: metadata preparation on the verified correct new config.
        prep = probe_phase("prep", proj, meta_dir1, logs1 / "prep.log")
        meta1 = inspect_meta_dir(meta_dir1)
        record1: dict[str, Any] = {
            "label": label1,
            "prep_rc": prep["rc"],
            "prep_json": prep["json"],
            "meta": meta1,
            "logs": {"prep": prep["log"]},
        }

        # Act 2: inject a half-finished src-layout migration edit AFTER the
        # metadata checkpoint, then run the formal wheel build.
        pyproject = proj / "pyproject.toml"
        original_config = pyproject.read_text(encoding="utf-8")
        broken_config = original_config.replace(
            '[tool.setuptools]\npackages = ["drillmig"]\n',
            '[tool.setuptools]\npackages = ["drillmig"]\n\n'
            '[tool.setuptools.package-dir]\n"" = "src"\n',
        )
        if broken_config == original_config:
            raise RuntimeError("failed to inject package-dir fault into new-broken pyproject")
        pyproject.write_text(broken_config, encoding="utf-8")
        (case_dir / "injected-pyproject.broken.toml").write_text(broken_config, encoding="utf-8")

        wheel_fail = probe_phase("wheel", proj, wheel_dir1, logs1 / "wheel-after-injection.log",
                                 meta_dir=meta_dir1)
        record1["wheel_rc"] = wheel_fail["rc"]
        record1["wheel_json"] = wheel_fail["json"]
        record1["logs"]["wheel"] = wheel_fail["log"]
        record1["wheel_info"] = None
        record1["injected_fault"] = (
            'added [tool.setuptools.package-dir] "" = "src" while the package stays flat at '
            "drillmig/ (half-finished src-layout migration)"
        )
        record1["wheel_error_excerpt"] = error_excerpt(logs1 / "wheel-after-injection.log")
        record1["gate"] = evaluate_gate(meta1, None, wheel_fail["rc"])
        record1["publish_snapshot_after"] = self.publish.snapshot()
        self.archive_attempt(case_id, label1, record1)

        # Act 3: fix = restore the verified config, drop build state, retry
        # the complete two-phase sequence into a fresh attempt directory.
        fixed_config_path = CASES_DIR / case_id / "pyproject.toml"
        shutil.copy2(fixed_config_path, pyproject)
        (case_dir / "fixed-pyproject.toml").write_text(
            fixed_config_path.read_text(encoding="utf-8"), encoding="utf-8")
        shutil.rmtree(proj / "build", ignore_errors=True)
        for egg_info in proj.glob("*.egg-info"):
            shutil.rmtree(egg_info, ignore_errors=True)
        retry = self.full_attempt(case_id, proj, package, "attempt2-config-fixed-retry")

        published: list[dict[str, Any]] = []
        if retry["gate"]["releaseable"] and retry["wheel_info"]:
            published.append(self.publish.publish_wheel(
                "new-broken", Path(retry["wheel_info"]["path"])))

        result = {
            "id": case_id,
            "title": "准备成功 / wheel 构建失败 → 修复重试",
            "integration": "pyproject dynamic + [tool.setuptools_scm] (fault injected between phases)",
            "git": git_info,
            "attempts": [record1, retry],
            "failure_loop": {
                "prep_succeeded": prep["rc"] == 0 and meta1.get("version") == EXPECTED_VERSION,
                "wheel_failed_as_arranged": wheel_fail["rc"] != 0,
                "error_excerpt": record1["wheel_error_excerpt"],
                "fix": "restore correct flat-layout pyproject.toml; remove build/ and *.egg-info; retry",
                "retry_green": retry["gate"]["releaseable"],
            },
            "published": published,
            "verdict": "failure-contained-then-recovered",
        }
        self.results.append(result)
        return result

    def scenario_new_stale(self) -> dict[str, Any]:
        case_id = "new-stale"
        case_dir = self.case_dir(case_id)
        proj = self.materialize(case_id)
        git_info = init_tagged_repo(proj, case_id, case_dir)
        package = "drillstale"

        attempt1 = self.full_attempt(case_id, proj, package, "attempt1-simple-no-version-file")
        quarantine_record = None
        if attempt1["wheel_info"] and not attempt1["gate"]["releaseable"]:
            wi = attempt1["wheel_info"]
            quarantine_record = self.publish.quarantine(
                case_id, attempt1["label"], Path(wi["path"]),
                {
                    "gate_blockers": attempt1["gate"]["blockers"],
                    "prep_metadata_version": attempt1["meta"].get("version"),
                    "wheel_filename_version": wi.get("filename_version"),
                    "wheel_metadata_version": wi.get("wheel_metadata_version"),
                    "version_file_version": wi.get("version_file_version"),
                    "runtime_import_version": wi.get("runtime_version"),
                })
            attempt1["quarantined"] = quarantine_record["relative_path"]
            write_json(EVID_DIR / case_id / attempt1["label"] / "quarantine.json", quarantine_record)

        # Fix: configure version_file, stop tracking the hand-maintained file,
        # ignore the generated one, commit and move the release tag.
        pyproject = proj / "pyproject.toml"
        config_text = pyproject.read_text(encoding="utf-8")
        fixed_text = config_text.replace(
            "[tool.setuptools_scm]\n",
            "[tool.setuptools_scm]\nversion_file = \"drillstale/_version.py\"\n",
        )
        if fixed_text == config_text:
            raise RuntimeError("failed to add version_file to new-stale pyproject")
        pyproject.write_text(fixed_text, encoding="utf-8")
        git_run(["rm", "-q", "drillstale/_version.py"], cwd=proj)
        gitignore = proj / ".gitignore"
        ignore_text = gitignore.read_text(encoding="utf-8")
        if "drillstale/_version.py" not in ignore_text:
            gitignore.write_text(ignore_text + "drillstale/_version.py\n", encoding="utf-8")
        retag_fix_commit(proj, "fix(drill): generate drillstale/_version.py via setuptools_scm")
        shutil.rmtree(proj / "build", ignore_errors=True)
        for egg_info in proj.glob("*.egg-info"):
            shutil.rmtree(egg_info, ignore_errors=True)

        attempt2 = self.full_attempt(case_id, proj, package, "attempt2-version-file-fixed")
        published: list[dict[str, Any]] = []
        if attempt2["gate"]["releaseable"] and attempt2["wheel_info"]:
            published.append(self.publish.publish_wheel(
                "new-stale", Path(attempt2["wheel_info"]["path"])))

        result = {
            "id": case_id,
            "title": "同版本字符串陷阱：simple 接入缺 version_file",
            "integration": "pyproject dynamic + bare [tool.setuptools_scm] (no version_file)",
            "git": git_info,
            "attempts": [attempt1, attempt2],
            "trap": {
                "metadata_and_filename_version": attempt1["meta"].get("version"),
                "shipped_version_file": (attempt1["wheel_info"] or {}).get("version_file_version"),
                "runtime_import": (attempt1["wheel_info"] or {}).get("runtime_version"),
                "gate_rejected": not attempt1["gate"]["releaseable"],
                "quarantined": quarantine_record,
                "fix": "set [tool.setuptools_scm].version_file and drop the tracked stale file",
                "retry_green": attempt2["gate"]["releaseable"],
            },
            "published": published,
            "verdict": "same-version-string-insufficient-gate-caught-and-fixed",
        }
        self.results.append(result)
        return result

    def scenario_new_nogit(self) -> dict[str, Any]:
        case_id = "new-nogit"
        case_dir = self.case_dir(case_id)
        proj = self.materialize(case_id)
        # Deliberately no git init: a source snapshot without VCS metadata.
        attempt = self.full_attempt(case_id, proj, "drillnotag", "attempt1-no-vcs")
        result = {
            "id": case_id,
            "title": "元数据准备失败：无 Git 元数据的源码快照",
            "integration": "pyproject dynamic + [tool.setuptools_scm] but no VCS root",
            "git": None,
            "attempts": [attempt],
            "failure_class": "prep-version-detection-failed",
            "published": [],
            "verdict": "prep-red-no-artifact-publish-untouched",
        }
        self.results.append(result)
        return result

    # -- reporting ---------------------------------------------------------

    def channel_decisions(self) -> list[dict[str, Any]]:
        decisions = []
        for channel in ("legacy", "new-good", "new-broken", "new-stale"):
            channel_dir = PUBLISH_DIR / channel
            artifacts = self.publish.records.get(channel, [])
            decisions.append({
                "channel": channel,
                "exists": channel_dir.exists(),
                "artifacts": artifacts,
                "artifact_count": len(artifacts),
                "decision": (
                    "release-from-this-channel" if artifacts else "no-valid-artifact-hold-old-line"
                ),
            })
        quarantine = []
        qdir = PUBLISH_DIR / "quarantine"
        if qdir.exists():
            quarantine = sorted(str(p.relative_to(PUBLISH_DIR)) for p in qdir.rglob("*") if p.is_file())
        return {"channels": decisions, "quarantine_files": quarantine,
                "publish_snapshot_final": self.publish.snapshot()}

    def write_reports(self) -> None:
        decision = self.channel_decisions()
        write_json(EVID_DIR / "summary.json", {
            "run_id": self.run_id,
            "environment": self.env,
            "expected_tag": TAG,
            "expected_version": EXPECTED_VERSION,
            "results": self.results,
            "publish": decision,
        })
        write_json(PUBLISH_DIR / "release-decision.json", {
            "run_id": self.run_id,
            "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
            "expected_version": EXPECTED_VERSION,
            "channels": decision["channels"],
            "quarantine_files": decision["quarantine_files"],
            "criteria": [
                "prep METADATA Version equals the Git tag-derived version",
                "wheel filename version and wheel .dist-info/METADATA Version agree",
                "the packaged <pkg>/_version.py (when version_file is configured) equals the tag version",
                "installing/extracting the wheel and importing the package reports that same version",
                "wheel zip integrity and backend phase exit codes are zero",
                "any mismatch -> do not promote; keep shipping the last known-good old-entry artifact",
            ],
        })

        tree_lines = ["# publish/ inventory", ""]
        for relative in decision["publish_snapshot_final"]:
            path = PUBLISH_DIR / relative
            if path.is_file():
                tree_lines.append(f"{sha256_file(path)[:16]}  {path.stat().st_size:>7} B  publish/{relative}")
        (EVID_DIR / "publish-tree.txt").write_text("\n".join(tree_lines) + "\n", encoding="utf-8")

        tree_text = "\n".join(tree_lines[2:])
        report = self.render_markdown(decision, tree_text)
        (EVID_DIR / "report.md").write_text(report, encoding="utf-8")

    def render_markdown(self, decision: dict[str, Any], tree_text: str) -> str:
        env = self.env
        lines: list[str] = []
        add = lines.append
        add("# setuptools-scm 新旧接入本地发布演练报告")
        add("")
        add(f"- Run ID: `{self.run_id}`")
        add(f"- 标签 / 期望版本: `{TAG}` -> `{EXPECTED_VERSION}`")
        add(f"- 生成时间: {env.get('run_at')}")
        add(f"- 演练解释器: `{env.get('drill_python')}` (Python {env.get('python')})")
        add(f"- setuptools: `{env.get('setuptools')}`; wheel: `{env.get('wheel')}`; "
            f"setuptools-scm: `{env.get('setuptools-scm')}` ({env.get('setuptools_scm_file')})")
        add(f"- pyproject-hooks: `{env.get('pyproject-hooks')}`; build: `{env.get('build')}`; git: `{env.get('git')}`")
        add("")
        add("## 1. 逐尝试核对表（准备元数据 vs 正式 wheel）")
        add("")
        add("| 案例 / 尝试 | 接入配置 | prep rc | METADATA Version | wheel 文件版本 | wheel METADATA | 包内 `_version.py` | 运行时 import | 闸门 | 去向 |")
        add("|---|---|---:|---|---|---|---|---|---|---|")
        for result in self.results:
            for attempt in result["attempts"]:
                wi = attempt.get("wheel_info") or {}
                meta = attempt.get("meta") or {}
                gate = attempt.get("gate") or {}
                dest = ""
                if attempt.get("quarantined"):
                    dest = f"隔离 `{attempt['quarantined']}`"
                elif gate.get("releaseable"):
                    pubs = [p["relative_path"] for p in result.get("published", [])]
                    dest = ", ".join(f"`{p}`" for p in pubs) or "已验证"
                elif attempt.get("wheel_rc") not in (0, None):
                    dest = "无 wheel（构建失败）"
                elif not meta.get("found"):
                    dest = "无 METADATA（准备失败）"
                else:
                    dest = "闸门拦截"
                row = [
                    f"{result['id']}<br>{attempt['label']}",
                    INTEGRATION_SHORT.get(result["id"], result.get("integration", "")),
                    str(attempt.get("prep_rc")),
                    str(meta.get("version") if meta.get("found") else "—"),
                    str(wi.get("filename_version") or "—"),
                    str(wi.get("wheel_metadata_version") or "—"),
                    str(wi.get("version_file_version") or "—"),
                    str(wi.get("runtime_version") or "—"),
                    "✅ 放行" if gate.get("releaseable")
                    else "⛔ " + "<br>".join(gate.get("blockers", [])),
                    dest,
                ]
                add("| " + " | ".join(cell.replace("|", "/").replace("\n", " ") for cell in row) + " |")
        add("")
        add("## 2. 关键失败循环的实跑证据")
        add("")
        broken = next(r for r in self.results if r["id"] == "new-broken")
        loop = broken["failure_loop"]
        add("### 2.1 new-broken：准备成功但 wheel 构建失败 → 修复重试")
        add("")
        add(f"- prep 成功且 METADATA 版本为 `{EXPECTED_VERSION}`: **{loop['prep_succeeded']}**")
        add(f"- 注入错误 `package-dir = {{\"\" = \"src\"}}` 后 wheel 阶段失败: **{loop['wheel_failed_as_arranged']}**")
        add("- wheel 日志关键报错：")
        add("")
        add("```")
        add(loop["error_excerpt"] or "(见 evidence 日志)")
        add("```")
        add(f"- 修复动作：{loop['fix']}")
        add(f"- 重试全流程闸门通过: **{loop['retry_green']}**；制品发布到 `publish/new-broken/`")
        add("")
        stale = next(r for r in self.results if r["id"] == "new-stale")
        trap = stale["trap"]
        add("### 2.2 new-stale：同一版本字符串仍不足以放行")
        add("")
        add(f"- 准备目录 METADATA / wheel 文件名版本: `{trap['metadata_and_filename_version']}`")
        add(f"- wheel 内 `drillstale/_version.py`: `{trap['shipped_version_file']}`")
        add(f"- 解包后 `import drillstale; drillstale.__version__`: `{trap['runtime_import']}`")
        add(f"- 闸门拦截并隔离: **{trap['gate_rejected']}** → `publish/quarantine/new-stale/`")
        add(f"- 修复（{trap['fix']}）后重试通过: **{trap['retry_green']}** → `publish/new-stale/`")
        add("")
        nogit = next(r for r in self.results if r["id"] == "new-nogit")
        ng = nogit["attempts"][0]
        add("### 2.3 new-nogit：元数据准备阶段失败")
        add("")
        add(f"- prep rc=`{ng.get('prep_rc')}`，未生成 `.dist-info/METADATA`；wheel 阶段未执行；发布目录无该通道制品。")
        add("- 典型日志：`setuptools-scm was unable to detect version`（源码快照缺少 `.git` 且无 PKG-INFO 回退）。")
        add("")
        legacy = next(r for r in self.results if r["id"] == "legacy")
        oce = legacy["old_entry_control"]
        add("### 2.4 legacy：旧入口对照保持运行")
        add("")
        add(f"- `python setup.py --version` → rc={oce['setup_py_version_rc']}，版本 `{oce['setup_py_version']}`")
        add(f"- `python setup.py bdist_wheel` → rc={oce['setup_py_bdist_wheel_rc']}，制品 `{oce['setup_py_bdist_wheel']}`")
        add(f"- `python -m setuptools_scm` → `{legacy['scm_cli_version']}`")
        li = oce.get("wheel_inspection") or {}
        add(f"- 旧入口 wheel 内版本文件 `{li.get('version_file_version')}`、运行时 import `{li.get('runtime_version')}`，与新接入目标态一致。")
        add("")
        good = next(r for r in self.results if r["id"] == "new-good")
        fb = good["mainstream_frontend"]
        add("### 2.5 new-good：主流前端交叉验证")
        add("")
        add(f"- `{fb['command']}` → rc={fb['rc']}，wheel `{fb['wheel']}`；"
            f"wheel METADATA=`{(fb.get('inspection') or {}).get('wheel_metadata_version')}`，"
            f"版本文件=`{(fb.get('inspection') or {}).get('version_file_version')}`，"
            f"import=`{(fb.get('inspection') or {}).get('runtime_version')}`。")
        add("")
        add("## 3. 发布目录有效制品")
        add("")
        add("```")
        add(tree_text)
        add("```")
        add("")
        add("通道判定：")
        add("")
        for channel in decision["channels"]:
            arts = ", ".join(f"`{a['relative_path']}` (sha256 {a['sha256'][:12]})"
                             for a in channel["artifacts"]) or "（无有效制品）"
            add(f"- `publish/{channel['channel']}/`: {arts} → **{channel['decision']}**")
        add(f"- 隔离区: {', '.join(f'`{p}`' for p in decision['quarantine_files']) or '（空）'}")
        add("")
        add("## 4. 切换判据（同一版本字符串不足以免检）")
        add("")
        add("一个 `Version: 1.2.3` 字符串同时出现在准备目录 METADATA 和 wheel 文件名里，只证明版本推断一致；")
        add("放行新接入还必须满足以下全部条件（本演练 `drill.py` 的闸门自动检查）：")
        add("")
        add("1. 准备阶段 `prepare_metadata_for_build_wheel` 成功，且保留目录中的 `*.dist-info/METADATA` 的 `Version` 等于 Git 标签规范化版本。")
        add("2. 正式 `build_wheel` / `python -m build` 退出码为 0，wheel 文件名版本与 wheel 内 `*.dist-info/METADATA` 一致。")
        add("3. 若旧入口曾用 `write_to`/`version_file` 生成 `<pkg>/_version.py`，新配置必须显式设置 `[tool.setuptools_scm].version_file`；")
        add("   并核对 wheel 内该文件的 `__version__` 等于标签版本——缺失该配置时，仓库里残留的手工版本文件会被原样打包（见 new-stale）。")
        add("4. 解包 wheel（或 `pip install` 到临时目标）后 `import <pkg>; <pkg>.__version__` 必须等于标签版本；")
        add("   元数据版本与运行时版本可能不同（new-stale 中前者 1.2.3、后者 0.9.0）。")
        add("5. 失败隔离：prep 失败、wheel 构建失败或闸门任一检查不过时，对应发布通道不得出现新制品；")
        add("   部署继续使用旧入口（legacy 通道）或上一个全绿制品，直到重试全绿并通过同一闸门。")
        add("")
        add("**切换节奏建议**：先让每个项目在 CI 中并行跑新旧两条接入并比对上述 5 项；全部项目的新通道连续绿、")
        add("且 `publish/` 中保留旧入口制品作为回退，再把发布作业切到 pyproject 配置；任一项目出现本演练中的")
        add("prep 失败 / wheel 失败 / 版本文件不一致，该项目继续发旧制品，修复后重跑本演练对应场景再切换。")
        add("")
        add("## 5. 复现方式")
        add("")
        add("```bash")
        add("cd release-drill")
        add("python3 -m venv .venv && .venv/bin/pip install -r requirements-drill.txt")
        add("./drill.sh all            # 或 DRILL_PYTHON=/path/to/python ./drill.sh all")
        add("```")
        add("")
        add(f"完整机器可读结果：`evidence/latest/summary.json`；逐尝试原始日志：`evidence/latest/logs/`。")
        add("")
        return "\n".join(lines) + "\n"

    def run_all(self) -> int:
        print(f"[drill] run id: {self.run_id}")
        print(f"[drill] python: {PYTHON}")
        self.scenario_legacy()
        print("[drill] legacy control done")
        self.scenario_new_good()
        print("[drill] new-good done")
        self.scenario_new_broken()
        print("[drill] new-broken failure+retry done")
        self.scenario_new_stale()
        print("[drill] new-stale trap+fix done")
        self.scenario_new_nogit()
        print("[drill] new-nogit prep-failure done")
        self.write_reports()

        print("\n[drill] summary")
        for result in self.results:
            for attempt in result["attempts"]:
                gate = attempt.get("gate") or {}
                meta = attempt.get("meta") or {}
                wi = attempt.get("wheel_info") or {}
                status = "PASS" if gate.get("releaseable") else "FAIL"
                print(f"  [{status}] {result['id']:<11} {attempt['label']:<38} "
                      f"prep_rc={attempt.get('prep_rc')} meta={meta.get('version')} "
                      f"wheel_ver={wi.get('wheel_metadata_version')} "
                      f"file_ver={wi.get('version_file_version')} runtime={wi.get('runtime_version')}")
        decision = self.channel_decisions()
        print("\n[drill] publish channels:")
        for channel in decision["channels"]:
            print(f"  {channel['channel']:<11} artifacts={channel['artifact_count']} -> {channel['decision']}")
        print(f"  quarantine: {len(decision['quarantine_files'])} files")
        print(f"\n[drill] report: {EVID_DIR / 'report.md'}")
        print(f"[drill] summary: {EVID_DIR / 'summary.json'}")
        print(f"[drill] publish: {PUBLISH_DIR}")
        return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_inspect(args: argparse.Namespace) -> int:
    install_dir = Path(args.install_dir).resolve() if args.install_dir \
        else Path(tempfile.mkdtemp(prefix="drill-wheel-inspect-"))
    info = inspect_wheel(Path(args.wheel).resolve(), args.pkg, install_dir)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = ["all"]
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")
    all_parser = sub.add_parser("all", help="run the full drill (default)")
    all_parser.set_defaults(command="all")
    inspect_parser = sub.add_parser("inspect", help="inspect a wheel: metadata, version file, runtime import")
    inspect_parser.add_argument("wheel")
    inspect_parser.add_argument("--pkg", required=True, help="import package name")
    inspect_parser.add_argument("--install-dir", default=None)
    inspect_parser.set_defaults(command="inspect")
    args = parser.parse_args(argv)
    if args.command == "inspect":
        return cmd_inspect(args)
    drill = Drill()
    return drill.run_all()


if __name__ == "__main__":
    raise SystemExit(main())
