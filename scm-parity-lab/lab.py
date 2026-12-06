#!/usr/bin/env python3
"""scm-parity lab — reproducible two-checkout setuptools-scm measurement.

Builds a tiny tagged demo project, clones it twice (machine-sign /
machine-dev), walks each checkout through:

    clean -> dirty (tracked edit) -> restored clean -> time-only controls
    -> different-content-same-version control

and for every cell runs BOTH configuration resolutions:

    default        : committed [tool.setuptools_scm] (tool default local scheme)
    no-local       : local_scheme = "no-local-version" (via the tool's
                     SETUPTOOLS_SCM_OVERRIDES TOML override, the same
                     Configuration field the pyproject key sets)

For each cell it records:
  * raw git SCM snapshot (HEAD, describe, porcelain, diff hashes)
  * the ScmVersion state and formatted version from the library pipeline
    (probe_scm.py)
  * the real wheel METADATA Version produced by the setuptools hook
  * wheel / packaged core.py hashes for content cross-checks

Outputs (under scm-parity-lab/results/):
  matrix.json   - every row + comparison verdicts
  matrix.md     - rendered tables
  cells/        - probe JSON, METADATA text, build logs per cell
  wheels/       - copies of the produced wheels

The git repositories and build trees live under $TMPDIR/scm-parity-lab/runs
(override with LAB_RUN_ROOT) so the lab never nests a git repo inside the
task workspace's own repository.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
WORKSPACE = LAB_DIR.parent
RUN_ROOT = Path(
    os.environ.get(
        "LAB_RUN_ROOT",
        Path(os.environ.get("TMPDIR", "/tmp")) / "scm-parity-lab" / "runs",
    )
).resolve()
SEED = RUN_ROOT / "seed-app"
SIGN = RUN_ROOT / "machine-sign"
DEV = RUN_ROOT / "machine-dev"
EMPTY_TEMPLATE = RUN_ROOT / "empty-git-template"
WHEEL_STAGE = RUN_ROOT / "wheels"
RESULTS = LAB_DIR / "results"
CELLS = RESULTS / "cells"
WHEEL_ARCHIVE = RESULTS / "wheels"

PYTHON = os.environ.get("LAB_PYTHON", str(WORKSPACE / ".venv" / "bin" / "python"))

GIT_ENV_EXTRA = {
    "GIT_AUTHOR_NAME": "SCM Parity Lab",
    "GIT_AUTHOR_EMAIL": "lab@example.com",
    "GIT_COMMITTER_NAME": "SCM Parity Lab",
    "GIT_COMMITTER_EMAIL": "lab@example.com",
}

NO_LOCAL_TOML = '{local_scheme = "no-local-version"}'

# Fixed build times used by the matrix (UTC). Main matrix pins one epoch so
# every dirty date segment is deterministic; the time control varies it.
def _epoch(year: int, month: int, day: int, hour: int = 12) -> int:
    return int(datetime(year, month, day, hour, tzinfo=timezone.utc).timestamp())


EPOCH_MAIN = _epoch(2026, 12, 7, 12)   # 2026-12-07T12:00:00Z
EPOCH_OLD = _epoch(2025, 1, 1, 0)      # 2025-01-01T00:00:00Z
EPOCH_MAIN_DATE = datetime.fromtimestamp(EPOCH_MAIN, timezone.utc).strftime("%Y%m%d")
EPOCH_OLD_DATE = datetime.fromtimestamp(EPOCH_OLD, timezone.utc).strftime("%Y%m%d")

PYPROJECT = """\
[build-system]
requires = ["setuptools>=64", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "demo-scm-parity"
description = "Two-checkout setuptools-scm parity experiment"
readme = "README.md"
requires-python = ">=3.9"
dynamic = ["version"]

[tool.setuptools]
package-dir = {"" = "src"}

[tool.setuptools.packages.find]
where = ["src"]

[tool.setuptools_scm]
# Default configuration: no local_scheme key -> tool default (node-and-date).
"""

README = """# demo-scm-parity

Tiny package for the setuptools-scm two-checkout parity experiment.
The release commit is tagged `v1.2.3`.
"""

INIT_PACKAGE = '"""Demo package for the setuptools-scm parity lab."""\n\n__all__ = ["hello"]\n\n\ndef hello() -> str:\n    return "hello from demo-scm-parity"\n'

CORE_CLEAN = '"""Core logic placeholder."""\n\n\ndef value() -> int:\n    return 42\n'

GITIGNORE = "*.egg-info/\nbuild/\ndist/\n__pycache__/\n*.pyc\n"

DIRTY_V1_MARKER = (
    '\n# lab-dirty-marker: uncommitted tracked edit (scenario dirty-v1)\n'
    'LAB_DIRTY_MARKER = "dirty-edit-v1"\n'
)
DIRTY_V2_MARKER = (
    '\n# lab-dirty-marker: a DIFFERENT uncommitted edit (content divergence)\n'
    'LAB_DIRTY_MARKER = "dirty-edit-v2-different-content"\n'
    'LAB_EXTRA_NOTE = "same commit, same day, different bytes"\n'
)


def log(msg: str) -> None:
    print(f"[lab] {msg}", flush=True)


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["SETUPTOOLS_SCM_WRITE_TO_SOURCE"] = "0"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=merged_env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def git(args: list[str], cwd: Path, env: dict[str, str] | None = None,
        check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_cmd(["git", *args], cwd=cwd, env=env or GIT_ENV_EXTRA, check=check)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str | None:
    return sha256_bytes(path.read_bytes()) if path.exists() else None


def write_seed() -> None:
    if RUN_ROOT.exists():
        shutil.rmtree(RUN_ROOT)
    CELLS.mkdir(parents=True, exist_ok=True)
    WHEEL_ARCHIVE.mkdir(parents=True, exist_ok=True)
    EMPTY_TEMPLATE.mkdir(parents=True, exist_ok=True)
    pkg = SEED / "src" / "demo_pkg"
    pkg.mkdir(parents=True)
    (SEED / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (SEED / "README.md").write_text(README, encoding="utf-8")
    (SEED / ".gitignore").write_text(GITIGNORE, encoding="utf-8")
    (pkg / "__init__.py").write_text(INIT_PACKAGE, encoding="utf-8")
    (pkg / "core.py").write_text(CORE_CLEAN, encoding="utf-8")

    git(["init", "-q", "-b", "main", "--template", str(EMPTY_TEMPLATE)], SEED)
    git(["add", "-A"], SEED)
    git(["commit", "-q", "-m", "Release demo-scm-parity 1.2.3"], SEED)
    git(["tag", "-a", "v1.2.3", "-m", "v1.2.3 release"], SEED)
    head = git(["rev-parse", "HEAD"], SEED).stdout.strip()
    log(f"seed ready at {SEED} HEAD={head[:12]} tag=v1.2.3")


def clone_machines() -> dict[str, Path]:
    machines = (
        ("machine-sign", SIGN, "签发机 / CI：保持标签提交干净"),
        ("machine-dev", DEV, "开发者机器：允许本地未提交改动"),
    )
    for name, dest, _desc in machines:
        run_cmd(["git", "clone", "-q", str(SEED), str(dest)], cwd=RUN_ROOT,
                env=GIT_ENV_EXTRA)
        log(f"cloned {name} -> {dest}")
    return {name: dest for name, dest, _desc in machines}


def reset_clean(co: Path) -> None:
    git(["reset", "-q", "--hard", "HEAD"], co)
    git(["clean", "-fdxq"], co)


def apply_dirty(co: Path, marker: str) -> None:
    core = co / "src" / "demo_pkg" / "core.py"
    core.write_text(CORE_CLEAN + marker, encoding="utf-8")


def git_snapshot(co: Path) -> dict[str, object]:
    head = git(["rev-parse", "HEAD"], co).stdout.strip()
    describe = git(["describe", "--tags", "--dirty"], co, check=False).stdout.strip()
    branch = git(["rev-parse", "--abbrev-ref", "HEAD"], co).stdout.strip()
    status_tracked = git(
        ["status", "--porcelain", "--untracked-files=no"], co
    ).stdout.strip()
    status_all = git(["status", "--porcelain"], co).stdout.strip()
    diff = git(["diff", "HEAD"], co).stdout
    numstat = git(["diff", "--numstat", "HEAD"], co).stdout.strip()
    changed = [
        line[3:] for line in status_tracked.splitlines() if line
    ]
    return {
        "head": head,
        "head_short": head[:10],
        "branch": branch,
        "describe": describe,
        "status_porcelain_tracked": status_tracked,
        "status_porcelain_all": status_all,
        "changed_tracked_files": changed,
        "diff_head_sha256": sha256_bytes(diff.encode()),
        "diff_numstat": numstat,
        "core_py_sha256": sha256_file(co / "src" / "demo_pkg" / "core.py"),
    }


def extract_wheel_metadata(wheel_path: Path) -> dict[str, object]:
    with zipfile.ZipFile(wheel_path) as zf:
        meta_name = next(
            n for n in zf.namelist() if n.endswith(".dist-info/METADATA")
        )
        metadata_text = zf.read(meta_name).decode("utf-8")
        core_member = "demo_pkg/core.py"
        core_hash = (
            sha256_bytes(zf.read(core_member))
            if core_member in zf.namelist()
            else None
        )
        infos = {info.filename: info for info in zf.infolist()}
        core_zip_dt = (
            "%04d-%02d-%02d %02d:%02d:%02d" % infos[core_member].date_time
            if core_member in infos
            else None
        )
        all_dates = sorted({
            "%04d-%02d-%02d" % info.date_time[:3] for info in zf.infolist()
        })
        py_members = sorted(n for n in zf.namelist() if n.endswith(".py"))
    name = version = None
    for line in metadata_text.splitlines():
        if line.startswith("Name:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("Version:"):
            version = line.split(":", 1)[1].strip()
    return {
        "metadata_name": meta_name,
        "package_name": name or "",
        "metadata_version": version or "",
        "metadata_text": metadata_text,
        "wheel_core_py_sha256": core_hash or "",
        "wheel_core_zip_datetime": core_zip_dt,
        "wheel_member_dates_utc": all_dates,
        "wheel_py_members": py_members,
    }


def run_cell(
    machine: str,
    state: str,
    config: str,  # "default" | "nolocal"
    epoch: int | None,
    co: Path,
    *,
    epoch_tag: str,
    note: str = "",
) -> dict[str, object]:
    cid = f"{machine}__{state}__{config}__{epoch_tag}"
    log(f"cell {cid}")
    env: dict[str, str] = {}
    if epoch is not None:
        env["SOURCE_DATE_EPOCH"] = str(epoch)
    override = config == "nolocal"
    if override:
        env["SETUPTOOLS_SCM_OVERRIDES"] = NO_LOCAL_TOML
        env["VCS_VERSIONING_OVERRIDES"] = NO_LOCAL_TOML

    snapshot = git_snapshot(co)

    probe_proc = run_cmd(
        [PYTHON, str(LAB_DIR / "probe_scm.py"), "--root", str(co), "--label", cid],
        cwd=co,
        env=env,
        check=False,
    )
    (CELLS / f"{cid}.probe.stdout.json").write_text(
        probe_proc.stdout, encoding="utf-8"
    )
    (CELLS / f"{cid}.probe.stderr.log").write_text(
        probe_proc.stderr, encoding="utf-8"
    )
    if probe_proc.returncode != 0:
        raise RuntimeError(
            f"probe failed for {cid}\nSTDERR:\n{probe_proc.stderr}"
        )
    probe = json.loads(probe_proc.stdout)

    wheel_dir = WHEEL_STAGE / cid
    if wheel_dir.exists():
        shutil.rmtree(wheel_dir)
    wheel_dir.mkdir(parents=True)
    build_proc = run_cmd(
        [PYTHON, str(LAB_DIR / "build_wheel.py"), str(co), str(wheel_dir)],
        cwd=co,
        env=env,
        check=False,
    )
    (CELLS / f"{cid}.build.log").write_text(
        (build_proc.stdout or "") + "\n--- STDERR ---\n" + (build_proc.stderr or ""),
        encoding="utf-8",
    )
    if build_proc.returncode != 0:
        raise RuntimeError(
            f"wheel build failed for {cid}\n{build_proc.stderr}"
        )
    wheel_names = sorted(p.name for p in wheel_dir.glob("*.whl"))
    if len(wheel_names) != 1:
        raise RuntimeError(f"expected one wheel for {cid}, got {wheel_names}")
    wheel_path = wheel_dir / wheel_names[0]
    meta = extract_wheel_metadata(wheel_path)
    (CELLS / f"{cid}.METADATA.txt").write_text(meta["metadata_text"], encoding="utf-8")
    archived_wheel = WHEEL_ARCHIVE / f"{cid}-{wheel_names[0]}"
    shutil.copy2(wheel_path, archived_wheel)

    # Canonical user-facing CLI cross-check (file config route for nolocal).
    cli_cmd = [PYTHON, "-m", "setuptools_scm", "-r", str(co)]
    if config == "nolocal":
        cli_cmd += ["-c", str(LAB_DIR / "configs" / "pyproject.no-local.toml")]
    cli_proc = run_cmd(cli_cmd, cwd=co, env=env, check=False)
    (CELLS / f"{cid}.cli.stdout.txt").write_text(cli_proc.stdout, encoding="utf-8")
    (CELLS / f"{cid}.cli.stderr.log").write_text(cli_proc.stderr, encoding="utf-8")
    cli_version = cli_proc.stdout.strip().splitlines()[-1].strip() if cli_proc.returncode == 0 else None

    row = {
        "cell_id": cid,
        "machine": machine,
        "state": state,
        "config": config,
        "epoch": epoch,
        "epoch_utc_date": (
            datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")
            if epoch is not None
            else None
        ),
        "note": note,
        "git_snapshot": snapshot,
        "probe": probe,
        "cli_version": cli_version,
        "cli_returncode": cli_proc.returncode,
        "wheel": {
            "file": archived_wheel.name,
            "sha256": sha256_file(archived_wheel),
            "metadata_version": meta["metadata_version"],
            "package_name": meta["package_name"],
            "metadata_member": meta["metadata_name"],
            "wheel_core_py_sha256": meta["wheel_core_py_sha256"],
            "wheel_core_zip_datetime": meta["wheel_core_zip_datetime"],
            "wheel_member_dates": meta["wheel_member_dates_utc"],
            "wheel_py_members": meta["wheel_py_members"],
        },
        "consistency": {
            "probe_equals_metadata": probe["version"] == meta["metadata_version"],
            "cli_equals_probe": cli_version == probe["version"],
        },
    }
    (CELLS / f"{cid}.row.json").write_text(
        json.dumps(row, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    log(
        f"  version={probe['version']} metadata={meta['metadata_version']} "
        f"dirty={probe['scm_state']['dirty']} exact={probe['scm_state']['exact_tag_checkout']}"
    )
    return row


def build_matrix() -> dict[str, object]:
    write_seed()
    machines = clone_machines()
    shared_head = git(["rev-parse", "HEAD"], SEED).stdout.strip()
    tag_describe = git(["describe", "--tags"], SEED).stdout.strip()
    log(f"shared commit across both checkouts: {shared_head} ({tag_describe})")

    rows: list[dict[str, object]] = []
    for machine, co in machines.items():
        # 1) clean at the tagged commit, fixed build time
        reset_clean(co)
        rows.append(run_cell(machine, "clean", "default", EPOCH_MAIN, co,
                             epoch_tag="main", note="pristine tagged checkout"))
        rows.append(run_cell(machine, "clean", "nolocal", EPOCH_MAIN, co,
                             epoch_tag="main", note="no local version segment"))

        # 2) uncommitted tracked modification (identical bytes on both machines)
        apply_dirty(co, DIRTY_V1_MARKER)
        rows.append(run_cell(machine, "dirty-v1", "default", EPOCH_MAIN, co,
                             epoch_tag="main", note="tracked edit marker v1"))
        rows.append(run_cell(machine, "dirty-v1", "nolocal", EPOCH_MAIN, co,
                             epoch_tag="main", note="tracked edit + no-local"))

        # 3) restored clean -> must reproduce the clean cells
        reset_clean(co)
        rows.append(run_cell(machine, "restored", "default", EPOCH_MAIN, co,
                             epoch_tag="main", note="edit reverted via reset/clean"))
        rows.append(run_cell(machine, "restored", "nolocal", EPOCH_MAIN, co,
                             epoch_tag="main", note="restored + no-local"))

        # 4a) time-only control on the SAME dirty content, old epoch
        apply_dirty(co, DIRTY_V1_MARKER)
        rows.append(run_cell(machine, "time-dirty-old", "default", EPOCH_OLD, co,
                             epoch_tag="old", note="same dirty tree, SOURCE_DATE_EPOCH=2025-01-01"))
        rows.append(run_cell(machine, "time-dirty-old", "nolocal", EPOCH_OLD, co,
                             epoch_tag="old", note="same dirty tree, old epoch, no-local"))
        # same dirty content + main epoch again (reproducibility of the time cell)
        rows.append(run_cell(machine, "time-dirty-main-again", "default", EPOCH_MAIN, co,
                             epoch_tag="main2", note="repeat of dirty-v1/default"))

        # 4b) time-only control on a CLEAN tagged tree
        reset_clean(co)
        rows.append(run_cell(machine, "time-clean-old", "default", EPOCH_OLD, co,
                             epoch_tag="old", note="clean tagged tree, old epoch"))
        rows.append(run_cell(machine, "time-clean-old", "nolocal", EPOCH_OLD, co,
                             epoch_tag="old", note="clean tagged tree, old epoch, no-local"))

        # 5) same version string, different input content (different dirty edit)
        apply_dirty(co, DIRTY_V2_MARKER)
        rows.append(run_cell(machine, "content-diff-v2", "default", EPOCH_MAIN, co,
                             epoch_tag="main", note="different dirty bytes, same commit+date"))
        rows.append(run_cell(machine, "content-diff-v2", "nolocal", EPOCH_MAIN, co,
                             epoch_tag="main", note="different dirty bytes + no-local"))

        # 6) untracked file only: setuptools-scm dirty detection uses
        #    `git status --porcelain --untracked-files=no`, so a brand-new
        #    untracked scratch file must NOT change the derived version.
        reset_clean(co)
        (co / "local_scratch_not_tracked.py").write_text(
            "# scratch file that is never git-added\nSCRATCH = True\n",
            encoding="utf-8",
        )
        rows.append(run_cell(machine, "untracked-only", "default", EPOCH_MAIN, co,
                             epoch_tag="main", note="one untracked file, no tracked edit"))

        # 7) An untracked module INSIDE the package tree: the SCM dirty probe
        #    ignores untracked files (version stays exactly 1.2.3), but the
        #    setuptools package build can still copy the file into the wheel.
        reset_clean(co)
        (co / "src" / "demo_pkg" / "local_extra.py").write_text(
            '"""Untracked module living inside the package tree."""\n\n'
            'LOCAL_EXTRA = "this-file-is-not-in-git"\n',
            encoding="utf-8",
        )
        rows.append(run_cell(machine, "untracked-pkg", "default", EPOCH_MAIN, co,
                             epoch_tag="main",
                             note="untracked module inside src/demo_pkg"))

        reset_clean(co)

    verdicts = compute_verdicts(rows)
    matrix = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool_python": PYTHON,
        "shared_commit": shared_head,
        "shared_tag": tag_describe,
        "epochs": {
            "main": {"epoch": EPOCH_MAIN, "utc_date": EPOCH_MAIN_DATE},
            "old": {"epoch": EPOCH_OLD, "utc_date": EPOCH_OLD_DATE},
        },
        "note": "Run with the workspace .venv editable setuptools-scm monorepo.",
        "rows": rows,
        "verdicts": verdicts,
    }
    (RESULTS / "matrix.json").write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    render_markdown(matrix)
    log("matrix written to results/matrix.json and results/matrix.md")
    return matrix


def find_row(rows: list[dict[str, object]], cid: str) -> dict[str, object]:
    for row in rows:
        if row["cell_id"] == cid:
            return row
    raise KeyError(cid)


def compute_verdicts(rows: list[dict[str, object]]) -> dict[str, object]:
    def v(cid: str) -> str:
        return str(find_row(rows, cid)["probe"]["version"])  # type: ignore[index]

    def meta_v(cid: str) -> str:
        return str(find_row(rows, cid)["wheel"]["metadata_version"])  # type: ignore[index]

    def snap(cid: str) -> dict[str, object]:
        return find_row(rows, cid)["git_snapshot"]  # type: ignore[return-value]

    checks: dict[str, object] = {}

    # All probe versions agree with wheel METADATA and CLI where available.
    checks["all_probe_equals_metadata"] = all(
        r["consistency"]["probe_equals_metadata"] for r in rows
    )
    checks["all_cli_equals_probe"] = all(
        r["consistency"]["cli_equals_probe"] for r in rows
        if r["cli_returncode"] == 0
    )

    # Cross-machine parity for every matched state/config/epoch.
    pairs = [
        ("clean", "default", "main"), ("clean", "nolocal", "main"),
        ("dirty-v1", "default", "main"), ("dirty-v1", "nolocal", "main"),
        ("restored", "default", "main"), ("restored", "nolocal", "main"),
        ("time-dirty-old", "default", "old"), ("time-dirty-old", "nolocal", "old"),
        ("time-clean-old", "default", "old"), ("time-clean-old", "nolocal", "old"),
        ("content-diff-v2", "default", "main"), ("content-diff-v2", "nolocal", "main"),
        ("time-dirty-main-again", "default", "main2"),
        ("untracked-only", "default", "main"),
        ("untracked-pkg", "default", "main"),
    ]
    parity = {}
    for state, config, tag in pairs:
        a = f"machine-sign__{state}__{config}__{tag}"
        b = f"machine-dev__{state}__{config}__{tag}"
        ra, rb = find_row(rows, a), find_row(rows, b)
        parity[f"{state}/{config}/{tag}"] = {
            "sign_version": ra["probe"]["version"],
            "dev_version": rb["probe"]["version"],
            "equal": ra["probe"]["version"] == rb["probe"]["version"],
            "same_head": snap(a)["head"] == snap(b)["head"],
        }
    checks["cross_machine_parity"] = parity
    checks["all_cross_machine_versions_equal"] = all(p["equal"] for p in parity.values())
    checks["both_checkouts_same_commit"] = all(
        snap(r["cell_id"])["head"] == snap("machine-sign__clean__default__main")["head"]
        for r in rows
    )

    # Restore reproduces clean.
    checks["restored_equals_clean_default"] = (
        v("machine-dev__restored__default__main") == v("machine-dev__clean__default__main")
    )
    checks["restored_equals_clean_nolocal"] = (
        v("machine-dev__restored__nolocal__main") == v("machine-dev__clean__nolocal__main")
    )

    # Time control on dirty tree: date segment follows SOURCE_DATE_EPOCH.
    dirty_main = v("machine-dev__dirty-v1__default__main")
    dirty_old = v("machine-dev__time-dirty-old__default__old")
    dirty_repeat = v("machine-dev__time-dirty-main-again__default__main2")
    checks["dirty_time_main_version"] = dirty_main
    checks["dirty_time_old_version"] = dirty_old
    checks["dirty_repeat_equal_main"] = dirty_main == dirty_repeat
    checks["dirty_epoch_changes_date_segment"] = (
        EPOCH_MAIN_DATE in dirty_main and EPOCH_OLD_DATE in dirty_old
        and dirty_main != dirty_old
    )
    checks["dirty_nolocal_epoch_invariant"] = (
        v("machine-dev__dirty-v1__nolocal__main")
        == v("machine-dev__time-dirty-old__nolocal__old")
    )

    # Clean tagged tree is insensitive to SOURCE_DATE_EPOCH.
    checks["clean_epoch_invariant_default"] = (
        v("machine-dev__clean__default__main")
        == v("machine-dev__time-clean-old__default__old")
        == "1.2.3"
    )
    checks["clean_epoch_invariant_nolocal"] = (
        v("machine-dev__clean__nolocal__main")
        == v("machine-dev__time-clean-old__nolocal__old")
        == "1.2.3"
    )

    # Same version string, different input bytes and different packaged content.
    cv1 = find_row(rows, "machine-dev__dirty-v1__default__main")
    cv2 = find_row(rows, "machine-dev__content-diff-v2__default__main")
    checks["content_v1_v2_same_version"] = (
        cv1["probe"]["version"] == cv2["probe"]["version"]
    )
    checks["content_v1_v2_different_diff_hash"] = (
        cv1["git_snapshot"]["diff_head_sha256"] != cv2["git_snapshot"]["diff_head_sha256"]
    )
    checks["content_v1_v2_different_core_hash"] = (
        cv1["git_snapshot"]["core_py_sha256"] != cv2["git_snapshot"]["core_py_sha256"]
    )
    checks["content_v1_v2_different_wheel_hash"] = (
        cv1["wheel"]["sha256"] != cv2["wheel"]["sha256"]
    )
    checks["content_v1_v2_same_metadata_version"] = (
        cv1["wheel"]["metadata_version"] == cv2["wheel"]["metadata_version"]
    )

    # Untracked-only tree: git status shows '??' but setuptools-scm's dirty
    # probe passes --untracked-files=no, so the release version stays exact.
    ut = find_row(rows, "machine-dev__untracked-only__default__main")
    checks["untracked_file_not_counted_dirty"] = {
        "probe_dirty": ut["probe"]["scm_state"]["dirty"],
        "probe_exact": ut["probe"]["scm_state"]["exact_tag_checkout"],
        "version": ut["probe"]["version"],
        "status_tracked_only": ut["git_snapshot"]["status_porcelain_tracked"],
        "status_all": ut["git_snapshot"]["status_porcelain_all"],
        "wheel_metadata": ut["wheel"]["metadata_version"],
    }

    # Untracked module INSIDE the package: SCM reports clean/exact (1.2.3)
    # while the wheel still carries the uncommitted module.
    up = find_row(rows, "machine-dev__untracked-pkg__default__main")
    checks["untracked_package_module_packed_while_scm_clean"] = {
        "probe_dirty": up["probe"]["scm_state"]["dirty"],
        "probe_exact": up["probe"]["scm_state"]["exact_tag_checkout"],
        "version": up["probe"]["version"],
        "status_all": up["git_snapshot"]["status_porcelain_all"],
        "wheel_contains_local_extra": (
            "demo_pkg/local_extra.py" in up["wheel"]["wheel_py_members"]
        ),
        "wheel_py_members": up["wheel"]["wheel_py_members"],
        "wheel_metadata_version": up["wheel"]["metadata_version"],
    }

    # Headline divergence: sign clean release vs dev dirty work.
    checks["headline_sign_clean_vs_dev_dirty"] = {
        "sign_clean_default": v("machine-sign__clean__default__main"),
        "dev_dirty_default": v("machine-dev__dirty-v1__default__main"),
        "different": v("machine-sign__clean__default__main")
        != v("machine-dev__dirty-v1__default__main"),
        "sign_clean_nolocal": v("machine-sign__clean__nolocal__main"),
        "dev_dirty_nolocal": v("machine-dev__dirty-v1__nolocal__main"),
    }
    return checks


def render_markdown(matrix: dict[str, object]) -> None:
    rows = matrix["rows"]  # type: ignore[assignment]
    lines: list[str] = []
    lines.append("# scm-parity lab — measured matrix\n")
    lines.append(
        f"- generated: `{matrix['generated_at_utc']}`\n"
        f"- shared commit: `{matrix['shared_commit']}`\n"
        f"- tag: `{matrix['shared_tag']}`\n"
        f"- python/tool: `{matrix['tool_python']}`\n"
    )
    lines.append(
        f"- epochs: main={matrix['epochs']['main']['epoch']} "
        f"({matrix['epochs']['main']['utc_date']} UTC), "
        f"old={matrix['epochs']['old']['epoch']} ({matrix['epochs']['old']['utc_date']} UTC)\n"
    )
    lines.append("\n## Per-cell results\n")
    header = (
        "| cell | machine | state | config | epoch date | dirty | exact | "
        "SCM version | METADATA Version | CLI | wheel sha256(12) |\n"
        "|---|---|---|---|---|---|---|---|---|---|---|\n"
    )
    lines.append(header)
    for r in rows:
        p = r["probe"]
        scm = p["scm_state"]
        wheel = r["wheel"]
        cli = r["cli_version"] or f"rc={r['cli_returncode']}"
        lines.append(
            f"| `{r['cell_id']}` | {r['machine']} | {r['state']} | {r['config']} | "
            f"{r['epoch_utc_date'] or '-'} | {scm['dirty']} | {scm['exact_tag_checkout']} | "
            f"`{p['version']}` | `{wheel['metadata_version']}` | `{cli}` | "
            f"`{str(wheel['sha256'])[:12]}` |\n"
        )
    lines.append("\n## SCM state detail (machine-dev)\n")
    lines.append(
        "| cell | tag | distance | node | branch | build time UTC | status tracked | diff sha(12) |\n"
        "|---|---|---|---|---|---|---|---|\n"
    )
    for r in rows:
        if r["machine"] != "machine-dev":
            continue
        p = r["probe"]
        scm = p["scm_state"]
        snap = r["git_snapshot"]
        status = (snap["status_porcelain_tracked"] or "clean").replace("|", "\\|").replace("\n", "<br>")
        lines.append(
            f"| `{r['cell_id']}` | `{scm['tag']}` | {scm['distance']} | "
            f"`{scm['node_output']}` | `{scm['branch']}` | `{scm['build_time_utc']}` | "
            f"{status} | `{str(snap['diff_head_sha256'])[:12]}` |\n"
        )
    lines.append("\n## Verdicts\n")
    for key, value in matrix["verdicts"].items():  # type: ignore[union-attr]
        lines.append(f"- **{key}**: `{json.dumps(value, ensure_ascii=False)}`\n")
    (RESULTS / "matrix.md").write_text("".join(lines), encoding="utf-8")


def main() -> int:
    if not Path(PYTHON).exists():
        log(f"LAB_PYTHON not found: {PYTHON}")
        return 2
    matrix = build_matrix()
    v = matrix["verdicts"]
    log("=== key verdicts ===")
    for key in (
        "all_probe_equals_metadata",
        "all_cli_equals_probe",
        "all_cross_machine_versions_equal",
        "both_checkouts_same_commit",
        "restored_equals_clean_default",
        "restored_equals_clean_nolocal",
        "dirty_repeat_equal_main",
        "dirty_epoch_changes_date_segment",
        "dirty_nolocal_epoch_invariant",
        "clean_epoch_invariant_default",
        "clean_epoch_invariant_nolocal",
        "content_v1_v2_same_version",
        "content_v1_v2_different_diff_hash",
        "content_v1_v2_different_wheel_hash",
        "untracked_file_not_counted_dirty",
        "untracked_package_module_packed_while_scm_clean",
    ):
        log(f"{key} = {v[key]}")
    log(f"headline = {json.dumps(v['headline_sign_clean_vs_dev_dirty'], ensure_ascii=False)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
