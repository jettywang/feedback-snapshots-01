#!/usr/bin/env python3
"""Headline-claim verifier for the setuptools-scm two-subpackage chain audit.

Re-runs only read-only checks against the evidence bundle produced by
setup_fixture.sh + the probe/build/redo steps. Exit code != 0 if any claim fails.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

EVID = Path(__file__).resolve().parents[1]
REPO = EVID / "repo"
RES = EVID / "results"
LOG = EVID / "logs"

checks: list[tuple[str, bool, str]] = []

def check(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, bool(ok), detail))

def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd or REPO, check=True, capture_output=True, text=True
    ).stdout

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def git_blob_sha(path: str) -> str:
    return sha256_bytes(subprocess.run(
        ["git", "show", f"HEAD:{path}"], cwd=REPO, check=True, capture_output=True
    ).stdout)

def tar_files(path: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(path, "r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile():
                out[m.name] = tf.extractfile(m).read()
    return out

def read_json(p: Path):
    return json.loads(p.read_text())

# ---- C1: git topology -------------------------------------------------------
head = git("rev-parse", "HEAD").strip()
tag_commit = git("rev-parse", "v1.0.0^{commit}").strip()
check("C1 HEAD is the shared v1.0.0 commit", head == tag_commit and head.startswith("fd30360"),
      f"HEAD={head} tag={tag_commit}")
for pkg in ("", "alpha", "beta"):
    cwd = REPO / pkg if pkg else REPO
    top = git("rev-parse", "--show-toplevel", cwd=cwd).strip()
    desc = git("describe", "--dirty", "--tags", "--long", "--abbrev=40", "--match", "*[0-9]*", cwd=cwd).strip()
    check(f"C2 git root/describe from {pkg or 'repo-root'}",
          Path(top).resolve() == REPO.resolve() and desc == f"v1.0.0-0-g{head}",
          f"top={top} desc={desc}")

ls_all = set(git("ls-files").split())
_archive_bytes = subprocess.run(
    ["git", "archive", "--format=tar", "HEAD"], cwd=REPO, check=True, capture_output=True
).stdout
with tarfile.open(fileobj=io.BytesIO(_archive_bytes), mode="r:") as _archive_tf:
    archive = {m.name.rstrip("/") + ("/" if m.isdir() else "") for m in _archive_tf.getmembers()}
ctrl = "alpha/alpha_local_note.txt"
attr = git("check-attr", "export-ignore", "--", ctrl).strip()
check("C3 control file is tracked", ctrl in ls_all, ctrl)
check("C4 control carries export-ignore=set", attr.endswith("export-ignore: set"), attr)
check("C5 git archive omits export-ignore control", ctrl not in archive,
      f"archive members={len(archive)}")
check("C6 ls-files and archive differ only by control + dir entries",
      ctrl in ls_all and ctrl not in archive)

# ---- C7: version derivation outputs ---------------------------------------
cli_versions = {
    "root": (LOG / "cli-version-root.out").read_text().strip(),
    "alpha": (LOG / "cli-version-alpha.out").read_text().strip(),
    "beta": (LOG / "cli-version-beta.out").read_text().strip(),
    "redo-alpha": (LOG / "cli-redo-alpha.out").read_text().strip(),
    "redo-beta": (LOG / "cli-redo-beta.out").read_text().strip(),
    "console-alpha": (LOG / "cli-console-alpha.out").read_text().strip(),
}
for name, ver in cli_versions.items():
    check(f"C7 CLI version {name} == 1.0.0", ver == "1.0.0", f"got {ver!r}")

for pkg in ("alpha", "beta"):
    probe = read_json(RES / f"probe-{pkg}.json")
    sv = probe["hook_scm_version"]
    check(f"C8 hook version pipeline {pkg}", sv["formatted"] == "1.0.0" and
          sv["tag"] == "1.0.0" and sv["distance"] == 0 and
          sv["node"] == f"g{head}" and sv["dirty"] is False,
          json.dumps(sv, ensure_ascii=False))
    check(f"C9 hook resolves shared Git root for {pkg}",
          probe["hook_config"]["scm_probe_root"] == str(REPO.resolve()) and
          probe["hook_workdir"]["class"].endswith("GitWorkdir") and
          probe["hook_workdir"]["project_root"] == str((REPO / pkg).resolve()),
          probe["hook_config"]["scm_probe_root"])
    expected = {
        "README.md", "pyproject.toml", "setup.py",
        f"src/{pkg}_chain/__init__.py", f"src/{pkg}_chain/common.py",
        f"src/{pkg}_chain/data/{pkg}_data.txt",
        f"src/{pkg}_chain/data/{pkg}_blob.bin",
    }
    finder = set(probe["entry_finder_path_empty"])
    check(f"C10 registered EP finder scope {pkg}", finder == expected and ctrl not in finder,
          f"finder={sorted(finder)}")
    wr = set(probe["walk_revctrl"])
    check(f"C11 walk_revctrl matches EP finder {pkg}", wr == finder)
    repo_view = set(Path(p).name and "/".join(Path(p).parts[-3:]) for p in
                    probe["backend_git_find_files_repo_root"])
    repo_files = set(probe["backend_git_find_files_repo_root"])
    check(f"C12 repo-root finder sees BOTH packages and drops control",
          any(p.endswith("alpha/src/alpha_chain/common.py") for p in repo_files) and
          any(p.endswith("beta/src/beta_chain/common.py") for p in repo_files) and
          not any(p.endswith(ctrl) for p in repo_files) and len(repo_files) == 17,
          f"count={len(repo_files)}")

# ---- C13: original tar byte evidence ---------------------------------------
markers = {
    "alpha": {"own": b"ALPHA_COMMON_PAYLOAD_BYTES_0001",
              "other": b"BETA_COMMON_PAYLOAD_BYTES_0002",
              "control": b"ALPHA_EXPORT_IGNORE_CONTROL_0001"},
    "beta": {"own": b"BETA_COMMON_PAYLOAD_BYTES_0002",
             "other": b"ALPHA_COMMON_PAYLOAD_BYTES_0001",
             "control": b"ALPHA_EXPORT_IGNORE_CONTROL_0001"},
}
tar_data: dict[str, dict[str, bytes]] = {}
for pkg, distname, projname in (
    ("alpha", "alpha_chain_demo", "alpha-chain-demo"),
    ("beta", "beta_chain_demo", "beta-chain-demo"),
):
    tar_path = EVID / "dist" / pkg / f"{distname}-1.0.0.tar.gz"
    files = tar_files(tar_path)
    tar_data[pkg] = files
    prefix = f"{distname}-1.0.0/"
    common_member = prefix + f"src/{pkg}_chain/common.py"
    check(f"C13 {pkg} tar common.py bytes == Git HEAD blob",
          sha256_bytes(files[common_member]) == git_blob_sha(f"{pkg}/src/{pkg}_chain/common.py"),
          sha256_bytes(files[common_member]))
    blob_member = prefix + f"src/{pkg}_chain/data/{pkg}_blob.bin"
    check(f"C14 {pkg} tar blob bytes == Git HEAD blob",
          sha256_bytes(files[blob_member]) == git_blob_sha(f"{pkg}/src/{pkg}_chain/data/{pkg}_blob.bin"))
    all_bytes = b"\n".join(files.values())
    check(f"C15 {pkg} tar contains own marker, not other package or control",
          markers[pkg]["own"] in all_bytes and
          markers[pkg]["other"] not in all_bytes and
          markers[pkg]["control"] not in all_bytes and
          b"ROOT_SHARED_NOTES_MARKER" not in all_bytes and
          b"UNTRACKED_SCRATCH_MARKER" not in all_bytes)
    pkginfo = files[prefix + "PKG-INFO"].decode()
    check(f"C16 {pkg} PKG-INFO Name/Version",
          f"Name: {projname}\n" in pkginfo and "Version: 1.0.0\n" in pkginfo,
          pkginfo.splitlines()[1] + " | " + pkginfo.splitlines()[2])
    sv = json.loads(files[prefix + f"src/{distname}.egg-info/scm_version.json"])
    check(f"C17 {pkg} archived scm_version.json",
          sv["tag"] == "1.0.0" and sv["node"] == f"g{head}" and sv["dirty"] is False,
          json.dumps(sv))
    fl = json.loads(files[prefix + f"src/{distname}.egg-info/scm_file_list.json"])["files"]
    expected_file_list = {
        "README.md", "pyproject.toml", "setup.py",
        f"src/{pkg}_chain/__init__.py", f"src/{pkg}_chain/common.py",
        f"src/{pkg}_chain/data/{pkg}_data.txt", f"src/{pkg}_chain/data/{pkg}_blob.bin",
    }
    check(f"C18 {pkg} archived scm_file_list matches finder set",
          set(fl) == expected_file_list, json.dumps(fl))

# the two same-named common.py members must be different bytes
ac = tar_data["alpha"]["alpha_chain_demo-1.0.0/src/alpha_chain/common.py"]
bc = tar_data["beta"]["beta_chain_demo-1.0.0/src/beta_chain/common.py"]
check("C19 same basename common.py has distinct archived bytes",
      sha256_bytes(ac) != sha256_bytes(bc),
      f"alpha={sha256_bytes(ac)[:16]} beta={sha256_bytes(bc)[:16]}")
# shared scm_version.json byte-identical across the two tars
asv = tar_data["alpha"]["alpha_chain_demo-1.0.0/src/alpha_chain_demo.egg-info/scm_version.json"]
bsv = tar_data["beta"]["beta_chain_demo-1.0.0/src/beta_chain_demo.egg-info/scm_version.json"]
check("C20 shared version record byte-identical in both archives", asv == bsv)

# ---- C21: redo from unpacked sdist -----------------------------------------
for pkg, distname in (("alpha", "alpha_chain_demo"), ("beta", "beta_chain_demo")):
    orig = tar_data[pkg]
    redo = tar_files(EVID / "rebuild-dist" / pkg / f"{distname}-1.0.0.tar.gz")
    check(f"C21 {pkg} redo tar member set identical", set(redo) == set(orig),
          f"only_orig={set(orig)-set(redo)} only_redo={set(redo)-set(orig)}")
    diffs = [n for n in orig if n in redo and sha256_bytes(orig[n]) != sha256_bytes(redo[n])]
    check(f"C22 {pkg} redo reproduces all bytes except regenerated SOURCES.txt",
          all(n.endswith("egg-info/SOURCES.txt") for n in diffs) and len(diffs) == 1,
          f"differing={[Path(n).name for n in diffs]}")
    redo_probe = read_json(RES / f"probe-redo-{pkg}.json")
    hw = redo_probe["hook_workdir"]
    check(f"C23 {pkg} unpacked redo uses archive PKG-INFO fallback (no git)",
          hw["class"].endswith("PkgInfoWorkdir") and
          redo_probe["hook_scm_version"]["formatted"] == "1.0.0" and
          redo_probe["get_version_default_root_dot"] == "1.0.0",
          hw["class"])
    redo_bytes = b"\n".join(redo.values())
    check(f"C24 {pkg} redo tar keeps marker isolation",
          markers[pkg]["own"] in redo_bytes and markers[pkg]["other"] not in redo_bytes and
          markers[pkg]["control"] not in redo_bytes)
    unpack_root = EVID / "unpack" / pkg / f"{distname}-1.0.0"
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=unpack_root,
                       capture_output=True, text=True)
    check(f"C25 {pkg} unpacked sdist root is outside any Git worktree",
          r.returncode != 0 and "not a git repository" in r.stderr, r.stderr.strip().splitlines()[0] if r.stderr else "")

# ---- report ---------------------------------------------------------------
passed = sum(1 for _, ok, _ in checks if ok)
failed = [(n, d) for n, ok, d in checks if not ok]
lines = [f"CLAIM VERIFICATION: {passed}/{len(checks)} passed", ""]
for name, ok, detail in checks:
    lines.append(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail and not ok else ""))
out = "\n".join(lines) + "\n"
(RES / "07-claim-verification.txt").write_text(out)
print(out)
raise SystemExit(1 if failed else 0)
