#!/usr/bin/env python3
"""
FB-20261202-WORK-58285 / task 58285 forensic scene builder.

Deterministically prepares the pair of time-distinct local materials used by
the offline pip-compile replay, plus the retained old lock and the saved
dependency cache.  Every candidate wheel is copied from the pip-tools seed
commit's own test fixtures (tests/test_data/minimal_wheels), which are tracked
in git at the workspace HEAD (seed sha recorded in every manifest).

Layer model
-----------
materials/local-then-2026-11-23/  : material pair member #1 (T0, lock time).
                                   The *recovered/saved* local candidate set
                                   (partial: the small-fake-a==0.2 branch is
                                   missing) + the saved depcache snapshot that
                                   also lacks the small-fake-a/0.2 branch.
materials/local-now-2026-12-02/  : material pair member #2 (T1, rerun time).
                                   Drifted index: the same surviving bytes for
                                   the shared wheels, a rebuilt/replaced
                                   small-fake-a-0.2 artifact (different
                                   sha256), and a new small-fake-b-0.3.
case/requirements.old.lock       : the expired lock, minted by a real
                                   pip-compile legacy run against the complete
                                   T0 candidate set staged under build/.
                                   This file is the retained old artifact.
case/requirements.in            : the original project input.
build/t0-full-index/             : construction-only complete T0 index
                                   (includes the original a-0.2 fixture used to
                                   mint the ghost pin's recorded hash).

This script only *builds* evidence; it never runs the replay matrix.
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

PKG = Path(__file__).resolve().parent.parent
WS = PKG.parent
FIX = WS / "tests" / "test_data" / "minimal_wheels"

T0_ID = "local-then-2026-11-23"
T1_ID = "local-now-2026-12-02"
T0_DIR = PKG / "materials" / T0_ID
T1_DIR = PKG / "materials" / T1_ID
CASE_DIR = PKG / "case"
BUILD_DIR = PKG / "build"
R0_DIR = PKG / "runs" / "R0-mint-t0"

ROOT_WHL = "small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl"
A1_WHL = "small_fake_a-0.1-py2.py3-none-any.whl"
A2O_WHL = "small_fake_a-0.2-py2.py3-none-any.whl"
B1_WHL = "small_fake_b-0.1-py2.py3-none-any.whl"
B2_WHL = "small_fake_b-0.2-py2.py3-none-any.whl"
B3_WHL = "small_fake_b-0.3-py2.py3-none-any.whl"

# The saved historical DependencyCache (piptools.cache.DependencyCache format
# __format__ == 1, filename depcache-cp3.12.json for CPython 3.12).
# It records only branches witnessed by the recovered T0 candidate archive:
# there is deliberately NO ("small-fake-a", "0.2") key.
SAVED_DEPCACHE = {
    "__format__": 1,
    "dependencies": {
        "small-fake-a": {"0.1": []},
        "small-fake-b": {"0.1": [], "0.2": []},
        "small-fake-with-unpinned-deps": {"0.1": ["small-fake-a", "small-fake-b"]},
    },
}

DRIFT_NOTE = (
    "DRIFT SIMULATION (task FB-20261202-WORK-58285)\n"
    "This wheel replaces the original small_fake_a-0.2 artifact in the T1\n"
    "local index: same distribution name/version, different file bytes and\n"
    "therefore a different sha256.  The T0 old lock records the ORIGINAL\n"
    "artifact hash 33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed\n"
    "(the seed fixture tests/test_data/minimal_wheels/small_fake_a-0.2...whl).\n"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_seed_sha() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(WS), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        )
        return out.stdout.strip()
    except Exception:
        return "22ce1e70d32d61eaa16cd6a2bc650976b6380204"


def force_rmtree(path: Path) -> None:
    if not path.exists():
        return
    # The evidence tree may have been made read-only by freeze_evidence.sh.
    for root, dirs, files in os.walk(path, topdown=False):
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        for name in files:
            try:
                os.chmod(os.path.join(root, name), 0o600)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def copy_fixture(wheel_name: str, dst_index: Path, *, role: str, seed_sha: str) -> dict:
    src = FIX / wheel_name
    if not src.exists():
        raise SystemExit(f"missing seed fixture wheel: {src}")
    dst_index.mkdir(parents=True, exist_ok=True)
    dst = dst_index / wheel_name
    shutil.copy2(src, dst)
    return {
        "file": wheel_name,
        "name": wheel_name.split("-")[0].replace("_", "-"),
        "version": wheel_name.split("-")[1],
        "sha256": sha256_file(dst),
        "size_bytes": dst.stat().st_size,
        "role": role,
        "source": (
            "pip-tools seed commit fixture: "
            f"tests/test_data/minimal_wheels/{wheel_name} @ {seed_sha[:12]}"
        ),
        "source_sha256_of_fixture": sha256_file(src),
    }


def rebuild_a02_drift(dst_index: Path, seed_sha: str) -> dict:
    """Create the T1 replaced same-version a-0.2 wheel with added drift marker."""
    src = FIX / A2O_WHL
    dst_index.mkdir(parents=True, exist_ok=True)
    dst = dst_index / A2O_WHL
    marker_arc = "small_fake_a-0.2.dist-info/DRIFT.txt"
    fixed_dt = (2026, 12, 2, 3, 0, 0)
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            new_info = zipfile.ZipInfo(filename=info.filename, date_time=fixed_dt)
            new_info.compress_type = zipfile.ZIP_DEFLATED
            new_info.external_attr = info.external_attr
            zout.writestr(new_info, data)
        marker_info = zipfile.ZipInfo(filename=marker_arc, date_time=fixed_dt)
        marker_info.compress_type = zipfile.ZIP_DEFLATED
        zout.writestr(marker_info, DRIFT_NOTE.encode("utf-8"))
    return {
        "file": A2O_WHL,
        "name": "small-fake-a",
        "version": "0.2",
        "sha256": sha256_file(dst),
        "size_bytes": dst.stat().st_size,
        "role": "drifted replacement artifact for the locked small-fake-a==0.2 branch",
        "source": (
            f"rebuilt from seed fixture tests/test_data/minimal_wheels/{A2O_WHL} "
            f"@ {seed_sha[:12]} by scripts/prepare.py (added DRIFT.txt; same name/version)"
        ),
        "derived_from_sha256": sha256_file(src),
        "drift": "same distribution filename/version as T0 ghost candidate; bytes differ",
    }


def write_manifest(material_dir: Path, meta: dict, candidates: list[dict]) -> None:
    doc = {
        "material_id": meta["material_id"],
        "label_zh": meta["label_zh"],
        "timepoint": meta["timepoint"],
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed_sha256_context": meta["seed_sha"],
        "workspace": str(WS),
        "index_layout": "flat wheelhouse consumed via pip-compile --no-index -f <index>",
        "candidate_count": len(candidates),
        "candidates": candidates,
        "notes": meta.get("notes", []),
    }
    (material_dir / "MANIFEST.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    prov = [
        f"# 本地资料来源说明 — {meta['label_zh']}",
        "",
        f"- material_id: `{meta['material_id']}`",
        f"- 时点: {meta['timepoint']}",
        f"- 构建脚本: `forensics-58285/scripts/prepare.py`",
        f"- 候选来源: pip-tools 种子提交 `{meta['seed_sha']}` 内的测试夹具 "
        "`tests/test_data/minimal_wheels/`（git 跟踪，随工作区保留）。",
        "- 所有 wheel 的 sha256、大小与来源逐条记录在同目录 `MANIFEST.json`，可独立对照。",
        "",
        "| 文件 | 包/版本 | sha256 | 来源/角色 |",
        "| --- | --- | --- | --- |",
    ]
    for c in candidates:
        prov.append(
            f"| `{c['file']}` | {c['name']}=={c['version']} | `{c['sha256']}` | "
            f"{c['role']}；{c['source']} |"
        )
    for note in meta.get("notes", []):
        prov += ["", f"> 说明: {note}"]
    (material_dir / "PROVENANCE.md").write_text("\n".join(prov) + "\n", encoding="utf-8")


def find_pip_compile() -> str:
    env_pc = os.environ.get("FORENSIC_PIP_COMPILE")
    if env_pc and Path(env_pc).exists():
        return env_pc
    venv_pc = WS / ".venv" / "bin" / "pip-compile"
    if venv_pc.exists():
        return str(venv_pc)
    found = shutil.which("pip-compile")
    if found:
        return found
    raise SystemExit("pip-compile not found; set PIP_COMPILE or create .venv")


def main() -> int:
    seed_sha = git_seed_sha()
    print(f"[prepare] seed sha: {seed_sha}")

    for p in (T0_DIR, T1_DIR, BUILD_DIR, R0_DIR, CASE_DIR / "requirements.old.lock",
              PKG / "evidence-manifest.json"):
        if p.is_dir():
            force_rmtree(p)
        elif p.exists():
            p.chmod(0o700)
            p.unlink()
    T0_DIR.mkdir(parents=True)
    T1_DIR.mkdir(parents=True)
    CASE_DIR.mkdir(parents=True, exist_ok=True)
    R0_DIR.mkdir(parents=True)
    (R0_DIR / "cache").mkdir()

    # ---- Material pair member #1: T0 saved/recovered local materials ----
    t0_index = T0_DIR / "index"
    t0_cands = [
        copy_fixture(ROOT_WHL, t0_index, role="root input dependency", seed_sha=seed_sha),
        copy_fixture(A1_WHL, t0_index, role="highest surviving small-fake-a at recovery", seed_sha=seed_sha),
        copy_fixture(B1_WHL, t0_index, role="transitive dependency candidate", seed_sha=seed_sha),
        copy_fixture(B2_WHL, t0_index, role="locked small-fake-b==0.2 candidate", seed_sha=seed_sha),
    ]
    depcache_dir = T0_DIR / "depcache"
    depcache_dir.mkdir()
    cache_path = depcache_dir / "depcache-cp3.12.json"
    cache_path.write_text(json.dumps(SAVED_DEPCACHE, sort_keys=True) + "\n", encoding="utf-8")
    write_manifest(
        T0_DIR,
        {
            "material_id": T0_ID,
            "label_zh": "资料一 · 旧时点（锁生成前后留存的本地候选与依赖缓存）",
            "timepoint": "2026-11-23 (seed/batch date; forensic T0)",
            "seed_sha": seed_sha,
            "notes": [
                "这是事故中实际找回的已保存候选归档：包含根包与 small-fake-a==0.1、"
                "small-fake-b==0.1/0.2，共 4 个 wheel。",
                "旧锁 `case/requirements.old.lock` 还记录了 `small-fake-a==0.2` "
                "（hash 33e1acd…），但该候选 wheel 不在本归档内，保存的 depcache 也没有 "
                "`small-fake-a/0.2` 分支 —— 该旧路径在本资料边界内只能由旧锁文本作证。",
                "depcache 文件格式与 piptools.cache.DependencyCache 写出的 "
                "depcache-cp3.12.json 完全一致（__format__=1）。",
            ],
        },
        t0_cands,
    )

    # ---- Material pair member #2: T1 current drifted local index ----
    t1_index = T1_DIR / "index"
    t1_cands = [
        copy_fixture(ROOT_WHL, t1_index, role="root input dependency (unchanged bytes)", seed_sha=seed_sha),
        copy_fixture(A1_WHL, t1_index, role="small-fake-a==0.1 (unchanged bytes)", seed_sha=seed_sha),
        copy_fixture(B1_WHL, t1_index, role="small-fake-b==0.1 (unchanged bytes)", seed_sha=seed_sha),
        copy_fixture(B2_WHL, t1_index, role="small-fake-b==0.2 (unchanged bytes)", seed_sha=seed_sha),
        rebuild_a02_drift(t1_index, seed_sha),
        copy_fixture(B3_WHL, t1_index, role="newer small-fake-b==0.3 candidate appeared", seed_sha=seed_sha),
    ]
    write_manifest(
        T1_DIR,
        {
            "material_id": T1_ID,
            "label_zh": "资料二 · 当前时点（重跑时的漂移后本地索引）",
            "timepoint": "2026-12-02 (run date; forensic T1)",
            "seed_sha": seed_sha,
            "notes": [
                "与资料一共有的 4 个 wheel 字节完全一致（sha256 相同，见两份 MANIFEST.json）。",
                "`small_fake_a-0.2-...whl` 是用种子夹具原始 a-0.2 重建的同名同版本替换件，"
                f"sha256={t1_cands[4]['sha256']}，与旧锁记录的 33e1acd… 不同：模拟索引上"
                "已锁候选被替换/重新构建。",
                "新增 `small-fake-b==0.3`，直接重跑（尤其 --upgrade）会选到它 —— 属于重跑才出现的事实。",
            ],
        },
        t1_cands,
    )

    # ---- Original project input (retained) ----
    case_in = CASE_DIR / "requirements.in"
    case_in.write_text("small-fake-with-unpinned-deps\n", encoding="utf-8")

    # ---- Construction-only complete T0 index used to mint the old lock ----
    full_index = BUILD_DIR / "t0-full-index"
    full_index.mkdir(parents=True)
    for name in (ROOT_WHL, A1_WHL, A2O_WHL, B1_WHL, B2_WHL):
        shutil.copy2(FIX / name, full_index / name)

    # ---- R0: authentic historical compile that produces the expired lock ----
    pc = find_pip_compile()
    r0_cache = R0_DIR / "cache"
    case_lock = CASE_DIR / "requirements.old.lock"
    argv = [
        pc,
        "--no-index",
        "-f", str(full_index),
        "--resolver", "legacy",
        "--generate-hashes",
        "--cache-dir", str(r0_cache),
        "--output-file", str(case_lock),
        str(case_in),
    ]
    env = os.environ.copy()
    env.pop("PIP_COMPILE", None)  # pip treats PIP_COMPILE as the boolean --compile option
    env.update({
        "PIP_TOOLS_CACHE_DIR": str(r0_cache),
        "PIP_NO_INPUT": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INDEX": "1",
    })
    (R0_DIR / "argv.json").write_text(json.dumps(argv, indent=2), encoding="utf-8")
    (R0_DIR / "cwd.txt").write_text(str(PKG) + "\n", encoding="utf-8")
    print("[prepare] R0 minting old lock with:", pc)
    proc = subprocess.run(argv, cwd=str(PKG), env=env, capture_output=True, text=True)
    (R0_DIR / "stdout.log").write_text(proc.stdout, encoding="utf-8")
    (R0_DIR / "stderr.log").write_text(proc.stderr, encoding="utf-8")
    (R0_DIR / "exit.code").write_text(str(proc.returncode) + "\n", encoding="utf-8")
    if proc.returncode != 0 or not case_lock.exists():
        print(proc.stderr[-4000:], file=sys.stderr)
        raise SystemExit(f"R0 mint failed exit={proc.returncode}")
    minted_cache = r0_cache / "depcache-cp3.12.json"
    if minted_cache.exists():
        shutil.copy2(minted_cache, R0_DIR / "depcache.minted.json")

    # ---- Evidence integrity baseline (materials + case) ----
    evidence_files: dict[str, str] = {}
    for base in (T0_DIR, T1_DIR, CASE_DIR):
        for path in sorted(base.rglob("*")):
            if path.is_file():
                rel = path.relative_to(PKG).as_posix()
                evidence_files[rel] = sha256_file(path)
    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "task_id": "FB-20261202-WORK-58285",
        "seed_sha": seed_sha,
        "evidence_root": "forensics-58285",
        "file_count": len(evidence_files),
        "files": evidence_files,
    }
    (PKG / "evidence-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[prepare] done. evidence files: {len(evidence_files)}")
    print(f"[prepare] old lock sha256: {sha256_file(case_lock)}")
    print(f"[prepare] T1 rebuilt a-0.2 sha256: {t1_cands[4]['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
