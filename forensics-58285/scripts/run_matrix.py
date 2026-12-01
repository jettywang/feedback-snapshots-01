#!/usr/bin/env python3
"""
Run the offline replay / current-compile matrix for task 58285.

Every case invokes the REAL installed pip-compile from the workspace .venv
(editable install of this pip-tools checkout) with --no-index and a local
find-links index.  All caches and outputs live under runs/<ID>/; the frozen
evidence under materials/ and case/ is only ever READ.  The saved depcache is
copied into each run's cache directory first, so a cache-miss write cannot
touch the evidence cache.

Cases
-----
R1-replay-t0-saved   : forward replay from requirements.in against the recovered
                       T0 candidate archive + a copy of the saved depcache
                       (legacy resolver, hashes).  Verifiable spine.
R1b-replay-t0-full   : same input/cache-copy against the complete construction
                       T0 index (incl. the original a-0.2 fixture); the missing
                       cache branch is recovered by inspecting the retained
                       wheel.  Method-validation: reproduces the old lock.
R2-lockfeedback-t0   : the literal "rerun with the expired lock present" action
                       isolated to the recovered T0 evidence; the old lock is
                       the pre-existing --output-file.  Expected to fail on the
                       record-only small-fake-a==0.2 branch.
R3a-naive-bt-t1      : colleague-style direct rerun on the drifted T1 index
                       with the old lock present, CURRENT default resolver
                       (backtracking) + hashes.  Expected HashMismatch.
R3a-naive-lg-t1      : same but --resolver legacy (DependencyCache path);
                       hash reuse may emit the stale old hash against the
                       rebuilt T1 artifact -> silent mismatch to be detected.
R3b-fresh-current-t1: clean current compile (--upgrade, no old lock) on T1;
                       the current result with rerun-only facts.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent
WS = PKG.parent
RUNS = PKG / "runs"
CASE_IN = PKG / "case" / "requirements.in"
OLD_LOCK = PKG / "case" / "requirements.old.lock"
T0_INDEX = PKG / "materials" / "local-then-2026-11-23" / "index"
T0_CACHE = PKG / "materials" / "local-then-2026-11-23" / "depcache" / "depcache-cp3.12.json"
T1_INDEX = PKG / "materials" / "local-now-2026-12-02" / "index"
FULL_T0_INDEX = PKG / "build" / "t0-full-index"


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
    raise SystemExit("pip-compile not found")


PC = find_pip_compile()

CASES = [
    {
        "id": "R1-replay-t0-saved",
        "title_zh": "历史重放 · 仅用找回的 T0 候选与保存缓存（可复核主路径）",
        "kind": "replay-verified",
        "index": T0_INDEX,
        "cache_seed": T0_CACHE,
        "feedback_lock": False,
        "args": ["--resolver", "legacy", "--generate-hashes"],
    },
    {
        "id": "R1b-replay-t0-full",
        "title_zh": "历史重放 · 完整 T0 候选 + 保存缓存副本（方法校验，应整锁复现）",
        "kind": "replay-full",
        "index": FULL_T0_INDEX,
        "cache_seed": T0_CACHE,
        "feedback_lock": False,
        "args": ["--resolver", "legacy", "--generate-hashes"],
    },
    {
        "id": "R2-lockfeedback-t0",
        "title_zh": "无法确认路径 · 旧锁作为现有输出反馈到残缺 T0 证据（预期失败）",
        "kind": "unconfirmable",
        "index": T0_INDEX,
        "cache_seed": T0_CACHE,
        "feedback_lock": True,
        "args": ["--resolver", "legacy", "--generate-hashes"],
    },
    {
        "id": "R3a-naive-bt-t1",
        "title_zh": "直接重跑 · 旧锁在场 + 漂移 T1 + 默认 backtracking（预期哈希拦截）",
        "kind": "current-naive-backtracking",
        "index": T1_INDEX,
        "cache_seed": None,
        "feedback_lock": True,
        "args": ["--generate-hashes"],
    },
    {
        "id": "R3a-naive-lg-t1",
        "title_zh": "直接重跑 · 旧锁在场 + 漂移 T1 + legacy/DependencyCache（哈希复用对照）",
        "kind": "current-naive-legacy",
        "index": T1_INDEX,
        "cache_seed": None,
        "feedback_lock": True,
        "args": ["--resolver", "legacy", "--generate-hashes"],
    },
    {
        "id": "R3b-fresh-current-t1",
        "title_zh": "当前编译结果 · T1 干净升级编译（重跑才出现的事实）",
        "kind": "current-fresh",
        "index": T1_INDEX,
        "cache_seed": None,
        "feedback_lock": False,
        "args": ["--resolver", "backtracking", "--generate-hashes", "--upgrade"],
    },
]


def force_rmtree(path: Path) -> None:
    if not path.exists():
        return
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


def run_case(case: dict) -> dict:
    rid = case["id"]
    rdir = RUNS / rid
    force_rmtree(rdir)
    (rdir / "input").mkdir(parents=True)
    (rdir / "out").mkdir()
    cache_dir = rdir / "cache"
    cache_dir.mkdir()

    in_copy = rdir / "input" / "requirements.in"
    shutil.copy2(CASE_IN, in_copy)

    out_lock = rdir / "out" / "requirements.lock"
    old_lock_copy = None
    if case["feedback_lock"]:
        # Pre-existing output file that pip-compile loads as existing pins.
        shutil.copy2(OLD_LOCK, out_lock)
        old_lock_copy = rdir / "input" / "requirements.old-lock"
        shutil.copy2(OLD_LOCK, old_lock_copy)

    if case["cache_seed"] is not None:
        shutil.copy2(case["cache_seed"], cache_dir / "depcache-cp3.12.json")

    argv = [
        PC,
        "--no-index",
        "-f", str(case["index"]),
        *case["args"],
        "--cache-dir", str(cache_dir),
        "--output-file", str(out_lock),
        str(in_copy),
    ]
    env = os.environ.copy()
    env.pop("PIP_COMPILE", None)  # pip treats PIP_COMPILE as the boolean --compile option
    env.update({
        "PIP_TOOLS_CACHE_DIR": str(cache_dir),
        "PIP_NO_INPUT": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INDEX": "1",
    })

    (rdir / "argv.json").write_text(json.dumps(argv, indent=2, ensure_ascii=False), encoding="utf-8")
    (rdir / "cwd.txt").write_text(str(rdir) + "\n", encoding="utf-8")

    proc = subprocess.run(argv, cwd=str(rdir), env=env, capture_output=True, text=True)
    (rdir / "stdout.log").write_text(proc.stdout, encoding="utf-8")
    (rdir / "stderr.log").write_text(proc.stderr, encoding="utf-8")
    (rdir / "exit.code").write_text(str(proc.returncode) + "\n", encoding="utf-8")

    live_cache = cache_dir / "depcache-cp3.12.json"
    if live_cache.exists():
        shutil.copy2(live_cache, rdir / "cache" / "depcache.after.json")

    result = {
        "id": rid,
        "title_zh": case["title_zh"],
        "kind": case["kind"],
        "index": str(case["index"]),
        "index_rel": str(case["index"].relative_to(PKG)),
        "cache_seed_rel": str(case["cache_seed"].relative_to(PKG)) if case["cache_seed"] else None,
        "feedback_lock": case["feedback_lock"],
        "argv": argv,
        "exit_code": proc.returncode,
        "output_lock_present": out_lock.exists(),
        "output_lock": str(out_lock.relative_to(PKG)) if out_lock.exists() else None,
        "old_lock_preserved": str(old_lock_copy.relative_to(PKG)) if old_lock_copy else None,
    }
    (rdir / "case.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[matrix] {rid:28s} exit={proc.returncode}  output={out_lock.exists()}")
    return result


def main() -> int:
    RUNS.mkdir(parents=True, exist_ok=True)
    if not T0_INDEX.exists() or not OLD_LOCK.exists():
        raise SystemExit("materials/case not prepared; run scripts/prepare.py first")
    results = [run_case(c) for c in CASES]
    summary = PKG / "analysis"
    summary.mkdir(exist_ok=True)
    (summary / "matrix-summary.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    failed_as_expected = {
        "R2-lockfeedback-t0": 1,
        "R3a-naive-bt-t1": 1,
    }
    ok = True
    for r in results:
        expected = failed_as_expected.get(r["id"], 0)
        if r["exit_code"] != expected:
            print(f"[matrix] WARNING: {r['id']} exit={r['exit_code']}, expected {expected}")
            ok = False
    print("[matrix] done.")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
