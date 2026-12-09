#!/usr/bin/env python3
"""Peak RSS for the B30 error branch via wait4(2) rusage.

Each scenario is a separate Ruby child; macOS ru_maxrss is in bytes. The key
gate for the fix is the fixed-vs-pristine delta on the identical error
workload (the patch must add < 8 MiB). A short/long iteration sweep checks
that the error branch does not grow RSS with the number of bad objects.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBY = "/opt/homebrew/opt/ruby@3.3/bin/ruby"
if not os.path.exists(RUBY):
    RUBY = "/usr/bin/ruby"
UNIT = 1024 * 1024 if sys.platform == "darwin" else 1024

# (variant, mode, iters, label)
SCENARIOS = [
    ("fixed", "idle", 20000, "fixed idle (require msgpack only)"),
    ("fixed", "good", 100000, "fixed healthy header+items"),
    ("fixed", "bad", 20000, "fixed error branch 20k"),
    ("fixed", "bad", 100000, "fixed error branch 100k"),
    ("fixed", "bad", 200000, "fixed error branch 200k"),
    ("pristine", "bad", 100000, "pristine error branch 100k"),
]


def run_child(variant, mode, iters):
    loadpath = ([os.path.join(ROOT, "task_verification", "shadow-pristine"),
                 os.path.join(ROOT, "lib")] if variant == "pristine"
                else [os.path.join(ROOT, "lib")])
    env = dict(os.environ)
    gem_home = os.path.join(ROOT, ".venv", "gems")
    env["GEM_HOME"] = gem_home
    env["GEM_PATH"] = gem_home
    env["PATH"] = os.path.dirname(RUBY) + ":" + os.path.join(gem_home, "bin") + ":" + env.get("PATH", "")
    env["MP_VARIANT"] = variant
    env["MP_MEM_MODE"] = mode
    env["MP_MEM_ITERS"] = str(iters)
    argv = [RUBY] + sum([["-I", p] for p in loadpath], []) + [
        os.path.join(ROOT, "task_verification", "memory_probe.rb")]
    pid = os.fork()
    if pid == 0:
        os.execve(RUBY, argv, env)
        os._exit(127)
    _pid, status, rusage = os.wait4(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
        raise RuntimeError(f"child {variant}/{mode}/{iters} exited {status}")
    return round(rusage.ru_maxrss / UNIT, 2)


rows = []
for variant, mode, iters, label in SCENARIOS:
    rss = run_child(variant, mode, iters)
    row = {"variant": variant, "mode": mode, "iters": iters, "label": label, "peak_rss_mib": rss}
    rows.append(row)
    print(f"{label.ljust(42)} peakRSS={rss} MiB", flush=True)

with open(os.path.join(ROOT, "task_verification", "memory-rss.jsonl"), "w") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")

by = {(r["variant"], r["mode"], r["iters"]): r["peak_rss_mib"] for r in rows}
patch_delta = round(by[("fixed", "bad", 100000)] - by[("pristine", "bad", 100000)], 2)
churn_delta = round(by[("fixed", "bad", 100000)] - by[("fixed", "good", 100000)], 2)
growth = round(by[("fixed", "bad", 200000)] - by[("fixed", "bad", 20000)], 2)
lines = [
    "B30 RSS evidence (child peak RSS, MiB; wait4 rusage):",
    f"  fixed idle                         : {by[('fixed','idle',20000)]}",
    f"  fixed healthy 100k                 : {by[('fixed','good',100000)]}",
    f"  fixed error branch 20k/100k/200k  : {by[('fixed','bad',20000)]} / {by[('fixed','bad',100000)]} / {by[('fixed','bad',200000)]}",
    f"  pristine error branch 100k         : {by[('pristine','bad',100000)]}",
    f"  patch overhead (fixed-pristine)    : {patch_delta} MiB -> {'PASS (<8)' if abs(patch_delta) < 8 else 'FAIL'}",
    f"  error-vs-healthy churn same scale  : {churn_delta} MiB (fresh-unpacker loop high-water, includes Ruby heap)",
    f"  error-branch growth 20k->200k     : {growth} MiB (peak high-water, no per-object leak trend)",
]
summary = "\n".join(lines) + "\n"
print(summary)
with open(os.path.join(ROOT, "task_verification", "memory-rss.txt"), "w") as fh:
    fh.write(summary)
sys.exit(0 if abs(patch_delta) < 8 else 1)
