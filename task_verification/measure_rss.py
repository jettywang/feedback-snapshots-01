#!/usr/bin/env python3
"""Fork+wait4 RSS comparison for the B08 acceptance loop.

Runs an idle baseline child (require msgpack + GC) and the full acceptance
child (functional checks + alternating memory loop), then reports each
child's peak resident set size from rusage. On macOS ru_maxrss is bytes;
on Linux it is kilobytes. Fails (exit 1) if the extra peak RSS of the
acceptance process over baseline is >= 12 MiB.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBY = "/opt/homebrew/opt/ruby@3.3/bin/ruby"
if not os.path.exists(RUBY):
    RUBY = "/usr/bin/ruby"

gem_home = os.path.join(ROOT, ".venv", "gems")
env = dict(os.environ)
env["GEM_HOME"] = gem_home
env["GEM_PATH"] = gem_home
env["PATH"] = os.path.dirname(RUBY) + ":" + os.path.join(gem_home, "bin") + ":" + env.get("PATH", "")
env["LC_ALL"] = "en_US.UTF-8"


def run_child(script, extra_args=None):
    pid = os.fork()
    if pid == 0:
        args = [RUBY, "-I", os.path.join(ROOT, "lib"), os.path.join(ROOT, script)] + (extra_args or [])
        os.execve(RUBY, args, env)
        os._exit(127)
    _pid, status, rusage = os.wait4(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
        print(f"child {script} exited status {os.WEXITSTATUS(status)}", file=sys.stderr)
    unit = 1024 * 1024 if sys.platform == "darwin" else 1024
    return round(rusage.ru_maxrss / unit, 2), status


base_rss, base_status = run_child(os.path.join("task_verification", "baseline_rss.rb"))
work_rss, work_status = run_child(os.path.join("task_verification", "acceptance.rb"))
delta = round(work_rss - base_rss, 2)
result = {
    "baseline_peak_rss_mib": base_rss,
    "acceptance_peak_rss_mib": work_rss,
    "extra_peak_rss_mib": delta,
    "budget_mib": 12,
    "within_budget": delta < 12,
    "baseline_status": base_status,
    "acceptance_status": work_status,
}
print(json.dumps(result, indent=2))
with open(os.path.join(ROOT, "task_verification", "memory-rss.json"), "w") as fh:
    json.dump(result, fh, indent=2)
sys.exit(0 if result["within_budget"] and work_status == 0 else 1)
