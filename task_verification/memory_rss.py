#!/usr/bin/env python3
"""Run memory_probe.rb for several tail sizes and report each child's peak RSS
from wait4 rusage (macOS ru_maxrss is bytes)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBY = "/opt/homebrew/opt/ruby@3.3/bin/ruby"
if not os.path.exists(RUBY):
    RUBY = "/usr/bin/ruby"

sizes = [int(x) for x in sys.argv[1:]] or [1, 8, 32, 64]
chunk = os.environ.get("CHUNK", "4096")
env = dict(os.environ)
gem_home = os.path.join(ROOT, ".venv", "gems")
env["GEM_HOME"] = gem_home
env["GEM_PATH"] = gem_home
env["PATH"] = os.path.dirname(RUBY) + ":" + os.path.join(gem_home, "bin") + ":" + env.get("PATH", "")

rows = []
for mb in sizes:
    pid = os.fork()
    if pid == 0:
        os.execve(RUBY, [RUBY, "-I", os.path.join(ROOT, "lib"),
                         os.path.join(ROOT, "task_verification", "memory_probe.rb"),
                         str(mb), chunk], env)
        os._exit(127)
    _pid, status, rusage = os.wait4(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
        print(f"probe for {mb}MB failed status={status}", file=sys.stderr)
    # macOS: ru_maxrss in bytes; Linux: kilobytes.
    unit = 1024 * 1024 if sys.platform == "darwin" else 1024
    rows.append({"tail_mb": mb, "max_rss_mib": round(rusage.ru_maxrss / unit, 2)})

print(json.dumps(rows, indent=2))
with open(os.path.join(ROOT, "task_verification", "memory-rss.json"), "w") as fh:
    json.dump(rows, fh, indent=2)
