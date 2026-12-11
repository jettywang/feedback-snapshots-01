#!/usr/bin/env python3
"""Drive the T020 migration-cancellation acceptance scenario through the lab.

Usage:
    python3 scenario/run_lab.py solo     # 1 peer, in-process producer groups (fast)
    python3 scenario/run_lab.py fleet    # 4 peers: 3 production containers + operator

The lab harness (.lab/lab.py) provisions two independent Faktory 1.10 brokers
(LAB_OLD_HOST / LAB_NEW_HOST) and N peer containers that mount this repository
at /work with RUBYLIB=/work/lib, so the exercised gem code is the working tree
in this checkout.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".lab" / "lab.py"

mode = sys.argv[1] if len(sys.argv) > 1 else "fleet"
if mode == "solo":
    peers, seconds = 1, 170
else:
    peers, seconds = 4, 235

if not LAB.is_file():
    raise SystemExit(
        f"{LAB} missing; the lab attachment step (lab_service.py attach <workspace>) "
        "installs .lab/lab.py"
    )

command = [sys.executable, str(LAB), "--peers", str(peers), "--seconds", str(seconds),
           "--", "ruby", "scenario/acceptance.rb", mode]
print("+", " ".join(command), flush=True)
completed = subprocess.run(command, cwd=ROOT)
sys.exit(completed.returncode)
