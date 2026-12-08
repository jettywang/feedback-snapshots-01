#!/usr/bin/env python3
"""Fast integration smoke run inside the Linux lab fixture.

Validates, against the provided brokers:
  1. drill Celery apps build and register the drill task names;
  2. `python -m celery -A drill.app_old report` loads the app via the real CLI;
  3. FencedSlotScheduler can be constructed and tick once with a state file;
  4. fault_proxy forwards Redis and a PAUSE 500 holds a PING reply ~0.5s.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RT = Path(tempfile.mkdtemp(prefix="drill-smoke-", dir="/tmp"))
os.environ["DRILL_RUNTIME"] = str(RT)
os.environ["DRILL_OUT"] = str(RT / "out")
os.environ["DRILL_RUN_ID"] = "smoke"
sys.path.insert(0, "/work")

from drill import config  # noqa: E402
from drill.ledger import Ledger  # noqa: E402

failures = []


def check(name, ok, detail=""):
    print(f"SMOKE {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)
    if not ok:
        failures.append(name)


# 1) apps + task registration
from drill.app_old import app as old_app  # noqa: E402
from drill.app_new import app as new_app  # noqa: E402
print("old broker:", old_app.conf.broker_url, flush=True)
print("new broker:", new_app.conf.broker_url, flush=True)
check("old app broker via proxy", "127.0.0.1:16379" in old_app.conf.broker_url)
check("new app broker direct",
      f"{config.new_endpoint()[0]}:{config.new_endpoint()[1]}" in new_app.conf.broker_url)
for app in (old_app, new_app):
    names = set(app.tasks.keys())
    check(f"tasks registered on {app.main}",
          config.TASK_RECONCILE in names and config.TASK_MANUAL in names,
          f"main={app.main} has_reconcile={config.TASK_RECONCILE in names}")

# 2) real celery CLI report
env = os.environ.copy()
env["PYTHONPATH"] = "/work" + os.pathsep + env.get("PYTHONPATH", "")
proc = subprocess.run(
    [sys.executable, "-m", "celery", "-A", "drill.app_old", "report"],
    cwd="/work", env=env, capture_output=True, text=True, timeout=120)
print("celery report rc=", proc.returncode, flush=True)
print((proc.stdout or proc.stderr)[-1200:], flush=True)
check("celery CLI loads drill.app_old", proc.returncode == 0)

# 3) scheduler construction + one tick
state = {
    "run_id": "smoke", "created_at_ms": config.now_ms(), "grid_seconds": 5,
    "t0": int(time.time()) + 300, "t0_ms": (int(time.time()) + 300) * 1000,
    "cut_grid": 12, "cut_epoch": int(time.time()) + 360,
    "cut_epoch_ms": (int(time.time()) + 360) * 1000,
    "end_grid": 26, "end_epoch": int(time.time()) + 430,
    "end_epoch_ms": (int(time.time()) + 430) * 1000,
    "fault_start_ms": 0, "fault_end_ms": 0, "fault_pause_ms": 500,
    "offset_ms": {"old": 400, "new": -300}, "groups": config.GROUPS,
    "endpoints": {},
}
config.write_state(state)
os.environ["DRILL_PROFILE"] = "old"
os.environ["DRILL_CLOCK_OFFSET_MS"] = "400"
from drill.fenced_scheduler import FencedSlotScheduler  # noqa: E402
sched = FencedSlotScheduler(old_app)
interval = sched.tick()
age = sched.ledger.heartbeat_age_ms("old")
check("scheduler tick returns interval", interval == config.TICK_INTERVAL, f"interval={interval}")
check("scheduler heartbeat written", age is not None and age < 5000, f"age={age}")
starts = [e for e in sched.ledger.events() if e["event"] == "beat-start"]
check("scheduler beat-start event", len(starts) == 1)
sched.ledger.close()

# 4) proxy pause timing against real old redis
P_PORT, C_PORT = 16391, 16392
proxy = subprocess.Popen(
    [sys.executable, "-m", "drill.fault_proxy",
     "--listen-port", str(P_PORT), "--control-port", str(C_PORT),
     "--target-host", config.old_endpoint()[0],
     "--target-port", str(config.old_endpoint()[1]),
     "--runtime", str(RT)],
    cwd="/work", env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    text=True)
try:
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", P_PORT), 1):
                break
        except OSError:
            time.sleep(0.2)
    import redis  # noqa: E402
    r = redis.Redis(host="127.0.0.1", port=P_PORT, socket_timeout=10)
    check("proxy PING before pause", r.ping() is True)

    with socket.create_connection(("127.0.0.1", C_PORT), timeout=5) as ctl:
        ctl.sendall(b"PAUSE 500\n")
        resp = ctl.recv(4096).decode()
    print("pause control response:", resp.strip(), flush=True)
    check("proxy accepts PAUSE 500", "OK PAUSE" in resp)

    t0 = time.time()
    pong = r.ping()
    elapsed = time.time() - t0
    print(f"PING through paused proxy elapsed={elapsed:.3f}s pong={pong}", flush=True)
    check("reply pause holds ~0.5s", 0.45 <= elapsed <= 1.2, f"elapsed={elapsed:.3f}")

    time.sleep(0.7)
    t0 = time.time()
    check("proxy PING after resume fast", r.ping() is True and time.time() - t0 < 0.5,
          f"elapsed={time.time()-t0:.3f}")
    with socket.create_connection(("127.0.0.1", C_PORT), timeout=5) as ctl:
        ctl.sendall(b"STATS\n")
        stats_resp = ctl.recv(65536).decode()
    print("proxy stats:", stats_resp[:500], flush=True)
    stats = json.loads(stats_resp.split("OK ", 1)[1])
    check("proxy counted held bytes", stats["bytes_held"] > 0 and stats["pause_events"] >= 1,
          json.dumps({k: stats[k] for k in ("pause_events", "bytes_held", "bytes_flushed", "total_connections")}))
    r.close()
finally:
    try:
        with socket.create_connection(("127.0.0.1", C_PORT), timeout=3) as ctl:
            ctl.sendall(b"SHUTDOWN\n")
    except OSError:
        pass
    try:
        proxy.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proxy.terminate()
    out = proxy.stdout.read() if proxy.stdout else ""
    print("--- proxy log tail ---", flush=True)
    print("\n".join(out.splitlines()[-8:]), flush=True)

print("SMOKE_RESULT", "PASS" if not failures else f"FAIL {failures}", flush=True)
sys.exit(1 if failures else 0)
