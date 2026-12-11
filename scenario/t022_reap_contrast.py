#!/usr/bin/env python3
"""Measure wid disappearance after SIGTERM for fixed vs pristine worker code."""
import json, os, re, signal, subprocess, sys, time, urllib.request
from pathlib import Path

MODE = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("T022_MODE", "fixed")
RUN = "reap-" + MODE + "-" + time.strftime("%H%M%S") + "-" + os.urandom(2).hex()
STATE = Path("/work/scenario/state") / RUN
(STATE / "identities").mkdir(parents=True, exist_ok=True)
LIB = Path("/work/lib") if MODE == "fixed" else Path("/work/scenario/pristine/lib")
BIN = Path("/work/bin/faktory-worker") if MODE == "fixed" else Path("/work/scenario/pristine/bin/faktory-worker")
HOST = os.environ["LAB_OLD_HOST"]; PORT = int(os.environ.get("LAB_OLD_PORT", "7419"))
T0 = time.monotonic()
def log(m): print(f"[{MODE} t+{time.monotonic()-T0:5.1f}] {m}", flush=True)

def wids():
    html = urllib.request.urlopen(f"http://{HOST}:7420/busy", timeout=6).read().decode()
    table = html.split('class="processes', 1)[1].split("</table>", 1)[0]
    out = set()
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        codes = re.findall(r"<code>\s*(.*?)\s*</code>", row, re.S)
        if codes: out.add(codes[0].strip())
    return out

env = dict(os.environ)
env.update(FAKTORY_URL=f"tcp://{HOST}:{PORT}", T022_RUN_ID=RUN, T022_STATE="/work/scenario/state",
           T022_WORKER_NAME=f"reap-{MODE}", T022_SIDE="old", FAKTORY_HEARTBEAT_INTERVAL="1",
           RUBYLIB=f"{LIB}:{env.get('RUBYLIB','')}", GEM_HOME="/opt/feedback-gems", GEM_PATH="/opt/feedback-gems")
logf = open(STATE / "worker.log", "wb")
p = subprocess.Popen(["ruby", "-I", str(LIB), str(BIN), "-r", "/work/scenario/t022_worker.rb",
                      "-c", "1", "-t", "8", "-l", f"reap-{MODE}", "-q", "reapq"],
                     cwd="/work", env=env, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
wid = None
dl = time.monotonic() + 25
idpath = STATE / "identities/reap-{}.json".format(MODE)
while time.monotonic() < dl:
    if idpath.exists():
        wid = json.loads(idpath.read_text())["wid"]; break
    if p.poll() is not None:
        log("worker exited early:\n" + (STATE/"worker.log").read_text(errors="replace")[-2000:]); sys.exit(2)
    time.sleep(0.3)
log(f"wid={wid}")
dl = time.monotonic() + 25
while time.monotonic() < dl and wid not in wids(): time.sleep(0.3)
log(f"registered present={wid in wids()}")
time.sleep(2)  # let a heartbeat or two land
p.send_signal(signal.SIGTERM)
try: p.wait(timeout=15)
except subprocess.TimeoutExpired: p.kill(); p.wait()
exit_t = time.monotonic()
log(f"process exited code={p.returncode}; polling wid for 20s")
gone_at = None
last = None
for i in range(100):
    try: present = wid in wids()
    except OSError: present = True
    if present != last:
        log(f"  presence={'present' if present else 'GONE'} at +{time.monotonic()-exit_t:.2f}s after exit")
        last = present
    if not present and gone_at is None:
        gone_at = time.monotonic()
    time.sleep(0.2)
lat = None if gone_at is None else round(gone_at - exit_t, 3)
log(f"RESULT mode={MODE} retire_latency={lat} (None means still listed after 20s)")
(STATE / "contrast.json").write_text(json.dumps({"mode": MODE, "wid": wid, "latency": lat}))
logf.close()
sys.exit(0)
