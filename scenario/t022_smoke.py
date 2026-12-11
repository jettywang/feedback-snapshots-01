#!/usr/bin/env python3
"""Fast single-worker integration smoke for the T022 fix in the lab."""
import json, os, re, signal, socket, subprocess, sys, time, urllib.request
from pathlib import Path

MODE = os.environ.get("T022_MODE", "fixed")
RUN = "smoke-" + time.strftime("%H%M%S") + "-" + os.urandom(2).hex()
STATE = Path("/work/scenario/state") / RUN
(STATE / "identities").mkdir(parents=True, exist_ok=True)
LIB = Path("/work/lib") if MODE == "fixed" else Path("/work/scenario/pristine/lib")
BIN = Path("/work/bin/faktory-worker") if MODE == "fixed" else Path("/work/scenario/pristine/bin/faktory-worker")
HOST = os.environ["LAB_OLD_HOST"]; PORT = int(os.environ.get("LAB_OLD_PORT", "7419"))
failures = []

def log(m): print(f"[smoke t+{time.monotonic()-T0:.1f}] {m}", flush=True)
T0 = time.monotonic()

def busy_wids():
    html = urllib.request.urlopen(f"http://{HOST}:7420/busy", timeout=6).read().decode()
    table = html.split('class="processes', 1)[1].split("</table>", 1)[0]
    out = {}
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        codes = re.findall(r"<code>\s*(.*?)\s*</code>", row, re.S)
        if codes: out[codes[0]] = codes[1] if len(codes) > 1 else ""
    return out

def push(job):
    s = socket.create_connection((HOST, PORT), timeout=8); f = s.makefile("rb")
    f.readline()
    s.sendall(b'HELLO {"wid":"smoke-ctrl","hostname":"smoke","pid":1,"v":2}\r\n'); f.readline()
    s.sendall(("PUSH " + json.dumps(job)).encode() + b"\r\n")
    r = f.readline(); s.close()
    return r.strip()

env = dict(os.environ)
env.update(FAKTORY_URL=f"tcp://{HOST}:{PORT}", T022_RUN_ID=RUN, T022_STATE="/work/scenario/state",
           T022_WORKER_NAME="qa-smoke", T022_SIDE="old", FAKTORY_HEARTBEAT_INTERVAL="1",
           RUBYLIB=f"{LIB}:{env.get('RUBYLIB','')}", GEM_HOME="/opt/feedback-gems", GEM_PATH="/opt/feedback-gems")
logf = open(STATE / "worker.log", "wb")
cmd = ["ruby", "-I", str(LIB), str(BIN), "-r", "/work/scenario/t022_worker.rb",
       "-c", "2", "-t", "8", "-l", f"t022-smoke-{MODE}", "-q", "qa"]
p = subprocess.Popen(cmd, cwd="/work", env=env, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
try:
    idpath = STATE / "identities/qa-smoke.json"
    wid = None
    dl = time.monotonic() + 25
    while time.monotonic() < dl:
        if idpath.exists():
            wid = json.loads(idpath.read_text())["wid"]; break
        if p.poll() is not None:
            print((STATE/"worker.log").read_text(errors="replace")[-3000:]); failures.append("worker exited early"); break
        time.sleep(0.3)
    log(f"wid={wid}")
    if wid:
        dl = time.monotonic() + 25
        while time.monotonic() < dl and wid not in busy_wids():
            time.sleep(0.3)
        if wid not in busy_wids():
            failures.append("wid not registered on /busy")
        else:
            log("registered on /busy")
    bizs = [f"smoke-{RUN}-{i}" for i in range(3)]
    for b in bizs:
        reply = push({"jid": b, "queue": "qa", "jobtype": "T022Job", "args": [b, 0.02, "load", "qa"], "retry": 0})
        log(f"push {b} -> {reply}")
    dl = time.monotonic() + 25
    done = set()
    while time.monotonic() < dl and len(done) < 3:
        lp = Path("/work/scenario/state") / RUN / "ledger.jsonl"
        if lp.exists():
            for line in lp.read_text().splitlines():
                try: e = json.loads(line)
                except Exception: continue
                if e.get("event") == "finish" and e.get("biz") in bizs: done.add(e["biz"])
        time.sleep(0.5)
    log(f"finished {len(done)}/3")
    if len(done) != 3: failures.append(f"only {len(done)}/3 jobs finished")

    p.send_signal(signal.SIGTERM)
    try: p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait(); failures.append("worker did not exit on SIGTERM")
    exit_t = time.monotonic()
    log(f"worker exited code={p.returncode}")
    if wid:
        gone = None
        dl = time.monotonic() + 6
        while time.monotonic() < dl:
            if wid not in busy_wids(): gone = time.monotonic(); break
            time.sleep(0.2)
        lat = None if gone is None else round(gone - exit_t, 3)
        log(f"retirement latency after exit: {lat}s")
        (STATE / "smoke.json").write_text(json.dumps({"mode": MODE, "wid": wid, "retire_latency": lat, "failures": failures}, indent=2))
        if MODE == "fixed" and (lat is None or lat > 2.0):
            failures.append(f"fixed retirement too slow: {lat}")
finally:
    try: logf.close()
    except OSError: pass
    if p.poll() is None: p.kill()

print("SMOKE_" + ("PASS" if not failures else "FAIL") + f" mode={MODE} failures={failures}")
if failures:
    print((STATE/"worker.log").read_text(errors="replace")[-2500:])
sys.exit(1 if failures else 0)
