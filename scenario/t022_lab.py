#!/usr/bin/env python3
"""T022 acceptance drill: two independent Faktory brokers, dual-write load,
rolling handover/reload of a Ruby worker fleet with identical queue config,
identity/retirement accuracy and throughput measurement.

Runs inside the isolated Linux lab peer container where LAB_OLD_HOST /
LAB_NEW_HOST point at the two fixture Faktory brokers and /work is the
candidate repository.  MODE=fixed (default) exercises the patched tree;
MODE=broken exercises scenario/pristine (the base commit) for contrast.

Writes scenario/state/<run>/report.json and prints T022_CHECK lines.
Exits 0 only when every acceptance check passes.
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

MODE = os.environ.get("T022_MODE", "fixed")
RUN_ID = time.strftime("%m%d%H%M%S") + "-" + os.urandom(2).hex()
STATE_ROOT = Path(os.environ.get("T022_STATE", "/work/scenario/state"))
STATE = STATE_ROOT / RUN_ID
LOG_DIR = STATE / "logs"
IDENT_DIR = STATE / "identities"
for d in (STATE, LOG_DIR, IDENT_DIR):
    d.mkdir(parents=True, exist_ok=True)

WORKSPACE = Path("/work")
if MODE == "broken":
    LIB = WORKSPACE / "scenario/pristine/lib"
    BIN = WORKSPACE / "scenario/pristine/bin/faktory-worker"
else:
    LIB = WORKSPACE / "lib"
    BIN = WORKSPACE / "bin/faktory-worker"
WORKER_APP = "/work/scenario/t022_worker.rb"

OLD_HOST = os.environ["LAB_OLD_HOST"]
NEW_HOST = os.environ["LAB_NEW_HOST"]
PORT = int(os.environ.get("LAB_OLD_PORT", "7419"))
WEB_PORT = int(os.environ.get("LAB_WEB_PORT", "7420"))
SIDES = {"old": OLD_HOST, "new": NEW_HOST}

LOAD_RATE = 30.0          # primary healthy production offer (jobs/s total)
BASE_WINDOW = 10.0        # seconds for pre-switch ack-rate baseline
AFTER_WINDOW = 10.0       # seconds for post-switch ack-rate window
DUAL_KEY_RATE = 4.0       # dual-written logical keys/s (each -> both brokers)
DUAL_SECONDS = 75.0
STOP_RETIRE_TIMEOUT = 6.0
RETIRE_LIMIT = 2.0

ROLES = [
    {"name": "qa",  "queues": ["qa"],          "conc": 2, "qargs": ["-q", "qa"]},
    {"name": "qb",  "queues": ["qb"],          "conc": 2, "qargs": ["-q", "qb"]},
    {"name": "mix", "queues": ["qa", "qb"],    "conc": 2, "qargs": ["-q", "qa", "-q", "qb"]},
    {"name": "wgt", "queues": ["qa", "qa", "qb"], "conc": 1, "qargs": ["-q", "qa,2", "-q", "qb"]},
]
STOP_EARLY = ("mix", "wgt")   # roles gracefully reloaded at the switch
KEEP_OLD = ("qa", "qb")       # subset that stays on the old broker

checks = []
metrics = {"push": {"old": {"ok": 0, "err": 0}, "new": {"ok": 0, "err": 0}}}
lock = threading.Lock()
start_mono = time.monotonic()


def log(msg):
    print(f"[t+{time.monotonic() - start_mono:6.1f}] {msg}", flush=True)


def check(name, ok, detail=""):
    checks.append({"name": name, "ok": bool(ok), "detail": str(detail)[:600]})
    print(f"T022_{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


# ---------------------------------------------------------------- protocol
def proto_command(host, port, line, timeout=8):
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        f = s.makefile("rb")
        hi = f.readline()
        if not hi.startswith(b"+HI"):
            raise RuntimeError(f"bad HI: {hi[:80]!r}")
        s.sendall(b'HELLO {"wid":"t022-control","hostname":"t022-ctrl","pid":1,"v":2}\r\n')
        hello = f.readline()
        if not hello.startswith(b"+OK"):
            raise RuntimeError(f"bad HELLO: {hello[:80]!r}")
        s.sendall(line.encode() + b"\r\n")
        reply = f.readline()
        if reply.startswith(b"$"):
            n = int(reply[1:].strip())
            if n == -1:
                return None
            data = f.read(n)
            f.read(2)
            return data.decode(errors="replace")
        return reply.decode(errors="replace").strip()
    finally:
        s.close()


def flush_broker(side):
    proto_command(SIDES[side], PORT, "FLUSH")
    log(f"flushed {side} broker {SIDES[side]}")


class PushConn:
    """One persistent protocol connection per writer thread."""

    def __init__(self, side):
        self.side = side
        self.host = SIDES[side]
        self.sock = None
        self.rfile = None
        self.connect()

    def connect(self):
        self.close()
        self.sock = socket.create_connection((self.host, PORT), timeout=8)
        self.rfile = self.sock.makefile("rb")
        hi = self.rfile.readline()
        if not hi.startswith(b"+HI"):
            raise RuntimeError(f"bad HI {hi!r}")
        self._send('HELLO {"wid":"t022-writer-' + self.side + '","hostname":"t022-writer","pid":1,"v":2}')
        if self.rfile.readline() != b"+OK\r\n":
            raise RuntimeError("HELLO not OK")

    def _send(self, line):
        self.sock.sendall(line.encode() + b"\r\n")

    def _read(self):
        line = self.rfile.readline()
        if not line:
            raise OSError("connection closed")
        if line.startswith(b"$"):
            n = int(line[1:].strip())
            if n == -1:
                return None
            data = self.rfile.read(n)
            self.rfile.read(2)
            return data.decode(errors="replace")
        return line.decode(errors="replace").strip()

    def push(self, job):
        line = "PUSH " + json.dumps(job, separators=(",", ":"))
        for attempt in range(2):
            try:
                self._send(line)
                reply = self._read()
                if reply == "+OK" or (isinstance(reply, str) and reply.startswith("+OK")):
                    with lock:
                        metrics["push"][self.side]["ok"] += 1
                    return True
                raise RuntimeError(f"push reply {reply!r}")
            except (OSError, socket.error, RuntimeError):
                with lock:
                    metrics["push"][self.side]["err"] += 1
                try:
                    self.connect()
                except OSError:
                    time.sleep(0.2)
        return False

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
        self.sock = None


def stats_processed(side):
    with urllib.request.urlopen(f"http://{SIDES[side]}:{WEB_PORT}/stats", timeout=6) as resp:
        data = json.loads(resp.read().decode())
    return int(data["faktory"]["total_processed"])


def busy_rows(side):
    url = f"http://{SIDES[side]}:{WEB_PORT}/busy"
    with urllib.request.urlopen(url, timeout=6) as resp:
        html = resp.read().decode(errors="replace")
    if 'class="processes' not in html:
        return []
    table = html.split('class="processes', 1)[1].split("</table>", 1)[0]
    rows = []
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        codes = re.findall(r"<code>\s*(.*?)\s*</code>", row, re.S)
        labels = [re.sub(r"\s+", " ", x).strip()
                  for x in re.findall(r'badge bg-primary[^>]*>\s*(.*?)\s*</span>', row, re.S)]
        cells = [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", c)).strip()
                 for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
        if not codes:
            continue
        conns = int(re.search(r"\d+", cells[3]).group()) if len(cells) > 3 and re.search(r"\d+", cells[3]) else 0
        busy = int(re.search(r"\d+", cells[5]).group()) if len(cells) > 5 and re.search(r"\d+", cells[5]) else 0
        rows.append({"wid": codes[0].strip(), "name": codes[1].strip() if len(codes) > 1 else "",
                     "labels": labels, "connections": conns, "busy": busy})
    return rows


def wait_wid_gone(side, wid, timeout=STOP_RETIRE_TIMEOUT, interval=0.2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            wids = {r["wid"] for r in busy_rows(side)}
        except OSError:
            wids = set()
        if wid not in wids:
            return time.monotonic()
        time.sleep(interval)
    return None


def wait_wid_present(side, wid, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            rows = busy_rows(side)
        except OSError:
            rows = []
        for row in rows:
            if row["wid"] == wid:
                return row
        time.sleep(0.3)
    return None


# ---------------------------------------------------------------- ledger
def read_ledger():
    path = STATE / "ledger.jsonl"
    events = []
    if not path.exists():
        return events
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return events


def wait_ledger(predicate, timeout, label):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        events = read_ledger()
        if predicate(events):
            return events
        time.sleep(0.5)
    log(f"ledger wait timeout: {label}")
    return read_ledger()


# ---------------------------------------------------------------- workers
class Worker:
    def __init__(self, role, side):
        self.role = role
        self.side = side
        self.name = f"{role['name']}-{side}"
        self.label = f"t022-{RUN_ID[:8]}-{self.name}"
        self.proc = None
        self.log_path = LOG_DIR / f"{self.name}.log"
        self.wid = None
        self.start_mono = None
        self.exit_mono = None
        self.retire_latency = None
        self.killed = False

    def identity_path(self):
        return IDENT_DIR / f"{self.name}.json"

    def start(self):
        env = dict(os.environ)
        env.update({
            "FAKTORY_URL": f"tcp://{SIDES[self.side]}:{PORT}",
            "T022_RUN_ID": RUN_ID,
            "T022_STATE": "/work/scenario/state",
            "T022_WORKER_NAME": self.name,
            "T022_SIDE": self.side,
            "FAKTORY_HEARTBEAT_INTERVAL": "1",
            "RUBYLIB": f"{LIB}:{env.get('RUBYLIB', '')}",
            "GEM_HOME": "/opt/feedback-gems",
            "GEM_PATH": "/opt/feedback-gems",
            "PYTHONPATH": "",
        })
        cmd = ["ruby", "-I", str(LIB), str(BIN), "-r", WORKER_APP,
               "-c", str(self.role["conc"]), "-t", "8", "-l", self.label,
               *self.role["qargs"]]
        logf = open(self.log_path, "wb")
        self.log_handle = logf
        self.proc = subprocess.Popen(cmd, cwd="/work", env=env, stdout=logf,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        self.start_mono = time.monotonic()
        log(f"started worker {self.name} pid={self.proc.pid} mode={MODE}")

    def wait_identity(self, timeout=25):
        path = self.identity_path()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                try:
                    data = json.loads(path.read_text())
                    self.wid = data.get("wid")
                    return data
                except json.JSONDecodeError:
                    pass
            if self.proc.poll() is not None:
                raise RuntimeError(f"worker {self.name} exited early code={self.proc.returncode} "
                                   f"log tail:\n{self.log_tail()}")
            time.sleep(0.3)
        raise RuntimeError(f"identity timeout for {self.name}; log:\n{self.log_tail()}")

    def log_tail(self, n=2500):
        try:
            return self.log_path.read_text(errors="replace")[-n:]
        except OSError:
            return "<no log>"

    def register(self):
        ident = self.wait_identity()
        row = wait_wid_present(self.side, self.wid, timeout=25)
        if row is None:
            raise RuntimeError(f"wid {self.wid} of {self.name} not registered on {self.side}; "
                                f"log:\n{self.log_tail()}")
        return ident, row

    def stop(self, measure_retire=True):
        if self.proc is None or self.proc.poll() is not None:
            self.exit_mono = time.monotonic()
            return
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.killed = True
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.exit_mono = time.monotonic()
        if measure_retire and self.wid:
            gone_at = wait_wid_gone(self.side, self.wid, timeout=STOP_RETIRE_TIMEOUT)
            self.retire_latency = None if gone_at is None else round(gone_at - self.exit_mono, 3)
        try:
            self.log_handle.close()
        except OSError:
            pass
        log(f"stopped {self.name} code={self.proc.returncode} killed={self.killed} "
            f"retire={self.retire_latency}")


# ---------------------------------------------------------------- writers
class LoadWriter(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.target = "old"
        self.stop_event = threading.Event()
        self.seq = 0
        self.conns = {}

    def conn(self, side):
        if side not in self.conns:
            self.conns[side] = PushConn(side)
        return self.conns[side]

    def run(self):
        next_tick = time.monotonic()
        interval = 1.0 / LOAD_RATE
        while not self.stop_event.is_set():
            now = time.monotonic()
            if now < next_tick:
                time.sleep(min(0.02, next_tick - now))
                continue
            next_tick += interval
            self.seq += 1
            q = "qa" if self.seq % 2 == 0 else "qb"
            biz = f"load-{RUN_ID}-{self.seq}"
            job = {"jid": f"{biz}", "queue": q, "jobtype": "T022Job",
                   "args": [biz, 0.01, "load", q], "retry": 0}
            side = self.target
            try:
                self.conn(side).push(job)
            except Exception as ex:  # noqa: BLE001
                log(f"load writer push error {side}: {ex}")

    def stop(self):
        self.stop_event.set()
        self.join(timeout=5)
        for conn in self.conns.values():
            conn.close()


class DualWriter(threading.Thread):
    def __init__(self, duration):
        super().__init__(daemon=True)
        self.duration = duration
        self.stop_event = threading.Event()
        self.seq = 0
        self.pushed = []
        self.conns = {"old": PushConn("old"), "new": PushConn("new")}

    def run(self):
        start = time.monotonic()
        next_tick = start
        interval = 1.0 / DUAL_KEY_RATE
        while time.monotonic() - start < self.duration and not self.stop_event.is_set():
            next_tick += interval
            delay = max(0.0, next_tick - time.monotonic())
            if delay:
                time.sleep(delay)
            self.seq += 1
            q = "qa" if self.seq % 2 == 0 else "qb"
            biz = f"dual-{RUN_ID}-{self.seq}"
            slow = self.seq % 6 == 0
            dur = 1.2 if slow else 0.02
            self.pushed.append(biz)
            for side in ("old", "new"):
                jid = f"{biz}-{side}"
                job = {"jid": jid, "queue": q, "jobtype": "T022Job",
                       "args": [biz, dur, "dual", q], "retry": 0}
                try:
                    self.conns[side].push(job)
                except Exception as ex:  # noqa: BLE001
                    log(f"dual writer push error {side}: {ex}")

    def stop(self):
        self.stop_event.set()
        self.join(timeout=10)
        for conn in self.conns.values():
            conn.close()


class Observer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.stop_event = threading.Event()
        self.snaps = []  # (mono, side, {wids})

    def run(self):
        while not self.stop_event.is_set():
            for side in SIDES:
                try:
                    rows = busy_rows(side)
                    self.snaps.append((time.monotonic(), side, {r["wid"] for r in rows}))
                except OSError:
                    pass
            time.sleep(0.25)

    def stop(self):
        self.stop_event.set()
        self.join(timeout=3)

    def gap_violations(self, workers):
        """Wids absent for >1.5s while their process was alive."""
        violations = []
        by_side = {"old": [], "new": []}
        for worker in workers:
            if worker.wid and worker.start_mono:
                by_side[worker.side].append(worker)
        for side, ws in by_side.items():
            snaps = [(t, wids) for (t, s, wids) in self.snaps if s == side]
            for worker in ws:
                alive_start = worker.start_mono + 1.0
                alive_end = worker.exit_mono or (time.monotonic() + 1)
                missing_since = None
                for t, wids in snaps:
                    if t < alive_start or t > alive_end:
                        continue
                    if worker.wid in wids:
                        missing_since = None
                    elif missing_since is None:
                        missing_since = t
                    elif missing_since and t - missing_since > 1.5:
                        violations.append({"worker": worker.name, "wid": worker.wid,
                                            "gap": round(t - missing_since, 2)})
                        break
        return violations


def measure_rate(side, window):
    before = stats_processed(side)
    time.sleep(window)
    after = stats_processed(side)
    return (after - before) / window, before, after


def main():
    report = {"mode": MODE, "run_id": RUN_ID, "state": str(STATE), "checks": checks,
              "metrics": metrics, "timings": {}}
    log(f"T022 drill start mode={MODE} run={RUN_ID} lib={LIB}")

    for side in SIDES:
        flush_broker(side)

    observer = Observer()
    observer.start()

    # ---- Phase 1: baseline fleet on OLD ----------------------------------
    old_fleet = [Worker(role, "old") for role in ROLES]
    for worker in old_fleet:
        worker.start()
    registered = {}
    for worker in old_fleet:
        ident, row = worker.register()
        registered[worker.name] = {"wid": worker.wid, "labels": row["labels"],
                                  "queues": ident.get("queues")}
        log(f"registered {worker.name} wid={worker.wid} labels={row['labels']} queues={ident.get('queues')}")
    report["timings"]["old_fleet_registered_at"] = round(time.monotonic() - start_mono, 1)

    load = LoadWriter()
    load.target = "old"
    load.start()
    time.sleep(2.0)  # warmup
    rate_before, pb, pa = measure_rate("old", BASE_WINDOW)
    report["rate_before_old_per_s"] = round(rate_before, 2)
    report["old_processed_delta"] = pa - pb
    log(f"baseline OLD ack rate={rate_before:.2f}/s (counters {pb}->{pa})")

    # Coverage/range accuracy on the pre-switch fleet from the ledger.
    time.sleep(3.0)
    events = read_ledger()
    role_queues = {r["name"]: r["queues"] for r in ROLES}
    coverage_bad = []
    for ev in events:
        if ev.get("event") == "finish" and ev.get("mode") == "load":
            worker = ev.get("worker", "")
            role = worker.split("-")[0]
            qtag = ev.get("queue_tag")
            if qtag not in role_queues.get(role, []):
                coverage_bad.append({"worker": worker, "qtag": qtag})
    check("pre-switch queue receive ranges match config", not coverage_bad,
          f"violations={coverage_bad[:5]}")
    identity_mismatch = []
    for worker in old_fleet:
        ident = json.loads(worker.identity_path().read_text())
        if ident.get("queues") != worker.role["queues"]:
            identity_mismatch.append({"worker": worker.name,
                                     "launched": worker.role["queues"], "reported": ident.get("queues")})
    check("worker identity files report exact queue ranges", not identity_mismatch, identity_mismatch)

    # ---- Phase 2: dual-write stream + handover to NEW ---------------------
    dual = DualWriter(DUAL_SECONDS)
    dual.start()
    log("dual writer started (same business key to both brokers)")

    new_fleet = [Worker(role, "new") for role in ROLES]
    for worker in new_fleet:
        worker.start()
    for worker in new_fleet:
        ident, row = worker.register()
        registered[worker.name.replace("-new", "-new")] = {"wid": worker.wid,
                                                           "labels": row["labels"],
                                                           "queues": ident.get("queues")}
        log(f"registered {worker.name} wid={worker.wid} labels={row['labels']}")
    report["timings"]["new_fleet_registered_at"] = round(time.monotonic() - start_mono, 1)

    switch_at = time.monotonic()
    load.target = "new"
    report["timings"]["switch_at"] = round(switch_at - start_mono, 1)
    log("primary load switched OLD -> NEW")
    time.sleep(5.0)  # warm the new fleet
    rate_after, nb, na = measure_rate("new", AFTER_WINDOW)
    report["rate_after_new_per_s"] = round(rate_after, 2)
    report["new_processed_delta"] = na - nb
    ratio = rate_after / rate_before if rate_before > 0 else 0
    report["throughput_ratio"] = round(ratio, 3)
    check("healthy production ack rate >= 90% of pre-switch", ratio >= 0.9,
          f"before={rate_before:.2f} after={rate_after:.2f} ratio={ratio:.3f}")

    time.sleep(3.0)
    events = read_ledger()
    coverage_bad_new = []
    new_names = {w.name for w in new_fleet}
    for ev in events:
        if ev.get("event") == "finish" and ev.get("mode") == "load" and ev.get("worker") in new_names:
            role = ev["worker"].split("-")[0]
            if ev.get("queue_tag") not in role_queues.get(role, []):
                coverage_bad_new.append({"worker": ev["worker"], "qtag": ev.get("queue_tag")})
    check("post-switch queue receive ranges match config", not coverage_bad_new,
          f"violations={coverage_bad_new[:5]}")

    # Both brokers kept accepting writes throughout the trial.
    time.sleep(1.0)
    for side in SIDES:
        ok = metrics["push"][side]["ok"]
        err = metrics["push"][side]["err"]
        check(f"{side} broker kept receiving writes", ok >= 200 and err == 0,
              f"ok={ok} err={err}")

    # ---- Phase 3: in-flight slow jobs survive graceful reload -------------
    stopping = [w for w in old_fleet if w.role["name"] in STOP_EARLY]
    pusher = PushConn("old")
    slow_biz = []
    for i in range(8):
        biz = f"switch-slow-{RUN_ID}-{i}"
        slow_biz.append(biz)
        job = {"jid": biz, "queue": "qa", "jobtype": "T022Job",
               "args": [biz, 1.4, "slow-switch", "qa"], "retry": 0}
        pusher.push(job)
    pusher.close()
    log("pushed 8 slow-switch jobs to OLD qa; waiting for stopping roles to take them")

    def slow_taken(evs):
        starts = [e for e in evs if e.get("event") == "start" and e.get("mode") == "slow-switch"
                  and e.get("worker") in {w.name for w in stopping}]
        return len(starts) >= 3

    wait_ledger(slow_taken, 20, "slow jobs taken by stopping roles")
    taken = [e for e in read_ledger() if e.get("event") == "start"
             and e.get("mode") == "slow-switch" and e.get("worker") in {w.name for w in stopping}]
    log(f"stopping roles took {len(taken)} slow jobs: {sorted({e['worker'] for e in taken})}")

    for worker in stopping:
        worker.stop(measure_retire=True)
    slow_finished = wait_ledger(
        lambda evs: sum(1 for e in evs if e.get("event") == "finish"
                        and e.get("mode") == "slow-switch" and e.get("biz") in slow_biz) >= len(slow_biz),
        20, "slow-switch finishes")
    slow_effects = [e for e in slow_finished if e.get("event") == "finish"
                    and e.get("mode") == "slow-switch" and e.get("biz") in slow_biz]
    check("in-flight slow jobs complete once across reload",
          len({e["biz"] for e in slow_effects}) == len(slow_biz) and len(slow_effects) == len(slow_biz),
          f"finish_events={len(slow_effects)} unique={len({e['biz'] for e in slow_effects})}")
    for worker in stopping:
        lat = worker.retire_latency
        report.setdefault("retirement", []).append(
            {"worker": worker.name, "side": worker.side, "wid": worker.wid,
             "latency_s": lat, "killed": worker.killed})
        check(f"retirement <= {RETIRE_LIMIT}s for reloaded {worker.name}",
              lat is not None and lat <= RETIRE_LIMIT, f"latency={lat}")

    # ---- Phase 4: stop writers and verify dual-write exactly-once ---------
    dual.join(timeout=DUAL_SECONDS + 15)
    dual.stop()
    load.stop()
    dual_keys = set(dual.pushed)
    log(f"dual writer pushed {len(dual_keys)} logical keys to both brokers")

    def dual_complete(evs):
        effects = {e.get("biz") for e in evs
                   if e.get("event") == "finish" and e.get("mode") == "dual" and e.get("effect")}
        return dual_keys.issubset(effects)
    wait_ledger(dual_complete, 35, "dual exactly-once completion")
    events = read_ledger()
    dual_effects = [e for e in events if e.get("event") == "finish" and e.get("mode") == "dual" and e.get("effect")]
    effect_by_biz = {}
    for ev in dual_effects:
        effect_by_biz.setdefault(ev["biz"], 0)
        effect_by_biz[ev["biz"]] += 1
    dup_effects = {b: n for b, n in effect_by_biz.items() if n > 1}
    skips = [e for e in events if e.get("event") == "duplicate_skip" and e.get("biz") in dual_keys]
    missing = dual_keys - set(effect_by_biz)
    report["dual"] = {"keys": len(dual_keys), "effects": len(dual_effects),
                      "duplicate_effect_biz": dup_effects, "duplicate_skips": len(skips),
                      "missing": sorted(missing)[:10]}
    check("dual-written business executes exactly once",
          not dup_effects and not missing and len(dual_effects) == len(dual_keys),
          report["dual"])
    check("both dual copies were consumed (fence skips observed)", len(skips) >= 10,
          f"duplicate_skip_events={len(skips)}")

    # ---- Phase 5: final fleet shutdown and retirement timing --------------
    remaining = [w for w in old_fleet if w.role["name"] in KEEP_OLD] + new_fleet
    for worker in remaining:
        worker.stop(measure_retire=True)
    for worker in remaining:
        lat = worker.retire_latency
        report.setdefault("retirement", []).append(
            {"worker": worker.name, "side": worker.side, "wid": worker.wid,
             "latency_s": lat, "killed": worker.killed})
        check(f"retirement <= {RETIRE_LIMIT}s for stopped {worker.name}",
              lat is not None and lat <= RETIRE_LIMIT, f"latency={lat}")

    time.sleep(1.0)
    violations = observer.gap_violations(old_fleet + new_fleet)
    report["false_retirement_gaps"] = violations
    check("no healthy worker disappears while its process is alive", not violations, violations[:5])
    observer.stop()

    # Process/error scan in worker logs.
    log_errors = []
    for worker in old_fleet + new_fleet:
        tail = worker.log_tail()
        for marker in ("Traceback", "uninitialized constant", "SyntaxError", "LoadError"):
            if marker in tail:
                log_errors.append({"worker": worker.name, "marker": marker})
    check("worker logs contain no crash signatures", not log_errors, log_errors[:5])

    report["timings"]["total_s"] = round(time.monotonic() - start_mono, 1)
    report["passed"] = all(c["ok"] for c in checks)
    (STATE / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"T022_REPORT {STATE / 'report.json'}", flush=True)
    print(f"T022_SUMMARY mode={MODE} passed={report['passed']} "
          f"checks={sum(1 for c in checks if c['ok'])}/{len(checks)} "
          f"ratio={report.get('throughput_ratio')}", flush=True)
    if not report["passed"]:
        failed = [c["name"] for c in checks if not c["ok"]]
        print("T022_FAILED_CHECKS " + json.dumps(failed, ensure_ascii=False), flush=True)
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
