#!/usr/bin/env python3
"""Online hotfix rollout proof for R14.

Starts the (fixed) gunicorn service with a PID file, opens one large slow
kernel sendfile download, and while that transfer is in flight sends SIGHUP to
the master (gunicorn's graceful reload). Asserts:

  * the master PID is the same before and after reload and stays alive;
  * the in-flight slow download is delivered completely and byte-exact after
    the reload (the old worker drains it instead of being killed);
  * the reloaded service keeps serving and its access log records the real
    delivered byte count for sendfile responses (the fix's accounting).

Writes hotfix/last-reload-demo.json and exits with the failure count.
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pattern  # noqa: E402

ROOT = "/tmp/lab-reload"
DATA = ROOT + "/data.bin"
EVENTS = ROOT + "/events.jsonl"
READY = ROOT + "/ready"
STOP = ROOT + "/stop"
PAUSE = ROOT + "/pause"

failures = []
checks = 0


def check(cond, label, detail=""):
    global checks
    checks += 1
    print(("ok: " if cond else "FAIL: ") + label +
          (" | " + str(detail)[:300] if detail and not cond else ""),
          flush=True)
    if not cond:
        failures.append({"label": label, "detail": str(detail)[:500]})


def wait_health(port, timeout=40):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 2) as sock:
                sock.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                data = b""
                while b"\r\n\r\n" not in data:
                    part = sock.recv(4096)
                    if not part:
                        break
                    data += part
                if b"200 OK" in data and b'"ok": true' in data:
                    return True
        except OSError:
            pass
        time.sleep(0.25)
    return False


def start_grower(initial_blocks):
    os.makedirs(ROOT, exist_ok=True)
    for name in (READY, STOP, PAUSE, EVENTS):
        try:
            os.remove(name)
        except OSError:
            pass
    env = dict(os.environ, LAB_DATA=DATA, LAB_EVENTS=EVENTS, LAB_READY=READY,
               LAB_PAUSE=PAUSE, LAB_STOP=STOP,
               LAB_INITIAL_BLOCKS=str(initial_blocks),
               LAB_GROW_INTERVAL="0.05", LAB_GROW_BLOCKS="100000")
    out = open(ROOT + "/grower.out", "wb")
    proc = subprocess.Popen([sys.executable, HERE + "/grower.py"], cwd=HERE,
                            env=env, stdout=out, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not os.path.exists(READY):
        if proc.poll() is not None:
            raise RuntimeError("grower failed: "
                               + open(ROOT + "/grower.out", "rb").read()[-1500:].decode("utf-8", "replace"))
        time.sleep(0.05)
    return proc


def start_server(src, port, graceful=60):
    pidfile = ROOT + "/gun.pid"
    errlog = ROOT + "/error.log"
    acclog = ROOT + "/access.log"
    for path in (pidfile, errlog, acclog):
        try:
            os.remove(path)
        except OSError:
            pass
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([src, HERE])
    env["LAB_DATA"] = DATA
    env["LAB_EVENTS"] = EVENTS
    cmd = [sys.executable, "-m", "gunicorn", "scenario_app:app",
           "--bind", "127.0.0.1:%d" % port,
           "--worker-class", "gthread", "--workers", "1", "--threads", "8",
           "--worker-connections", "32", "--timeout", "120",
           "--keep-alive", "5", "--graceful-timeout", str(graceful),
           "--pid", pidfile, "--access-logfile", acclog,
           "--error-logfile", errlog, "--log-level", "info", "--chdir", HERE]
    out = open(ROOT + "/gunicorn.out", "wb")
    proc = subprocess.Popen(cmd, cwd=HERE, env=env, stdout=out,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    if not wait_health(port):
        raise RuntimeError("server not ready: "
                           + open(errlog, "rb").read()[-2500:].decode("utf-8", "replace"))
    pid = int(open(pidfile).read().strip())
    return {"proc": proc, "pidfile": pidfile, "pid": pid,
            "errlog": errlog, "acclog": acclog}


def worker_pids(master_pid):
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            stat = open("/proc/%s/stat" % name).read()
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
            if ppid == master_pid:
                pids.append(int(name))
        except (OSError, ValueError, IndexError):
            pass
    return pids


class SlowDownload(threading.Thread):
    def __init__(self, port, length, pace_bytes, pace_sleep, hup_after):
        super().__init__(daemon=True)
        self.port = port
        self.length = length
        self.pace_bytes = pace_bytes
        self.pace_sleep = pace_sleep
        self.hup_after = hup_after
        self.got = 0
        self.body = bytearray()
        self.headers = b""
        self.error = None
        self.hup_barrier = threading.Event()
        self.finished = threading.Event()
        self.status = None

    def run(self):
        sock = None
        try:
            sock = socket.create_connection(("127.0.0.1", self.port), 30)
            sock.settimeout(120)
            req = ("GET /range HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   "Connection: close\r\n"
                   "Range: bytes=0-%d\r\nX-Mode: kernel\r\n\r\n"
                   % (self.length - 1))
            sock.sendall(req.encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                part = sock.recv(65536)
                if not part:
                    break
                buf += part
            head, _, rest = buf.partition(b"\r\n\r\n")
            self.headers = head
            self.status = head.split(b"\r\n")[0].decode("latin-1")
            self.body.extend(rest)
            self.got += len(rest)
            while len(self.body) < self.length:
                want = min(self.pace_bytes, self.length - len(self.body))
                part = sock.recv(want)
                if not part:
                    break
                self.body.extend(part)
                self.got += len(part)
                if self.got >= self.hup_after and not self.hup_barrier.is_set():
                    self.hup_barrier.set()
                time.sleep(self.pace_sleep)
        except Exception as exc:  # noqa: BLE001
            self.error = repr(exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self.hup_barrier.set()
            self.finished.set()


def fast_request(port, length=262144):
    sock = socket.create_connection(("127.0.0.1", port), 10)
    sock.settimeout(30)
    try:
        sock.sendall(("GET /range HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                      "Range: bytes=0-%d\r\nX-Mode: kernel\r\n\r\n"
                      % (length - 1)).encode())
        data = b""
        while b"\r\n\r\n" not in data:
            part = sock.recv(65536)
            if not part:
                break
            data += part
        head, _, body = data.partition(b"\r\n\r\n")
        while len(body) < length:
            part = sock.recv(131072)
            if not part:
                break
            body += part
        return head.decode("latin-1"), bytes(body)
    finally:
        sock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="/work")
    ap.add_argument("--port", type=int, default=18095)
    ap.add_argument("--mib", type=int, default=16)
    args = ap.parse_args()

    # The grower counts 64 KiB blocks; pre-create enough so the requested
    # interval is fully present at acceptance (1 MiB == 16 blocks) with margin.
    initial_blocks = (args.mib + 4) * 16
    length = args.mib * 1024 * 1024
    grower = start_grower(initial_blocks)
    server = None
    report = {"checks": 0, "failures": []}
    try:
        server = start_server(args.src, args.port)
        pid_before = server["pid"]
        check(os.path.exists("/proc/%d" % pid_before), "master PID alive at start", pid_before)
        old_workers = worker_pids(pid_before)
        check(len(old_workers) >= 1, "one worker forked", old_workers)
        print("master=%d workers=%s initial_blocks=%d"
              % (pid_before, old_workers, initial_blocks), flush=True)

        dl = SlowDownload(args.port, length, 512 * 1024, 0.05, 2 * 1024 * 1024)
        dl.start()
        if not dl.hup_barrier.wait(30):
            check(False, "slow download reached reload point", "got=%d" % dl.got)
        else:
            check(dl.got >= 2 * 1024 * 1024 and not dl.finished.is_set(),
                  "in-flight download past 2MiB and still streaming before HUP",
                  "got=%d finished=%s" % (dl.got, dl.finished.is_set()))

        hup_t = time.monotonic()
        os.kill(pid_before, signal.SIGHUP)
        print("SIGHUP sent to master %d at %.2f (download got %d)"
              % (pid_before, hup_t, dl.got), flush=True)

        # pidfile must keep naming the same master PID
        same_pid = False
        for _ in range(100):
            try:
                if int(open(server["pidfile"]).read().strip()) == pid_before:
                    same_pid = True
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        check(same_pid, "pidfile still names the same master PID after HUP",
              open(server["pidfile"]).read() if os.path.exists(server["pidfile"]) else "missing")
        check(os.path.exists("/proc/%d" % pid_before), "master process survives HUP", pid_before)

        # wait for a new worker to boot and the service to be healthy again
        new_worker = None
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            wps = worker_pids(pid_before)
            newer = [p for p in wps if p not in old_workers]
            if newer and wait_health(args.port, timeout=5):
                new_worker = newer[0]
                break
            time.sleep(0.5)
        check(new_worker is not None, "new worker booted after reload",
              "workers=%s old=%s" % (worker_pids(pid_before), old_workers))
        check(wait_health(args.port, timeout=15), "service healthy after reload")

        # The in-flight transfer must finish byte-exact against the interval
        # the response actually declared at acceptance.
        slow_logged_length = str(length)
        if not dl.finished.wait(90):
            check(False, "slow download finished after reload", "timeout got=%d" % dl.got)
        else:
            check(dl.error is None, "slow download had no client error", dl.error)
            check(dl.status and dl.status.startswith("HTTP/1.1 206"),
                  "in-flight response was 206", dl.status)
            resp_headers = {}
            for line in dl.headers.split(b"\r\n")[1:]:
                key, _, value = line.partition(b":")
                resp_headers[key.strip().lower().decode("latin-1")] = \
                    value.strip().decode("latin-1")
            declared_cl = int(resp_headers.get("content-length", "-1"))
            content_range = resp_headers.get("content-range", "")
            check(declared_cl == length,
                  "declared Content-Length is the requested interval",
                  "cl=%s requested=%d cr=%s" % (declared_cl, length, content_range))
            check(len(dl.body) == declared_cl,
                  "in-flight body length == declared length",
                  "got=%d declared=%d" % (len(dl.body), declared_cl))
            start = 0
            if content_range.startswith("bytes "):
                span = content_range.split(" ", 1)[1].split("/", 1)[0]
                start = int(span.split("-", 1)[0])
            with open(DATA, "rb") as handle:
                handle.seek(start)
                expected = handle.read(declared_cl)
            check(bytes(dl.body) == expected,
                  "in-flight body byte-exact against the agreed offsets",
                  "start=%d len=%d" % (start, declared_cl))
            slow_logged_length = str(declared_cl)

        # A fresh request after reload: fixed accounting must appear in access log.
        head, body = fast_request(args.port)
        check(len(body) == 262144 and body == pattern.expected_slice(0, 262144),
              "post-reload regular download exact", len(body))
        time.sleep(1.0)
        access = open(server["acclog"], "r", encoding="utf-8", errors="replace").read()
        range_lines = [ln for ln in access.splitlines() if "/range" in ln]
        check(bool(range_lines), "access log records /range requests", len(range_lines))
        # Default format: ... "GET /range HTTP/1.1" 206 <body-bytes> "ref" "ua".
        # The body-bytes atom is resp.sent, which the sendfile path now accounts.
        import re
        logged_bytes = []
        for line in range_lines:
            match = re.search(r'"[^"]*"\s+(\d{3})\s+(\d+|-)\s', line)
            if match:
                logged_bytes.append((match.group(1), match.group(2), line))
        fast_logged = [item for item in logged_bytes
                       if item[0] == "206" and item[1] == "262144"]
        check(bool(fast_logged), "access log reports real sendfile byte count (fix)",
              [(s, b) for s, b, _ in logged_bytes[-4:]])
        slow_logged = [item for item in logged_bytes
                      if item[0] == "206" and item[1] == slow_logged_length]
        check(bool(slow_logged),
              "in-flight %s-byte download completed and logged on the old worker"
              % slow_logged_length,
              [(s, b) for s, b, _ in logged_bytes[-4:]])

        check(os.path.exists("/proc/%d" % pid_before), "master PID still alive at end", pid_before)
    finally:
        if server is not None:
            try:
                os.kill(server["pid"], signal.SIGTERM)
            except OSError:
                pass
            try:
                server["proc"].wait(timeout=25)
            except subprocess.TimeoutExpired:
                server["proc"].kill()
        try:
            open(STOP, "w").close()
        except OSError:
            pass
        try:
            grower.wait(timeout=10)
        except subprocess.TimeoutExpired:
            grower.kill()

    report = {"checks": checks, "failures": failures}
    with open(HERE + "/last-reload-demo.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print("RELOAD_DEMO " + json.dumps({"checks": checks, "failed": len(failures)}), flush=True)
    if failures:
        print("FAILURES " + json.dumps(failures[:10], ensure_ascii=False), flush=True)
    return min(125, len(failures))


if __name__ == "__main__":
    sys.exit(main())
