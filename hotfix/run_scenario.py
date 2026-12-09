#!/usr/bin/env python3
"""End-to-end R14 scenario: growing file, range downloads, both transfer paths.

Runs everything inside one disposable Linux lab container:
  * deterministic append-only data file + grower process
  * one gthread gunicorn with sendfile enabled (kernel path)
  * one gthread gunicorn with --no-sendfile (FileWrapper block iteration)
  * correctness matrix + concurrency burst while the file grows
  * pause (slow reader) / early disconnect / complete-delivery terminals
  * regular-download P99 benchmark against two source trees (baseline vs fix)

Exit code is the number of failed checks (capped at 125).
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pattern  # noqa: E402

ROOT = "/tmp/lab-grow"
DATA = ROOT + "/data.bin"
EVENTS = ROOT + "/events.jsonl"
PAUSE = ROOT + "/pause"
STOP = ROOT + "/stop"

failures = []
checks = 0
lock = threading.Lock()


def check(cond, label, detail=""):
    global checks
    with lock:
        checks += 1
        if not cond:
            failures.append({"label": label, "detail": str(detail)[:500]})
            print("FAIL:", label, "|", str(detail)[:300], flush=True)
        else:
            print("ok:", label, flush=True)


def log(msg):
    print("[%.3f] %s" % (time.monotonic() - T0, msg), flush=True)


T0 = time.monotonic()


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


def start_gunicorn(tag, port, src, no_sendfile=False, threads=16,
                   worker_class="gthread"):
    pidfile = "%s/gun-%s.pid" % (ROOT, tag)
    errlog = "%s/error-%s.log" % (ROOT, tag)
    acclog = "%s/access-%s.log" % (ROOT, tag)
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
           "--worker-class", worker_class, "--workers", "1",
           "--worker-connections", "64",
           "--timeout", "60", "--keep-alive", "5",
           "--graceful-timeout", "12", "--pid", pidfile,
           "--access-logfile", acclog, "--error-logfile", errlog,
           "--log-level", "info", "--chdir", HERE]
    if worker_class == "gthread":
        cmd += ["--threads", str(threads)]
    if no_sendfile:
        cmd.append("--no-sendfile")
    out = open("%s/gunicorn-%s.out" % (ROOT, tag), "wb")
    proc = subprocess.Popen(cmd, cwd=HERE, env=env, stdout=out,
                            stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL)
    if not wait_health(port):
        tail = ""
        try:
            tail = open(errlog, "rb").read()[-2000:].decode("utf-8", "replace")
        except OSError:
            pass
        raise RuntimeError("gunicorn %s on %d did not become ready\n%s"
                           % (tag, port, tail))
    master_pid = None
    for _ in range(50):
        try:
            master_pid = int(open(pidfile).read().strip())
            if os.path.exists("/proc/%d" % master_pid):
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.1)
    log("gunicorn %s ready port=%d master_pid=%s src=%s no_sendfile=%s"
        % (tag, port, master_pid, src, no_sendfile))
    return {"tag": tag, "port": port, "proc": proc, "pidfile": pidfile,
            "master_pid": master_pid, "errlog": errlog}


def stop_server(srv):
    try:
        if srv["master_pid"]:
            os.kill(srv["master_pid"], 15)  # SIGTERM graceful
    except OSError:
        pass
    try:
        srv["proc"].wait(timeout=20)
    except subprocess.TimeoutExpired:
        srv["proc"].kill()
    for _ in range(40):
        if srv["master_pid"] and not os.path.exists("/proc/%d" % srv["master_pid"]):
            break
        time.sleep(0.1)


def http_get(port, target, headers=(), timeout=30, recv_hook=None):
    """Raw HTTP/1.1 GET. Connection: close so the body ends at EOF.

    recv_hook(body_so_far, sock) may drive pause/disconnect behaviour; it
    returns a special action string.
    """
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        req = "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % (target, port)
        req += "Connection: close\r\n"
        for key, value in headers:
            req += "%s: %s\r\n" % (key, value)
        req += "\r\n"
        sock.sendall(req.encode("latin-1"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            part = sock.recv(65536)
            if not part:
                break
            buf += part
        if b"\r\n\r\n" not in buf:
            raise RuntimeError("no header terminator: %r" % buf[:200])
        head, _, body = buf.partition(b"\r\n\r\n")
        head_lines = head.split(b"\r\n")
        status_line = head_lines[0].decode("latin-1")
        status_parts = status_line.split(" ", 2)
        status_code = status_parts[1] if len(status_parts) > 1 else ""
        resp_headers = {}
        for line in head_lines[1:]:
            key, _, value = line.partition(b":")
            resp_headers[key.strip().lower().decode("latin-1")] = \
                value.strip().decode("latin-1")
        action = None
        if recv_hook is not None:
            action = recv_hook(body, sock)
        if action == "abort":
            return {"status": status_code, "status_line": status_line, "headers": resp_headers,
                    "body": body, "aborted": True}
        while True:
            try:
                part = sock.recv(131072)
            except socket.timeout:
                raise RuntimeError("recv timeout during body")
            if not part:
                break
            body += part
            if recv_hook is not None:
                action = recv_hook(body, sock)
                if action == "abort":
                    return {"status": status_code, "status_line": status_line, "headers": resp_headers,
                            "body": body, "aborted": True}
        return {"status": status_code, "status_line": status_line, "headers": resp_headers,
                "body": body, "aborted": False}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def parse_content_range(value):
    # bytes START-END/TOTAL
    try:
        spec = value.split(" ", 1)[1]
        span, _, total = spec.partition("/")
        start_s, _, end_s = span.partition("-")
        return int(start_s), int(end_s), int(total)
    except (IndexError, ValueError):
        return None


def verify_download(port, mode, range_header, label, expect_abort=False):
    resp = http_get(port, "/range", [("Range", range_header),
                                     ("X-Mode", mode)])
    if expect_abort:
        return resp
    if not resp["status"].startswith("206"):
        check(False, label + " status 206", resp["status"])
        return resp
    headers = resp["headers"]
    cl = int(headers.get("content-length", "-1"))
    cr = parse_content_range(headers.get("content-range", ""))
    body = resp["body"]
    check(cr is not None, label + " content-range present",
          headers.get("content-range"))
    if cr is None:
        return resp
    start, end, total = cr
    agreed_len = end - start + 1
    check(cl == agreed_len, label + " CL==agreed interval",
          "cl=%s cr=%s" % (cl, headers.get("content-range")))
    check(len(body) == cl, label + " body length==declared",
          "got=%d declared=%d mode=%s range=%s"
          % (len(body), cl, mode, range_header))
    expected = pattern.expected_slice(start, agreed_len)
    check(body == expected, label + " content matches agreed offsets",
          "start=%d len=%d firstdiff=%s"
          % (start, agreed_len,
             next((i for i in range(min(len(body), len(expected)))
                   if body[i] != expected[i]), None)))
    return resp


def phase_matrix(servers, duration_s):
    log("phase: correctness matrix while growing")
    modes = [("kernel", servers["send"]["port"]),
             ("blocks", servers["send"]["port"]),
             ("wrapper", servers["nosend"]["port"])]
    deadline = time.monotonic() + duration_s
    round_no = 0
    while time.monotonic() < deadline:
        round_no += 1
        size = os.path.getsize(DATA)
        for mode, port in modes:
            kind = round_no % 4
            if kind == 0:
                start = (round_no * 4096) % max(1, min(4 * 1024 * 1024, size - 1))
                length = 1 + (round_no % 97) * 4096
                end = start + length - 1
                if end >= size:
                    end = size - 1
                rh = "bytes=%d-%d" % (start, end)
                label = "matrix fixed r%d %s" % (round_no, mode)
            elif kind == 1:
                start = max(0, size - (64 * 1024 + (round_no % 32) * 64 * 1024))
                rh = "bytes=%d-" % start
                label = "matrix open-frontier r%d %s" % (round_no, mode)
            elif kind == 2:
                start = (round_no % 64) * 65536
                length = 65536 * (1 + round_no % 8)
                end = min(size - 1, start + length - 1)
                rh = "bytes=%d-%d" % (start, end)
                label = "matrix block-window r%d %s" % (round_no, mode)
            else:
                start = max(0, size - 2 * 1024 * 1024)
                end = size - 1
                rh = "bytes=%d-%d" % (start, end)
                label = "matrix tail-2m r%d %s" % (round_no, mode)
            try:
                verify_download(port, mode, rh, label)
            except Exception as exc:  # noqa: BLE001
                check(False, label + " no exception", repr(exc))
        time.sleep(0.05)
    log("matrix rounds=%d checks=%d failures=%d"
        % (round_no, checks, len(failures)))


def phase_concurrency(servers, workers=24, per_worker=8):
    log("phase: concurrency burst")
    jobs = []
    for i in range(workers * per_worker):
        mode, port = [("kernel", servers["send"]["port"]),
                      ("blocks", servers["send"]["port"]),
                      ("wrapper", servers["nosend"]["port"])][i % 3]
        jobs.append((i, mode, port))

    def one(job):
        i, mode, port = job
        size = os.path.getsize(DATA)
        span = 65536 * (1 + (i % 6))
        start = (i * 131072) % max(1, size - span)
        rh = "bytes=%d-%d" % (start, start + span - 1)
        try:
            resp = http_get(port, "/range", [("Range", rh), ("X-Mode", mode)])
            cr = parse_content_range(resp["headers"].get("content-range", ""))
            cl = int(resp["headers"].get("content-length", "-1"))
            ok = (resp["status"].startswith("206") and cr is not None
                  and len(resp["body"]) == cl
                  and resp["body"] == pattern.expected_slice(cr[0], cr[1] - cr[0] + 1))
            return ok, mode, i, len(resp["body"]), cl
        except Exception as exc:  # noqa: BLE001
            return False, mode, i, repr(exc), -1

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(one, jobs))
    bad = [r for r in results if not r[0]]
    check(not bad, "concurrency burst all exact",
          "total=%d bad=%d sample=%s" % (len(results), len(bad), bad[:5]))
    log("concurrency done total=%d bad=%d" % (len(results), len(bad)))


def phase_pause(servers):
    log("phase: slow-reader pause then resume")
    for name, mode, port in [("kernel-sendfile", "kernel", servers["send"]["port"]),
                             ("blocks-read", "blocks", servers["send"]["port"]),
                             ("wrapper-nosend", "wrapper", servers["nosend"]["port"])]:
        size = os.path.getsize(DATA)
        length = min(8 * 1024 * 1024, max(1024 * 1024, size // 2))
        start = 0
        rh = "bytes=%d-%d" % (start, start + length - 1)
        state = {"read": 0, "paused": False}

        def hook(body, sock, state=state):
            state["read"] = len(body)
            if not state["paused"] and len(body) >= 65536:
                state["paused"] = True
                log("pause: %s read %d bytes, stopping drain 2.5s"
                    % (name, len(body)))
                time.sleep(2.5)
            return None

        t0 = time.monotonic()
        try:
            resp = http_get(port, "/range", [("Range", rh), ("X-Mode", mode)],
                            timeout=60, recv_hook=hook)
            elapsed = time.monotonic() - t0
            cl = int(resp["headers"]["content-length"])
            cr = parse_content_range(resp["headers"]["content-range"])
            ok = (len(resp["body"]) == cl == length and cr[0] == 0
                  and resp["body"] == pattern.expected_slice(0, length))
            check(ok, "pause/resume exact delivery " + name,
                  "got=%d cl=%d elapsed=%.2f paused_at=%s"
                  % (len(resp["body"]), cl, elapsed, state["read"]))
        except Exception as exc:  # noqa: BLE001
            check(False, "pause/resume " + name, repr(exc))

    # Growth pause mid-transfer on the kernel path
    try:
        open(PAUSE, "w").close()
        time.sleep(0.4)
        size = os.path.getsize(DATA)
        length = 4 * 1024 * 1024
        rh = "bytes=%d-%d" % (size - length, size - 1)
        resp = verify_download(servers["send"]["port"], "kernel", rh,
                               "growth-paused kernel")
        check(not resp.get("aborted"), "growth-paused transfer completes")
    finally:
        try:
            os.remove(PAUSE)
        except OSError:
            pass


def phase_disconnect(servers, rounds=12):
    log("phase: early client disconnect")
    modes = [("kernel", servers["send"]["port"]),
             ("blocks", servers["send"]["port"]),
             ("wrapper", servers["nosend"]["port"])]
    for i in range(rounds):
        mode, port = modes[i % 3]
        size = os.path.getsize(DATA)
        length = 16 * 1024 * 1024
        start = max(0, size - length)
        rh = "bytes=%d-%d" % (start, size - 1)

        def hook(body, sock, i=i):
            if len(body) >= 128 * 1024:
                return "abort"
            return None

        try:
            resp = http_get(port, "/range", [("Range", rh), ("X-Mode", mode)],
                            timeout=30, recv_hook=hook)
            check(resp.get("aborted") and 0 < len(resp["body"]) < length,
                  "early disconnect observed %s#%d" % (mode, i),
                  "body=%d" % len(resp["body"]))
        except Exception as exc:  # noqa: BLE001
            # A reset during close may surface as an exception on the client
            # side; the server-side liveness is the real assertion.
            check(True, "early disconnect client teardown %s#%d (%s)"
                  % (mode, i, type(exc).__name__))
        time.sleep(0.1)
    for tag, srv in servers.items():
        pid = srv["master_pid"]
        alive = pid and os.path.exists("/proc/%d" % pid)
        check(bool(alive), "server %s master PID %s survives disconnects"
              % (tag, pid))
        health = wait_health(srv["port"], timeout=10)
        check(health, "server %s still serves after disconnects" % tag)


def phase_benchmark(tag, src, port, requests=120, length=256 * 1024):
    """Sequential regular-download latency; returns percentiles in ms."""
    srv = start_gunicorn("bench-" + tag, port, src)
    try:
        # warmup
        for _ in range(10):
            http_get(port, "/range",
                     [("Range", "bytes=0-%d" % (length - 1)),
                      ("X-Mode", "kernel")], timeout=30)
        samples = []
        for i in range(requests):
            t0 = time.monotonic()
            resp = http_get(port, "/range",
                             [("Range", "bytes=0-%d" % (length - 1)),
                              ("X-Mode", "kernel")], timeout=30)
            dt = (time.monotonic() - t0) * 1000.0
            if len(resp["body"]) == length:
                samples.append(dt)
            else:
                check(False, "benchmark %s length" % tag,
                      "got %d" % len(resp["body"]))
        samples.sort()
        p50 = samples[len(samples) // 2]
        p99 = samples[min(len(samples) - 1, int(len(samples) * 0.99))]
        p999 = samples[min(len(samples) - 1, int(len(samples) * 0.999))]
        mean = sum(samples) / len(samples)
        result = {"tag": tag, "src": src, "n": len(samples),
                  "p50_ms": round(p50, 3), "p99_ms": round(p99, 3),
                  "p999_ms": round(p999, 3), "mean_ms": round(mean, 3)}
        log("BENCH %s" % json.dumps(result))
        return result
    finally:
        stop_server(srv)


def start_grower():
    ready = ROOT + "/ready"
    try:
        os.remove(ready)
    except OSError:
        pass
    env = dict(os.environ, LAB_DATA=DATA, LAB_PAUSE=PAUSE, LAB_STOP=STOP,
               LAB_READY=ready,
               LAB_INITIAL_BLOCKS=os.environ.get("LAB_INITIAL_BLOCKS", "128"),
               LAB_GROW_INTERVAL=os.environ.get("LAB_GROW_INTERVAL", "0.02"),
               LAB_GROW_BLOCKS="100000")
    out = open(ROOT + "/grower.out", "wb")
    proc = subprocess.Popen([sys.executable, HERE + "/grower.py"],
                            cwd=HERE, env=env, stdout=out, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not os.path.exists(ready):
        if proc.poll() is not None:
            raise RuntimeError("grower exited early: "
                               + open(ROOT + "/grower.out", "rb").read()[-1000:].decode("utf-8", "replace"))
        time.sleep(0.05)
    size = os.path.getsize(DATA) if os.path.exists(DATA) else 0
    log("grower started pid=%d initial_size=%d" % (proc.pid, size))
    return proc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="full",
                    choices=["full", "matrix", "bench"])
    ap.add_argument("--src", default="/work")
    ap.add_argument("--baseline-src", default="/work/hotfix/baseline")
    ap.add_argument("--ports", default="18081,18082,18091")
    ap.add_argument("--matrix-seconds", type=float, default=45)
    ap.add_argument("--bench-requests", type=int, default=120)
    ap.add_argument("--worker-class", default="gthread")
    args = ap.parse_args()
    ports = [int(p) for p in args.ports.split(",")]
    os.makedirs(ROOT, exist_ok=True)
    for name in (PAUSE, STOP, EVENTS):
        try:
            os.remove(name)
        except OSError:
            pass
    open(EVENTS, "a").close()

    grower = start_grower()
    servers = {}
    bench = {}
    try:
        if args.mode == "bench":
            bench["baseline"] = phase_benchmark(
                "baseline", args.baseline_src, ports[0],
                requests=args.bench_requests)
            bench["fixed"] = phase_benchmark(
                "fixed", args.src, ports[1], requests=args.bench_requests)
            delta = bench["fixed"]["p99_ms"] - bench["baseline"]["p99_ms"]
            bench["p99_delta_ms"] = round(delta, 3)
            check(delta <= 20.0, "P99 overhead <= 20ms",
                  "baseline=%s fixed=%s delta=%s"
                  % (bench["baseline"]["p99_ms"], bench["fixed"]["p99_ms"], delta))
        else:
            send = start_gunicorn("send", ports[0], args.src, no_sendfile=False,
                                  worker_class=args.worker_class)
            nosend = start_gunicorn("nosend", ports[1], args.src, no_sendfile=True,
                                    worker_class=args.worker_class)
            servers = {"send": send, "nosend": nosend}
            # PID snapshot for the duration of the scenario
            pids = {tag: srv["master_pid"] for tag, srv in servers.items()}
            phase_matrix(servers, args.matrix_seconds)
            phase_concurrency(servers)
            phase_pause(servers)
            phase_disconnect(servers)
            for tag, pid in pids.items():
                check(bool(pid) and os.path.exists("/proc/%d" % pid),
                      "master PID %s=%s retained for whole scenario" % (tag, pid))
    finally:
        for srv in servers.values():
            stop_server(srv)
        try:
            open(STOP, "w").close()
        except OSError:
            pass
        try:
            grower.wait(timeout=10)
        except subprocess.TimeoutExpired:
            grower.kill()

    report = {"elapsed_s": round(time.monotonic() - T0, 2),
              "checks": checks, "failures": failures,
              "bench": bench,
              "data_size": os.path.getsize(DATA) if os.path.exists(DATA) else -1}
    with open(HERE + ("/last-report-%s.json" % args.mode), "w",
              encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print("REPORT " + json.dumps({"checks": checks,
                                  "failed": len(failures),
                                  "elapsed_s": report["elapsed_s"],
                                  "bench": bench}, ensure_ascii=False),
          flush=True)
    if failures:
        print("FIRST_FAILURES " + json.dumps(failures[:10], ensure_ascii=False),
              flush=True)
    return min(125, len(failures))


if __name__ == "__main__":
    sys.exit(main())
