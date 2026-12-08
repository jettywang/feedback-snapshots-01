#!/usr/bin/env python3
"""Double access-log rotation handoff verification for Gunicorn.

Drives a live gunicorn (the worktree source at GUNICORN_SRC, default /work)
with uniquely-numbered requests plus long-lived streaming responses across
two renames + two SIGUSR1 rotations, then reconciles:

  * every HTTP-200 request id appears exactly once in the three log files
    (current access.log + access.log.1 + access.log.2);
  * strace write() records carrying the ids agree with the log file that
    contains the line (pid/fd/path/time boundary reconciliation);
  * every old (archived) inode write handle is released by all gunicorn
    processes after convergence;
  * every streaming response delivers its full ordered chunk sequence;
  * (perf phase) rotation-induced request stalls stay under 200 ms.

Stdlib only. Designed to run inside the Linux lab via
  python3 .feedback/rotation/scenario.py --phase all --tag baseline
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

SRC = os.environ.get("GUNICORN_SRC", "/work")
ID_RE = re.compile(rb'"(?:GET|POST) /(?:r|s)/(\d+)(?:\?[^"]*)? HTTP/1\.[01]"')
ID_RE_TEXT = re.compile(r'"(?:GET|POST) /(?:r|s)/(\d+)(?:\?[^"]*)? HTTP/1\.[01]"')
MARKER_RE = re.compile(r"^(\d+):(\d{4})$")


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1 client (Connection: close, chunked decoding)
# ---------------------------------------------------------------------------

class HttpResponse:
    def __init__(self):
        self.status = 0
        self.reason = ""
        self.headers = {}
        self.body = b""
        self.error = None
        self.t_start = 0.0
        self.t_end = 0.0


def _recv_until(sock, deadline, terminator):
    data = b""
    while terminator not in data:
        timeout = max(0.05, deadline - time.monotonic())
        sock.settimeout(timeout)
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            raise TimeoutError("read timeout waiting for %r" % terminator)
        if not chunk:
            break
        data += chunk
        if len(data) > 64 * 1024 * 1024:
            raise RuntimeError("response too large")
    return data


def http_get(host, port, path, timeout=30.0):
    """Perform one GET; read the full body until close / content-length / chunk end."""
    resp = HttpResponse()
    resp.t_start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(
            ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n"
             % (path, host, port)).encode("ascii")
        )
        head = _recv_until(sock, time.monotonic() + timeout, b"\r\n\r\n")
        if b"\r\n\r\n" not in head:
            raise RuntimeError("truncated response head: %r" % head[:200])
        head_bytes, leftover = head.split(b"\r\n\r\n", 1)
        lines = head_bytes.split(b"\r\n")
        status_parts = lines[0].decode("latin1").split(" ", 2)
        resp.status = int(status_parts[1]) if len(status_parts) > 1 else 0
        resp.reason = status_parts[2] if len(status_parts) > 2 else ""
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                resp.headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()

        body = leftover
        te = resp.headers.get("transfer-encoding", "").lower()
        cl = resp.headers.get("content-length")
        if "chunked" in te:
            body = _read_chunked(sock, body, time.monotonic() + timeout)
        elif cl is not None:
            need = int(cl)
            while len(body) < need:
                chunk = sock.recv(min(65536, need - len(body)))
                if not chunk:
                    break
                body += chunk
            body = body[:need]
        else:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        resp.body = body
    except Exception as exc:  # noqa: BLE001 - recorded per request
        resp.error = "%s: %s" % (type(exc).__name__, exc)
    finally:
        resp.t_end = time.monotonic()
        try:
            sock.close()
        except OSError:
            pass
    return resp


def _read_chunked(sock, initial, deadline):
    data = initial
    out = b""
    while True:
        while b"\r\n" not in data:
            data += sock.recv(65536)
        size_line, data = data.split(b"\r\n", 1)
        try:
            size = int(size_line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            raise RuntimeError("bad chunk size line %r" % size_line)
        if size == 0:
            break
        while len(data) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError("connection closed inside chunk")
            data += chunk
        out += data[:size]
        data = data[size + 2:]
    return out


# ---------------------------------------------------------------------------
# Traffic
# ---------------------------------------------------------------------------

class IdSource:
    def __init__(self):
        self.next_id = 1
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            value = self.next_id
            self.next_id += 1
            return value


class Traffic:
    def __init__(self, host, port, concurrency, stop_event):
        self.host = host
        self.port = port
        self.concurrency = concurrency
        self.stop_event = stop_event
        self.ids = IdSource()
        self.quick = []          # dicts: id, status, ok, latency_ms, err, t_start
        self.quick_lock = threading.Lock()
        self.streams = []        # dicts: id, ok, chunks_seen, chunks_total, err, duration_s
        self.stream_lock = threading.Lock()
        self.threads = []

    def _quick_worker(self):
        while not self.stop_event.is_set():
            rid = self.ids.take()
            path = "/r/%d" % rid
            resp = http_get(self.host, self.port, path, timeout=30)
            latency_ms = (resp.t_end - resp.t_start) * 1000.0
            ok = (resp.status == 200 and resp.error is None
                  and resp.body == ("req-%d\n" % rid).encode("ascii"))
            record = dict(id=rid, kind="r", status=resp.status, ok=ok,
                          latency_ms=round(latency_ms, 3),
                          t_start=resp.t_start, t_end=resp.t_end,
                          err=resp.error)
            with self.quick_lock:
                self.quick.append(record)

    def start_quick(self):
        for _ in range(self.concurrency):
            thread = threading.Thread(target=self._quick_worker, daemon=True)
            thread.start()
            self.threads.append(thread)

    def start_stream(self, chunks=40, delay=0.12, label=""):
        sid = self.ids.take()
        thread = threading.Thread(
            target=self._stream_worker, args=(sid, chunks, delay, label),
            daemon=True)
        thread.start()
        self.threads.append(thread)
        return sid, thread

    def _stream_worker(self, sid, chunks, delay, label):
        path = "/s/%d?n=%d&d=%.3f" % (sid, chunks, delay)
        resp = http_get(self.host, self.port, path, timeout=max(60, chunks * delay + 30))
        seen = []
        order_ok = True
        for line in resp.body.splitlines():
            match = MARKER_RE.match(line.decode("ascii", "replace"))
            if match and int(match.group(1)) == sid:
                seen.append(int(match.group(2)))
        expected = list(range(chunks))
        continuity_ok = seen == expected
        ok = (resp.status == 200 and resp.error is None and continuity_ok
              and len(seen) == chunks)
        record = dict(id=sid, kind="s", label=label, status=resp.status, ok=ok,
                      chunks_total=chunks, chunks_seen=len(seen),
                      order_ok=order_ok and continuity_ok,
                      duration_s=round(resp.t_end - resp.t_start, 3),
                      latency_ms=round((resp.t_end - resp.t_start) * 1000.0, 3),
                      err=resp.error or ("missing chunks" if not continuity_ok else None))
        with self.stream_lock:
            self.streams.append(record)
        return record

    def stop_and_join(self, join_timeout=60):
        self.stop_event.set()
        deadline = time.monotonic() + join_timeout
        for thread in list(self.threads):
            remaining = max(0.1, deadline - time.monotonic())
            thread.join(timeout=remaining)

    def counts(self):
        with self.quick_lock:
            q = list(self.quick)
        with self.stream_lock:
            s = list(self.streams)
        return q, s


# ---------------------------------------------------------------------------
# Process / fd introspection
# ---------------------------------------------------------------------------

def gunicorn_pids(master_pid):
    """Return master + all descendant pids (workers) via /proc ppid chain."""
    ppid_of = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(errors="replace")
        except OSError:
            continue
        close = stat.rfind(")")
        if close < 0:
            continue
        fields = stat[close + 2:].split()
        try:
            ppid_of[int(entry.name)] = int(fields[1])
        except (IndexError, ValueError):
            continue
    pids = {master_pid}
    for _ in range(16):
        grown = False
        for pid, ppid in ppid_of.items():
            if ppid in pids and pid not in pids:
                pids.add(pid)
                grown = True
        if not grown:
            break
    return sorted(pids)


def log_inode_map(wd):
    mapping = {}
    for name in ("access.log", "access.log.1", "access.log.2"):
        path = wd / name
        if path.exists():
            st = os.stat(path)
            mapping[name] = (st.st_dev, st.st_ino, path.stat().st_size)
    return mapping


def scan_log_fds(pids, inode_map):
    """Return holdings of log-generation inodes by gunicorn processes."""
    wanted = {ino: name for name, (dev, ino, size) in inode_map.items()}
    holdings = []
    for pid in pids:
        fd_dir = Path("/proc") / str(pid) / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            continue
        for fd_path in fds:
            try:
                link = os.readlink(fd_path)
            except OSError:
                continue
            try:
                st = os.stat(fd_path)
            except OSError:
                continue
            key = (st.st_dev, st.st_ino)
            name = wanted.get(st.st_ino)
            if name or "access.log" in link:
                holdings.append(dict(pid=pid, fd=fd_path.name, link=link,
                                     ino=st.st_ino, generation=name))
    return holdings


# ---------------------------------------------------------------------------
# Log + strace reconciliation
# ---------------------------------------------------------------------------

def parse_logs(wd):
    """Parse the three generation files; return id -> list of placements."""
    placements = []
    per_file = {}
    for name in ("access.log", "access.log.1", "access.log.2"):
        path = wd / name
        ids = []
        if path.exists():
            with open(path, "rb") as handle:
                for line_no, raw in enumerate(handle, 1):
                    for match in ID_RE.finditer(raw):
                        rid = int(match.group(1))
                        pid_match = re.search(rb"\[(\d+)\]", raw)
                        ids.append(rid)
                        placements.append(dict(id=rid, file=name, line_no=line_no,
                                               pid=int(pid_match.group(1)) if pid_match else None,
                                               text=raw.decode("latin1", "replace").rstrip("\n")))
        per_file[name] = ids
    return placements, per_file


def parse_strace(trace_path, id_universe):
    """Extract write() records that contain scenario ids and rename boundaries.

    strace splits a syscall whose entry is reported before exit as
    ``write(fd<path>, "payload", n <unfinished ...>`` plus a later
    ``<... write resumed>) = n`` line. The payload and fd annotation are on
    the entry line, so parse that form too.
    """
    writes = []
    renames = []
    if not trace_path.exists():
        return writes, renames
    entry_re = re.compile(
        r"write\((\d+)(?:<([^>]*)>)?,\s*\"(.*)\"\s*,\s*(\d+)"
        r"(?:\)\s*=\s*(\d+)|\s*<unfinished)")
    pid_re = re.compile(r"^(?:\[pid\s+(\d+)\]|\s*(\d+)\s)")
    ts_re = re.compile(r"(\d+\.\d{6})")
    with open(trace_path, "rb") as handle:
        for raw in handle:
            text = raw.decode("latin1", "replace").rstrip("\n")
            if "renameat" in text or "rename(" in text:
                if "access.log" in text:
                    renames.append(text)
            if "write(" not in text or (b"/r/" not in raw and b"/s/" not in raw):
                continue
            match = entry_re.search(text)
            if not match:
                continue
            fd = int(match.group(1))
            fd_path = match.group(2) or ""
            payload = match.group(3)
            unescaped = payload.replace('\\"', '"').replace("\\n", "\n")
            ids = [int(x) for x in ID_RE_TEXT.findall(unescaped)]
            pid_match = pid_re.match(text)
            pid = int(pid_match.group(1) or pid_match.group(2)) if pid_match else None
            ts_match = ts_re.search(text)
            ts = float(ts_match.group(1)) if ts_match else None
            for rid in ids:
                writes.append(dict(id=rid, pid=pid, fd=fd, fd_path=fd_path,
                                   ts=ts, payload_excerpt=payload[:160]))
    return writes, renames


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------

def find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_port(port, timeout=40):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_pidfile(path, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return int(path.read_text().strip())
        except (OSError, ValueError):
            time.sleep(0.2)
    return None


def start_server(wd, port, args, trace):
    env = dict(os.environ)
    env["PYTHONPATH"] = "%s:%s" % (SRC, wd)
    env["PYTHONUNBUFFERED"] = "1"
    cmd = [sys.executable, "-m", "gunicorn",
           "--bind", "127.0.0.1:%d" % port,
           "--workers", str(args.workers),
           "--worker-class", args.worker_class,
           "--access-logfile", str(wd / "access.log"),
           "--error-logfile", str(wd / "error.log"),
           "--log-level", "info",
           "--timeout", "180",
           "--graceful-timeout", "20",
           "--pid", str(wd / "gunicorn.pid"),
           "--daemon" if False else "app:application"]
    if args.worker_class == "gthread":
        cmd[cmd.index("app:application"):cmd.index("app:application")] = [
            "--threads", str(args.threads)]
    stdout = open(wd / "gunicorn.out", "wb")
    if trace:
        trace_path = wd / "strace.log"
        strace_cmd = ["strace", "-f", "-ttt", "-yy", "-s", "4096",
                      "-e", "trace=%file,write,close,dup2,fcntl",
                      "-o", str(trace_path)] + cmd
        proc = subprocess.Popen(strace_cmd, cwd=str(wd), env=env,
                                stdout=stdout, stderr=subprocess.STDOUT,
                                preexec_fn=os.setsid)
    else:
        trace_path = None
        proc = subprocess.Popen(cmd, cwd=str(wd), env=env,
                                stdout=stdout, stderr=subprocess.STDOUT,
                                preexec_fn=os.setsid)
    master_pid = wait_pidfile(wd / "gunicorn.pid")
    if not wait_port(port):
        tail = ""
        try:
            tail = (wd / "gunicorn.out").read_text(errors="replace")[-4000:]
        except OSError:
            pass
        raise RuntimeError("gunicorn did not become ready:\n%s" % tail)
    if master_pid is None:
        master_pid = proc.pid if not trace else None
        if trace:
            # strace execs gunicorn in a child; find the pidfile anyway.
            master_pid = wait_pidfile(wd / "gunicorn.pid")
    return proc, master_pid, trace_path


def stop_server(proc):
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.wait(timeout=10)


def rotate(wd, arch_name, master_pid, tag, events):
    access = wd / "access.log"
    arch = wd / arch_name
    wall = time.time()
    mono = time.monotonic()
    os.rename(str(access), str(arch))
    rename_wall = time.time()
    os.kill(master_pid, signal.SIGUSR1)
    sig_wall = time.time()
    record = dict(tag=tag, arch=arch_name,
                  rename_epoch=wall, rename_done_epoch=rename_wall,
                  signal_epoch=sig_wall, mono=mono)
    events.append(record)
    log("rotation %s: rename %s -> %s at %.6f, USR1 -> master %s"
        % (tag, access.name, arch_name, wall, master_pid))
    return record


# ---------------------------------------------------------------------------
# One scenario run
# ---------------------------------------------------------------------------

def run_phase(args, phase):
    tag = "%s-%s-%s" % (args.tag, phase, int(time.time()))
    wd = Path(args.workdir_root) / tag
    if wd.exists():
        shutil.rmtree(wd)
    wd.mkdir(parents=True, exist_ok=True)
    shutil.copy(Path(__file__).parent / "app.py", wd / "app.py")

    trace = (phase == "correctness" and not args.no_trace)
    port = find_free_port()
    report = dict(tag=tag, phase=phase, traced=trace, workdir=str(wd),
                  config=dict(workers=args.workers, worker_class=args.worker_class,
                              threads=args.threads, concurrency=args.concurrency,
                              window=args.window, total=args.total,
                              initial_streams=args.initial_streams,
                              stream_chunks=args.stream_chunks,
                              stream_delay=args.stream_delay))
    log("starting gunicorn on port %d (trace=%s) in %s" % (port, trace, wd))
    proc, master_pid, trace_path = start_server(wd, port, args, trace)
    if not master_pid:
        raise RuntimeError("could not determine master pid")
    report["master_pid"] = master_pid

    stop_event = threading.Event()
    traffic = Traffic("127.0.0.1", port, args.concurrency, stop_event)

    t0 = time.monotonic()
    traffic.start_quick()

    stream_handles = []
    for _ in range(args.initial_streams):
        sid, thread = traffic.start_stream(args.stream_chunks, args.stream_delay,
                                           label="initial")
        stream_handles.append((sid, thread))
        time.sleep(0.05)

    events = []
    # Schedule the two renames on a monotonic timeline.
    r1_at = args.r1_at
    r2_at = r1_at + args.window

    def schedule_rotations():
        while time.monotonic() - t0 < r1_at:
            time.sleep(0.02)
        rotate(wd, "access.log.1", master_pid, "R1", events)
        for _ in range(args.boundary_streams):
            traffic.start_stream(max(10, args.stream_chunks // 2),
                                 max(0.05, args.stream_delay * 0.8), label="at-R1")
        while time.monotonic() - t0 < r2_at:
            time.sleep(0.02)
        rotate(wd, "access.log.2", master_pid, "R2", events)
        for _ in range(args.boundary_streams):
            traffic.start_stream(max(10, args.stream_chunks // 2),
                                 max(0.05, args.stream_delay * 0.8), label="at-R2")
        # Keep traffic flowing until total, then the main thread stops drivers.

    rot_thread = threading.Thread(target=schedule_rotations, daemon=True)
    rot_thread.start()

    # Let the load run through both rotations and a tail window.
    while time.monotonic() - t0 < args.total:
        time.sleep(0.2)

    log("stopping load drivers; draining in-flight requests")
    traffic.stop_and_join(join_timeout=args.drain_timeout)
    rot_thread.join(timeout=5)

    q, s = traffic.counts()
    report["quick_total"] = len(q)
    report["quick_200_ok"] = sum(1 for r in q if r["ok"])
    report["quick_failed"] = [r for r in q if not r["ok"]][:20]
    report["streams_total"] = len(s)
    report["streams_ok"] = sum(1 for r in s if r["ok"])
    report["streams_failed"] = [r for r in s if not r["ok"]][:20]
    report["events"] = events

    # Give the server a moment to flush final access lines.
    time.sleep(1.0)

    placements, per_file = parse_logs(wd)
    report["log_counts"] = {name: len(ids) for name, ids in per_file.items()}
    report["log_id_placements"] = placements

    expected = {r["id"] for r in q if r["status"] == 200}
    expected |= {r["id"] for r in s if r["status"] == 200}
    report["expected_200_ids"] = sorted(expected)

    found = {}
    duplicates = []
    for p in placements:
        found.setdefault(p["id"], []).append(p["file"])
    missing = sorted(expected - set(found))
    extra = sorted(set(found) - expected)
    for rid, files in found.items():
        if len(files) != 1:
            duplicates.append(dict(id=rid, files=files))
    report["reconcile"] = dict(
        expected_count=len(expected),
        found_unique_count=len(found),
        missing_ids=missing[:100],
        missing_count=len(missing),
        duplicate_ids=duplicates[:100],
        duplicate_count=len(duplicates),
        extra_ids=extra[:100],
        extra_count=len(extra),
    )

    # FD release audit: poll until archived inodes are gone from all procs.
    inode_map = log_inode_map(wd)
    report["inode_map"] = {name: dict(dev=dev, ino=ino, size=size)
                           for name, (dev, ino, size) in inode_map.items()}
    pids = gunicorn_pids(master_pid)
    report["gunicorn_pids"] = pids
    deadline = time.monotonic() + args.fd_wait
    holdings_history = []
    holdings = scan_log_fds(pids, inode_map)
    while time.monotonic() < deadline:
        archived_inos = {v[1] for k, v in inode_map.items() if k.startswith("access.log.")}
        stale = [h for h in holdings if h["ino"] in archived_inos]
        holdings_history.append(dict(ts=round(time.monotonic(), 3), stale=stale))
        if not stale:
            break
        time.sleep(0.5)
        pids = gunicorn_pids(master_pid)
        holdings = scan_log_fds(pids, inode_map)
    stale_final = [h for h in holdings if h["generation"] in ("access.log.1", "access.log.2")
                   or (h["ino"] in {v[1] for k, v in inode_map.items()
                                   if k.startswith("access.log.")})]
    report["fd_holdings_final"] = holdings
    report["fd_stale_final"] = stale_final
    report["fd_audit_polls"] = len(holdings_history)

    # strace reconciliation (correctness phase only).
    if trace and trace_path and trace_path.exists():
        writes, renames = parse_strace(trace_path, expected)
        report["strace_write_count"] = len(writes)
        report["strace_rename_records"] = renames[-20:]
        strace_ids = {w["id"] for w in writes}
        report["strace_ids_missing_vs_logs"] = sorted(set(found) - strace_ids)[:50]
        report["strace_ids_extra"] = sorted(strace_ids - set(found))[:50]
        # Per-id strace write target vs the log file that contains the line.
        cross = []
        by_id = {}
        for w in writes:
            by_id.setdefault(w["id"], []).append(w)
        for rid in sorted(set(found) | strace_ids):
            log_files = found.get(rid, [])
            sw = by_id.get(rid, [])
            cross.append(dict(id=rid, log_files=log_files,
                              strace_writes=[dict(pid=w["pid"], fd=w["fd"],
                                                  path=w["fd_path"], ts=w["ts"])
                                             for w in sw]))
        report["strace_crosscheck"] = cross[:2000]
        # Evidence of the closed-stream logging error, if the race fired.
        out_text = (wd / "gunicorn.out").read_text(errors="replace") if (wd / "gunicorn.out").exists() else ""
        report["logging_errors"] = [line for line in out_text.splitlines()
                                    if "Logging error" in line or "closed file" in line
                                    or "I/O operation" in line][:20]
        report["gunicorn_tail"] = out_text[-3000:]

    # Performance / stall measurement (both phases collect client latencies).
    q2 = q
    rot_mono = [e["mono"] for e in events]
    stall_samples = []
    for rec in q2:
        # requests whose interval overlaps a rotation instant
        for rm in rot_mono:
            if abs(rec["t_start"] - t0 - (rm - t0)) < 1.0 or abs(rec["t_end"] - t0 - (rm - t0)) < 1.0:
                stall_samples.append(rec["latency_ms"])
    all_lat = sorted(r["latency_ms"] for r in q2)
    def pct(values, p):
        if not values:
            return None
        idx = min(len(values) - 1, int(round(p / 100.0 * (len(values) - 1))))
        return values[idx]
    report["latency"] = dict(
        count=len(all_lat),
        p50=pct(all_lat, 50), p95=pct(all_lat, 95), p99=pct(all_lat, 99),
        max=max(all_lat) if all_lat else None,
        rotation_window_max=max(stall_samples) if stall_samples else None,
        rotation_window_p99=pct(sorted(stall_samples), 99) if stall_samples else None,
    )
    # Max gap between completions of quick requests around rotations.
    completions = sorted(r["t_end"] for r in q2)
    gaps = []
    for a, b in zip(completions, completions[1:]):
        gaps.append((b - a) * 1000.0)
    report["completion_gap_max_ms"] = round(max(gaps), 3) if gaps else None

    stop_server(proc)

    # Verdict
    crit = report["reconcile"]
    checks = {
        "all_200_ids_in_three_logs_once": (
            crit["missing_count"] == 0 and crit["duplicate_count"] == 0
            and crit["expected_count"] > 0 and crit["extra_count"] == 0),
        "all_streams_continuous": report["streams_total"] > 0 and report["streams_ok"] == report["streams_total"],
        "old_inode_handles_released": len(stale_final) == 0,
        "no_logging_errors": len(report.get("logging_errors", [])) == 0,
    }
    if phase == "perf":
        checks["rotation_stall_under_200ms"] = (
            (report["latency"]["rotation_window_max"] or 0) < 200
            and (report["completion_gap_max_ms"] or 0) < 200)
    if trace:
        checks["strace_covers_all_log_ids"] = (
            len(report.get("strace_ids_missing_vs_logs", [])) == 0
            and report["strace_write_count"] > 0)
    report["checks"] = checks
    report["passed"] = all(checks.values())

    (wd / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True))

    summary = dict(
        tag=tag, phase=phase, passed=report["passed"], checks=checks,
        workdir=str(wd),
        quick_total=report["quick_total"], quick_200_ok=report["quick_200_ok"],
        quick_failed_sample=report["quick_failed"][:5],
        streams_total=report["streams_total"], streams_ok=report["streams_ok"],
        streams_failed_sample=report["streams_failed"][:5],
        log_counts=report["log_counts"],
        reconcile=report["reconcile"],
        fd_stale_final=stale_final,
        fd_holdings_count=len(holdings),
        strace_write_count=report.get("strace_write_count"),
        strace_missing_vs_logs=report.get("strace_ids_missing_vs_logs"),
        logging_errors=report.get("logging_errors"),
        latency=report["latency"],
        completion_gap_max_ms=report["completion_gap_max_ms"],
        events=[{k: (round(v, 6) if isinstance(v, float) else v)
                 for k, v in e.items() if k != "mono"} for e in events],
        share=str(Path(args.share_dir) / tag),
    )
    print("=== ROT_SUMMARY %s ===" % phase)
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("=== END ROT_SUMMARY ===")
    log("phase %s passed=%s checks=%s" % (phase, report["passed"], checks))

    # Best-effort share artifacts to the virtiofs worktree for host inspection.
    share = Path(args.share_dir) / tag
    try:
        share.mkdir(parents=True, exist_ok=True)
        for fname in ("access.log", "access.log.1", "access.log.2", "error.log",
                      "gunicorn.out", "report.json"):
            srcf = wd / fname
            if srcf.exists():
                shutil.copyfile(srcf, share / fname)
        trace_src = wd / "strace.log"
        if trace_src.exists():
            if trace_src.stat().st_size <= 120 * 1024 * 1024:
                shutil.copyfile(trace_src, share / "strace.log")
            else:
                with open(share / "strace.head.log", "wb") as out:
                    with open(trace_src, "rb") as src:
                        out.write(src.read(6 * 1024 * 1024))
                log("strace.log too large (%d bytes); copied head only"
                    % trace_src.stat().st_size)
    except OSError as exc:
        log("share copy failed: %s" % exc)
    return report["passed"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["correctness", "perf", "all"], default="all")
    parser.add_argument("--tag", default="run")
    parser.add_argument("--workdir-root", default=os.environ.get("ROT_WORKDIR", "/tmp/rotlab"))
    parser.add_argument("--share-dir", default=os.environ.get("ROT_SHARE", "/work/.lab/rotation-artifacts"))
    parser.add_argument("--workers", type=int, default=int(os.environ.get("ROT_WORKERS", "4")))
    parser.add_argument("--worker-class", default=os.environ.get("ROT_WORKER_CLASS", "gthread"))
    parser.add_argument("--threads", type=int, default=int(os.environ.get("ROT_THREADS", "16")))
    parser.add_argument("--concurrency", type=int, default=int(os.environ.get("ROT_CONCURRENCY", "24")))
    parser.add_argument("--r1-at", type=float, default=3.0)
    parser.add_argument("--window", type=float, default=3.0)
    parser.add_argument("--total", type=float, default=15.0)
    parser.add_argument("--initial-streams", type=int, default=12)
    parser.add_argument("--boundary-streams", type=int, default=4)
    parser.add_argument("--stream-chunks", type=int, default=40)
    parser.add_argument("--stream-delay", type=float, default=0.12)
    parser.add_argument("--drain-timeout", type=float, default=60)
    parser.add_argument("--fd-wait", type=float, default=15.0)
    parser.add_argument("--no-trace", action="store_true")
    args = parser.parse_args()

    ok = True
    phases = ["correctness", "perf"] if args.phase == "all" else [args.phase]
    for phase in phases:
        try:
            passed = run_phase(args, phase)
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            print(json.dumps(dict(phase=phase, passed=False, fatal=str(exc))))
            passed = False
        ok = ok and passed
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
