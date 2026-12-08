#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.
#
"""End-to-end double log-rotation handoff test.

Starts a real gunicorn (original master + workers stay alive), drives unique
request ids and long streaming responses across two renames and two SIGUSR1
rotations, then verifies every 200 id is present exactly once in the three
log generations, streams are complete, worker processes release the archived
inodes and the server stderr shows no logging/rotation errors.

The strace-level reconciliation used by the exercise harness lives in
``.feedback/rotation/scenario.py`` and is run in the Linux lab; this test
covers the same invariants through the public process interface in pytest.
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
from pathlib import Path

import pytest


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(host, port, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


APP = '''
import time


def application(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path.startswith("/r/"):
        rid = path.rsplit("/", 1)[-1]
        body = ("req-%s\\n" % rid).encode()
        start_response("200 OK", [
            ("Content-Type", "text/plain"),
            ("Content-Length", str(len(body))),
        ])
        return [body]
    if path.startswith("/s/"):
        sid = path.rsplit("/", 1)[-1]
        query = environ.get("QUERY_STRING", "")
        params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
        chunks = int(params.get("n", "40"))
        delay = float(params.get("d", "0.08"))
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            for seq in range(chunks):
                yield ("%s:%04d\\n" % (sid, seq)).encode()
                time.sleep(delay)

        return generate()
    start_response("200 OK", [("Content-Type", "text/plain"),
                              ("Content-Length", "2")])
    return [b"ok"]
'''

ID_RE = re.compile(rb'"GET /(?:r|s)/(\d+)(?:\?[^"]*)? HTTP/1\.[01]"')
MARKER_RE = re.compile(rb"^(\d+):(\d{4})$")


def _http_get(host, port, path, timeout=30):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((host, port))
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                      % (path, host)).encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        head, _, leftover = data.partition(b"\r\n\r\n")
        status = int(head.split(b"\r\n")[0].split()[1])
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip()
        body = leftover
        if b"chunked" in headers.get(b"transfer-encoding", b""):
            out = b""
            while True:
                while b"\r\n" not in body:
                    body += sock.recv(65536)
                size_line, body = body.split(b"\r\n", 1)
                size = int(size_line.split(b";")[0], 16)
                if size == 0:
                    break
                while len(body) < size + 2:
                    body += sock.recv(65536)
                out += body[:size]
                body = body[size + 2:]
            body = out
        else:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        return status, body, time.monotonic() - started, None
    except Exception as exc:  # noqa: BLE001
        return 0, b"", time.monotonic() - started, "%s: %s" % (
            type(exc).__name__, exc)
    finally:
        sock.close()


class Load:
    def __init__(self, port):
        self.port = port
        self._id = 0
        self._lock = threading.Lock()
        self.quick = []
        self.streams = []
        self.threads = []
        self.stop = threading.Event()

    def next_id(self):
        with self._lock:
            self._id += 1
            return self._id

    def quick_worker(self):
        while not self.stop.is_set():
            rid = self.next_id()
            status, body, elapsed, error = _http_get(
                "127.0.0.1", self.port, "/r/%d" % rid)
            self.quick.append(dict(id=rid, status=status, error=error,
                                   ok=status == 200 and body == ("req-%d\n" % rid).encode()))

    def start_quick(self, threads=12):
        for _ in range(threads):
            thread = threading.Thread(target=self.quick_worker, daemon=True)
            thread.start()
            self.threads.append(thread)

    def start_stream(self, chunks=40, delay=0.08):
        sid = self.next_id()

        def run():
            status, body, elapsed, error = _http_get(
                "127.0.0.1", self.port,
                "/s/%d?n=%d&d=%.3f" % (sid, chunks, delay),
                timeout=max(30, chunks * delay + 20))
            seen = [int(m.group(2)) for line in body.splitlines()
                    for m in (MARKER_RE.match(line),) if m and int(m.group(1)) == sid]
            self.streams.append(dict(
                id=sid, status=status, error=error,
                ok=status == 200 and error is None and seen == list(range(chunks)),
                seen=len(seen), total=chunks))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.threads.append(thread)
        return thread

    def stop_and_join(self, timeout=60):
        self.stop.set()
        deadline = time.monotonic() + timeout
        for thread in self.threads:
            thread.join(max(0.1, deadline - time.monotonic()))


def _pids_descendants(master_pid):
    if not Path("/proc").exists():
        return {master_pid}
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
    return pids


def _archive_fd_holders(wd, archives):
    """Return gunicorn pids still holding an archived inode (Linux only)."""
    if not Path("/proc").exists():
        return []
    wanted = {}
    for name in archives:
        path = wd / name
        if path.exists():
            wanted[os.stat(path).st_ino] = name
    holders = []
    for pid in _pids_descendants(int((wd / "gunicorn.pid").read_text())):
        for fd_path in Path("/proc/%d/fd" % pid).iterdir():
            try:
                ino = os.stat(fd_path).st_ino
            except OSError:
                continue
            if ino in wanted:
                holders.append((pid, fd_path.name, wanted[ino]))
    return holders


@pytest.mark.skipif(sys.platform != "linux",
                    reason="double-rotation integration runs in the Linux lab")
def test_double_rotation_conserves_all_ids(tmp_path):
    (tmp_path / "rotapp.py").write_text(APP)
    access = tmp_path / "access.log"
    errorlog = tmp_path / "error.log"
    pidfile = tmp_path / "gunicorn.pid"
    server_out = open(tmp_path / "server.out", "wb")
    port = find_free_port()

    cmd = [sys.executable, "-m", "gunicorn",
           "--bind", "127.0.0.1:%d" % port,
           "--workers", "4", "--worker-class", "sync",
           "--access-logfile", str(access),
           "--error-logfile", str(errorlog),
           "--log-level", "info", "--timeout", "60",
           "--pid", str(pidfile),
           "rotapp:application"]
    env = dict(os.environ)
    repo_root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = os.pathsep.join(
        [str(tmp_path), str(repo_root)] +
        ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else []))
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.Popen(cmd, cwd=str(tmp_path), env=env,
                            stdout=server_out, stderr=subprocess.STDOUT,
                            preexec_fn=os.setsid)
    try:
        if not wait_for_server("127.0.0.1", port, timeout=60):
            server_out.flush()
            pytest.fail("gunicorn did not start:\n%s"
                        % (tmp_path / "server.out").read_text(errors="replace")[-4000:])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not pidfile.exists():
            time.sleep(0.1)
        master_pid = int(pidfile.read_text().strip())

        load = Load(port)
        load.start_quick(threads=12)
        for _ in range(6):
            load.start_stream(chunks=40, delay=0.08)
            time.sleep(0.05)

        t0 = time.monotonic()

        def rotate_at(at, arch):
            while time.monotonic() - t0 < at:
                time.sleep(0.02)
            os.rename(access, tmp_path / arch)
            os.kill(master_pid, signal.SIGUSR1)

        r1 = threading.Thread(target=rotate_at, args=(1.2, "access.log.1"))
        r2 = threading.Thread(target=rotate_at, args=(3.2, "access.log.2"))
        r1.start()
        r2.start()
        time.sleep(1.2)
        for _ in range(2):
            load.start_stream(chunks=20, delay=0.05)
        time.sleep(2.0)
        for _ in range(2):
            load.start_stream(chunks=20, delay=0.05)

        # Let the rotation window and tail traffic complete.
        time.sleep(5.0)
        load.stop_and_join(timeout=60)
        r1.join(timeout=5)
        r2.join(timeout=5)
        time.sleep(1.0)

        expected = {r["id"] for r in load.quick if r["status"] == 200}
        expected |= {r["id"] for r in load.streams if r["status"] == 200}
        assert load.quick and all(r["ok"] for r in load.quick), \
            [r for r in load.quick if not r["ok"]][:5]
        assert len(load.streams) >= 10 and all(r["ok"] for r in load.streams), \
            [r for r in load.streams if not r["ok"]][:5]

        placements = {}
        for name in ("access.log", "access.log.1", "access.log.2"):
            path = tmp_path / name
            if not path.exists():
                continue
            for line in path.read_bytes().splitlines():
                for match in ID_RE.finditer(line):
                    placements.setdefault(int(match.group(1)), []).append(name)

        missing = sorted(expected - set(placements))
        duplicates = {rid: files for rid, files in placements.items()
                      if len(files) != 1}
        assert not missing, "ids missing from all three logs: %s" % missing[:20]
        assert not duplicates, "ids logged more than once: %s" % list(duplicates.items())[:10]
        assert set(placements) == expected

        # Old inode write handles are released after convergence.
        holders = []
        for _ in range(16):
            holders = _archive_fd_holders(
                tmp_path, ("access.log.1", "access.log.2"))
            if not holders:
                break
            time.sleep(0.5)
        assert not holders, "archived log fds still open: %s" % holders[:10]

        server_out.flush()
        out = (tmp_path / "server.out").read_text(errors="replace")
        for needle in ("--- Logging error ---", "reentrant call",
                       "I/O operation on closed file"):
            assert needle not in out, "server stderr contains %r:\n%s" % (
                needle, out[-3000:])
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, OSError):
            proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait(timeout=10)
        server_out.close()
