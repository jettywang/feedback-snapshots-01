#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Regression test for gthread head-of-line starvation.

When every configured gthread is occupied by long-lived streaming (or simply
slow) responses, new short requests must still reach a worker thread through
the bounded overflow lane instead of waiting in the core executor queue.
The already accepted slow requests run to completion on their original
threads and the worker PID never changes.
"""

import math
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

APP = '''
import os
import threading
import time

def application(environ, start_response):
    path = environ["PATH_INFO"]
    pid = os.getpid()
    if path == "/slow":
        marker_dir = os.environ.get("R12_TEST_MARKER_DIR")
        if marker_dir:
            with open(os.path.join(marker_dir, str(threading.get_ident())), "w") as fh:
                fh.write("entered\\n")
        time.sleep(float(os.environ.get("R12_TEST_SLOW_HOLD", "2.5")))
        body = ("slow pid=%d\\n" % pid).encode("ascii")
    else:
        body = ("fast pid=%d\\n" % pid).encode("ascii")
    start_response("200 OK", [("Content-Length", str(len(body)))])
    return [body]
'''


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _raw_request(port, path, timeout=15):
    """Send one request and return (raw_response, first_byte_ms, total_ms)."""
    started = time.perf_counter()
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    first_byte_ms = None
    try:
        sock.sendall(
            b"GET " + path.encode("ascii") +
            b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            if first_byte_ms is None:
                first_byte_ms = (time.perf_counter() - started) * 1000.0
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value)
        while len(body) < length:
            chunk = sock.recv(4096)
            if not chunk:
                break
            body += chunk
        total_ms = (time.perf_counter() - started) * 1000.0
        if first_byte_ms is None:
            first_byte_ms = total_ms
        return head + b"\r\n\r\n" + body, first_byte_ms, total_ms
    finally:
        sock.close()


@pytest.fixture
def server(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    markers = tmp_path / "markers"
    markers.mkdir()
    port = _free_port()
    log = (tmp_path / "gunicorn.log").open("w")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["R12_TEST_MARKER_DIR"] = str(markers)
    env["R12_TEST_SLOW_HOLD"] = "2.5"
    proc = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "app:application",
         "--bind", f"127.0.0.1:{port}", "--workers", "1",
         "--worker-class", "gthread", "--threads", "2",
         "--timeout", "30", "--graceful-timeout", "10",
         "--keep-alive", "5", "--no-control-socket", "--log-level", "warning"],
        cwd=str(tmp_path), stdout=log, stderr=subprocess.STDOUT, env=env)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.3):
                break
        except OSError:
            if proc.poll() is not None:
                break
            time.sleep(0.05)
    else:
        proc.kill()
        pytest.fail("gunicorn did not start:\n"
                    + (tmp_path / "gunicorn.log").read_text(errors="replace"))
    try:
        yield port, markers, tmp_path
    finally:
        proc.terminate()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def _pid_from_body(response):
    body = response.partition(b"\r\n\r\n")[2]
    for token in body.split():
        if token.startswith(b"pid="):
            return int(token.split(b"=", 1)[1])
    raise AssertionError(f"no pid in body: {body!r}")


def test_short_requests_stay_fast_while_slow_streams_hold_threads(server):
    port, markers, _ = server

    slow_results = {}

    def run_slow(index):
        try:
            response, _, _ = _raw_request(port, f"/slow?i={index}")
            slow_results[index] = response
        except Exception as exc:  # noqa: BLE001
            slow_results[index] = repr(exc).encode()

    slow_threads = [threading.Thread(target=run_slow, args=(i,))
                    for i in range(2)]
    for thread in slow_threads:
        thread.start()

    # Both core threads must be inside the slow application before the load.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(list(markers.iterdir())) < 2:
        time.sleep(0.02)
    assert len(list(markers.iterdir())) == 2, "slow streams did not enter"
    # Give the paced sleeps a moment to pin both core slots.
    time.sleep(0.3)

    fast_latencies = []
    fast_responses = []

    def run_fast(index):
        response, first_byte_ms, _ = _raw_request(port, "/fast")
        fast_latencies.append((index, first_byte_ms))
        fast_responses.append(response)

    fast_threads = [threading.Thread(target=run_fast, args=(i,))
                    for i in range(16)]
    started = time.perf_counter()
    for thread in fast_threads:
        thread.start()
    for thread in fast_threads:
        thread.join(15)
    wave_elapsed = (time.perf_counter() - started) * 1000.0

    assert len(fast_responses) == 16
    assert all(r.startswith(b"HTTP/1.1 200") for r in fast_responses), \
        fast_responses
    pids = {_pid_from_body(r) for r in fast_responses}
    assert len(pids) == 1, pids
    worker_pid = next(iter(pids))

    latencies = sorted(ms for _, ms in fast_latencies)
    p99_rank = math.ceil(0.99 * len(latencies))
    p99_index = min(len(latencies) - 1, p99_rank - 1)
    p99 = latencies[p99_index]
    # On the unfixed pool every short request waits behind the ~2.5 s slow
    # holds; with the bounded overflow lane the wave drains in tens of ms.
    assert p99 < 500, f"fast P99 first-byte {p99:.1f} ms (wave {wave_elapsed:.0f} ms)"
    assert max(latencies) < 1000, latencies

    for thread in slow_threads:
        thread.join(15)
    assert len(slow_results) == 2
    for index, response in slow_results.items():
        assert isinstance(response, bytes)
        assert response.startswith(b"HTTP/1.1 200"), response[:200]
        assert _pid_from_body(response) == worker_pid
        assert f"slow pid={worker_pid}".encode() in response

    # The worker that served the slow streams is still the only worker.
    response, _, _ = _raw_request(port, "/fast")
    assert response.startswith(b"HTTP/1.1 200")
    assert _pid_from_body(response) == worker_pid
