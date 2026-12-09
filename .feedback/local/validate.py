import http.server
import socketserver
import threading
import time
import socket
import httpx


class SlowHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/health"):
            body = b"ok"
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/slow"):
            self.send_response(200)
            self.send_header("content-length", "3")
            self.end_headers()
            time.sleep(2.0)
            self.wfile.write(b"abc")
            return
        body = b"hello"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class BlackHole:
    """Accepts TCP connections but never sends any bytes."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # Hold the connection open without replying (TLS/HTTP stalls here).
            threading.Thread(target=self._hold, args=(conn,), daemon=True).start()

    def _hold(self, conn):
        try:
            conn.settimeout(None)
            while not self._stop.is_set():
                time.sleep(0.2)
        except OSError:
            pass

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def stop(self):
        self._stop.set()
        self.sock.close()


class NeverAccept:
    """Listener whose accept backlog is saturated, so further connect() stalls."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.fillers = []
        for _ in range(6):
            peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            peer.settimeout(0.3)
            try:
                peer.connect(("127.0.0.1", self.port))
                self.fillers.append(peer)
            except OSError:
                peer.close()

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def stop(self):
        for peer in self.fillers:
            peer.close()
        self.sock.close()


def check(name, fn):
    result = {}

    def runner():
        try:
            result["value"] = ("PASS", fn())
        except AssertionError as e:
            result["value"] = ("FAIL", str(e))
        except Exception as e:
            result["value"] = ("ERROR", f"{type(e).__name__}: {e}")

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout=10.0)
    if thread.is_alive():
        print(f"FAIL {name}: hard timeout (test hung past 10s)")
        return
    status, detail = result["value"]
    print(f"{status} {name}: {detail}")


def main():
    srv = ThreadingServer(("127.0.0.1", 0), SlowHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    hole = NeverAccept()
    hole_base = f"http://127.0.0.1:{hole.port}"

    # 1) Health endpoint: zero failures, fast under a total budget.
    health_ok = True
    latencies = []
    with httpx.Client(timeout=httpx.Timeout(5.0, total=2.0)) as c:
        for _ in range(50):
            t0 = time.perf_counter()
            r = c.get(base + "/health")
            latencies.append(time.perf_counter() - t0)
            if r.status_code != 200 or r.content != b"ok":
                health_ok = False
    p99 = sorted(latencies)[int(0.99 * (len(latencies) - 1))]
    check("health zero-fail and p99<25ms", lambda: (
        "ok" if health_ok and p99 < 0.025 else f"fail ok={health_ok} p99={p99*1000:.2f}ms"
    ))

    # 2) Total budget caps a slow body read -> TotalTimeout near the budget.
    def slow_read():
        with httpx.Client(timeout=httpx.Timeout(10.0, total=0.4)) as c:
            t0 = time.perf_counter()
            try:
                c.get(base + "/slow")
                return "no exception"
            except httpx.TotalTimeout:
                dt = time.perf_counter() - t0
                assert dt < 1.0, f"took {dt:.2f}s, expected ~0.4s"
                return f"TotalTimeout after {dt:.2f}s"
    check("slow read bounded by total", slow_read)

    # 3) A short read timeout with no total budget still raises ReadTimeout.
    def read_phase():
        with httpx.Client(timeout=httpx.Timeout(None, read=0.2)) as c:
            try:
                c.get(base + "/slow")
                return "no exception"
            except httpx.ReadTimeout:
                return "ReadTimeout"
    check("read phase still ReadTimeout", read_phase)

    # 4) Pool saturation -> distinct PoolTimeout.
    def pool_phase():
        limits = httpx.Limits(max_connections=1)
        with httpx.Client(limits=limits, timeout=httpx.Timeout(5.0, pool=0.2)) as c:
            try:
                with c.stream("GET", base + "/slow"):
                    c.get(base + "/health")
                return "no exception"
            except httpx.PoolTimeout:
                return "PoolTimeout"
    check("pool saturation PoolTimeout", pool_phase)

    # 5) Unresponsive target during connect -> ConnectTimeout, distinct.
    def connect_phase():
        with httpx.Client(timeout=httpx.Timeout(None, connect=0.3)) as c:
            try:
                c.get(hole_base + "/")
                return "no exception"
            except httpx.ConnectTimeout:
                return "ConnectTimeout"
    check("unresponsive connect ConnectTimeout", connect_phase)

    # 6) Total budget shorter than connect -> TotalTimeout near budget.
    def total_before_connect():
        with httpx.Client(timeout=httpx.Timeout(5.0, connect=5.0, total=0.3)) as c:
            t0 = time.perf_counter()
            try:
                c.get(hole_base + "/")
                return "no exception"
            except httpx.TotalTimeout:
                dt = time.perf_counter() - t0
                assert dt < 1.0, f"took {dt:.2f}s"
                return f"TotalTimeout after {dt:.2f}s"
    check("total beats long connect", total_before_connect)

    # 7) In-flight request that completes within an old, larger read timeout but
    #    beyond total must still be cut off by total.
    def total_read_distinction():
        # read timeout 5s, total 0.4; server replies at 2s. Must be TotalTimeout.
        with httpx.Client(timeout=httpx.Timeout(5.0, total=0.4)) as c:
            t0 = time.perf_counter()
            try:
                c.get(base + "/slow")
                return "no exception"
            except httpx.TotalTimeout:
                return f"TotalTimeout {time.perf_counter()-t0:.2f}s"
            except httpx.ReadTimeout:
                return "WRONG ReadTimeout"
    check("total(0.4) overrides read(5)", total_read_distinction)

    srv.shutdown()
    hole.stop()


if __name__ == "__main__":
    main()
