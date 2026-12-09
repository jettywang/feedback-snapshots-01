import asyncio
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
        self.send_response(200)
        self.send_header("content-length", "3")
        self.end_headers()
        time.sleep(2.0)
        self.wfile.write(b"abc")


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class NeverAccept:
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


async def main():
    srv = ThreadingServer(("127.0.0.1", 0), SlowHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    hole = NeverAccept()
    hole_base = f"http://127.0.0.1:{hole.port}"

    def out(name, ok, detail=""):
        print(("PASS" if ok else "FAIL"), name, detail)

    # health
    async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, total=2.0)) as c:
        lat = []
        ok = True
        for _ in range(50):
            t0 = time.perf_counter()
            r = await c.get(base + "/health")
            lat.append(time.perf_counter() - t0)
            if r.status_code != 200:
                ok = False
        p99 = sorted(lat)[int(0.99 * (len(lat) - 1))]
        out("async health zero-fail p99<25ms", ok and p99 < 0.025, f"p99={p99*1000:.2f}ms")

    # slow read total -> TotalTimeout (non-streaming get reads whole body)
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, total=0.4)) as c:
        t0 = time.perf_counter()
        try:
            await c.get(base + "/slow")
            out("async slow read total", False, "no exc")
        except httpx.TotalTimeout:
            out("async slow read total", True, f"{time.perf_counter()-t0:.2f}s")
        except Exception as e:
            out("async slow read total", False, f"{type(e).__name__}: {e}")

    # phase read still ReadTimeout
    async with httpx.AsyncClient(timeout=httpx.Timeout(None, read=0.2)) as c:
        try:
            await c.get(base + "/slow")
            out("async read phase", False, "no exc")
        except httpx.ReadTimeout:
            out("async read phase", True)
        except Exception as e:
            out("async read phase", False, type(e).__name__)

    # pool
    async with httpx.AsyncClient(
        limits=httpx.Limits(max_connections=1),
        timeout=httpx.Timeout(5.0, pool=0.2),
    ) as c:
        try:
            async with c.stream("GET", base + "/slow"):
                await c.get(base + "/health")
            out("async pool phase", False, "no exc")
        except httpx.PoolTimeout:
            out("async pool phase", True)
        except Exception as e:
            out("async pool phase", False, type(e).__name__)

    # connect phase
    async with httpx.AsyncClient(timeout=httpx.Timeout(None, connect=0.3)) as c:
        try:
            await c.get(hole_base + "/")
            out("async connect phase", False, "no exc")
        except httpx.ConnectTimeout:
            out("async connect phase", True)
        except Exception as e:
            out("async connect phase", False, type(e).__name__)

    # total beats connect
    async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=5.0, total=0.3)) as c:
        t0 = time.perf_counter()
        try:
            await c.get(hole_base + "/")
            out("async total beats connect", False, "no exc")
        except httpx.TotalTimeout:
            out("async total beats connect", True, f"{time.perf_counter()-t0:.2f}s")
        except Exception as e:
            out("async total beats connect", False, f"{type(e).__name__}: {e}")

    # streaming read total
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, total=0.4)) as c:
        t0 = time.perf_counter()
        try:
            async with c.stream("GET", base + "/slow") as resp:
                async for _ in resp.aiter_raw():
                    pass
            out("async streaming total", False, "no exc")
        except httpx.TotalTimeout:
            out("async streaming total", True, f"{time.perf_counter()-t0:.2f}s")
        except Exception as e:
            out("async streaming total", False, f"{type(e).__name__}: {e}")

    srv.shutdown()
    hole.stop()


asyncio.run(main())
