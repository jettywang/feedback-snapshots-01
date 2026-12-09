import http.server
import socketserver
import threading
import time
import httpx


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/slow"):
            self.send_response(200)
            self.send_header("content-length", "1")
            self.end_headers()
            time.sleep(1.0)
            self.wfile.write(b"x")
            return
        body = b"ok"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    srv = TS(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    before = threading.active_count()
    failures = 0
    with httpx.Client(timeout=httpx.Timeout(10.0, total=0.2)) as c:
        for i in range(40):
            try:
                c.get(base + "/slow")
                failures += 1
            except httpx.TotalTimeout:
                pass
    time.sleep(0.3)
    after = threading.active_count()
    print(f"TotalTimeout x40 (failures={failures}); threads before={before} after={after}")

    # Client still fully functional for healthy requests after timeouts.
    ok = 0
    with httpx.Client(timeout=httpx.Timeout(5.0, total=2.0)) as c:
        for _ in range(40):
            r = c.get(base + "/health")
            if r.status_code == 200 and r.content == b"ok":
                ok += 1
    print(f"healthy requests after timeouts: {ok}/40")

    # Reusable keep-alive connection across many total-budget requests.
    with httpx.Client(timeout=httpx.Timeout(5.0, total=2.0)) as c:
        for _ in range(20):
            assert c.get(base + "/health").status_code == 200
    print("keep-alive reuse OK")
    srv.shutdown()


main()
