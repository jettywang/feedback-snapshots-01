import http.server, socketserver, threading, time, httpx

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        b=b"ok"; self.send_response(200); self.send_header("content-length",str(len(b))); self.end_headers(); self.wfile.write(b)
class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads=True; allow_reuse_address=True

srv=TS(("127.0.0.1",0),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
base=f"http://127.0.0.1:{srv.server_port}"

# total=0 must fail immediately with TotalTimeout, never hang
for kind, make in [("sync", lambda: httpx.Client(timeout=httpx.Timeout(5.0, total=0.0)))]:
    with make() as c:
        t0=time.perf_counter()
        try:
            c.get(base+"/"); print("FAIL total=0 no exc")
        except httpx.TotalTimeout:
            print(f"PASS {kind} total=0 -> TotalTimeout in {time.perf_counter()-t0:.3f}s")
        except Exception as e:
            print(f"FAIL {kind} total=0 -> {type(e).__name__}: {e}")

# very large total behaves like no cap (healthy request succeeds)
with httpx.Client(timeout=httpx.Timeout(5.0, total=1000.0)) as c:
    r=c.get(base+"/"); print("PASS large total healthy:", r.status_code)
srv.shutdown()
