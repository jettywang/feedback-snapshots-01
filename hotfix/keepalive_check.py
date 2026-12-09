#!/usr/bin/env python3
"""One keep-alive TCP connection carrying many mixed-mode range downloads."""
import http.client
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pattern  # noqa: E402
import run_scenario as rs  # noqa: E402


def main():
    os.makedirs(rs.ROOT, exist_ok=True)
    grower = rs.start_grower()
    srv = rs.start_gunicorn("keep", 18099, "/work", worker_class="gthread")
    failures = []
    n = 80
    try:
        conn = http.client.HTTPConnection("127.0.0.1", 18099, timeout=30)
        for i in range(n):
            size = os.path.getsize(rs.DATA)
            mode = "kernel" if i % 2 == 0 else "blocks"
            max_start = max(1, min(8 * 1024 * 1024, size - 262144))
            start = (i * 131072) % max_start
            length = 65536 * (1 + i % 4)
            end = min(size - 1, start + length - 1)
            length = end - start + 1
            rh = "bytes=%d-%d" % (start, end)
            t0 = time.monotonic()
            conn.request("GET", "/range",
                         headers={"Range": rh, "X-Mode": mode,
                                  "Connection": "keep-alive"})
            resp = conn.getresponse()
            body = resp.read()
            cl = int(resp.getheader("Content-Length") or -1)
            cr = resp.getheader("Content-Range") or ""
            ok_status = resp.status == 206
            ok_len = len(body) == cl == length
            cr_start = int(cr.split(" ", 1)[1].split("-", 1)[0]) if cr.startswith("bytes ") else -1
            ok_content = body == pattern.expected_slice(cr_start, cl) if ok_len else False
            if not (ok_status and ok_len and ok_content and cr_start == start):
                failures.append({"i": i, "mode": mode, "status": resp.status,
                                 "cl": cl, "got": len(body), "cr": cr,
                                 "content": ok_content})
            if i % 20 == 0:
                print("keepalive request %d/%d mode=%s len=%d %.2fms"
                      % (i, n, mode, len(body), (time.monotonic() - t0) * 1000),
                      flush=True)
        # Connection must still be reusable after the last response.
        conn.request("GET", "/health", headers={"Connection": "keep-alive"})
        health = conn.getresponse().read()
        if b'"ok": true' not in health:
            failures.append({"health": health[:100]})
        conn.close()
    finally:
        rs.stop_server(srv)
        try:
            open(rs.STOP, "w").close()
        except OSError:
            pass
        try:
            grower.wait(timeout=10)
        except Exception:
            grower.kill()

    print("KEEPALIVE_CHECK", "OK n=%d" % n if not failures else
          "FAIL %s" % failures[:5], flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
