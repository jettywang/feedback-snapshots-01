#!/usr/bin/env python3
"""Deterministic probes for Response transfer-length edge cases.

Drives the real gunicorn Response over a real loopback TCP socket with a real
temp file, so findings reflect the kernel sendfile path on Linux.  Run with
PYTHONPATH pointing at the gunicorn tree under test:

  python3 hotfix/probe_holes.py --src /work/hotfix/baseline
  python3 hotfix/probe_holes.py --src /work
"""
import argparse
import os
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))


def make_response(server_sock, sendfile_enabled=True, version=(1, 1)):
    from gunicorn.http.wsgi import Response
    req = mock.MagicMock()
    req.method = "GET"
    req.version = version
    req.should_close.return_value = False
    cfg = SimpleNamespace(is_ssl=False, sendfile=sendfile_enabled,
                          protocol="http")
    return Response(req, server_sock, cfg)


class Reader(threading.Thread):
    def __init__(self, port, read_all=True, stop_after=None, slow=False):
        super().__init__(daemon=True)
        self.port = port
        self.chunks = []
        self.total = 0
        self.headers = b""
        self.error = None
        self._stop_after = stop_after
        self.slow = slow
        self.ready = threading.Event()

    def run(self):
        try:
            sock = socket.create_connection(("127.0.0.1", self.port), 10)
            sock.settimeout(15)
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            buf = b""
            while b"\r\n\r\n" not in buf:
                part = sock.recv(65536)
                if not part:
                    break
                buf += part
            self.headers, _, body = buf.partition(b"\r\n\r\n")
            self.chunks.append(body)
            self.total += len(body)
            self.ready.set()
            if self._stop_after is not None:
                # read only a prefix then close (early disconnect)
                deadline = time.monotonic() + 2
                while self.total < self._stop_after and time.monotonic() < deadline:
                    part = sock.recv(65536)
                    if not part:
                        break
                    self.chunks.append(part)
                    self.total += len(part)
                sock.close()
                return
            while True:
                if self.slow:
                    time.sleep(0.05)
                part = sock.recv(131072)
                if not part:
                    break
                self.chunks.append(part)
                self.total += len(part)
            sock.close()
        except Exception as exc:  # noqa: BLE001
            self.error = repr(exc)
        finally:
            self.ready.set()

    def body(self):
        return b"".join(self.chunks)


def tcp_pair():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    return listener, port


def accept_server(listener):
    conn, _ = listener.accept()
    conn.settimeout(15)
    return conn


def case_h1_short_sendfile(tmp):
    """CL claims 1 MiB but the file only holds 4 KiB (frontier not reached)."""
    path = os.path.join(tmp, "h1.bin")
    with open(path, "wb") as f:
        f.write(bytes((i % 251 for i in range(4096))))
    listener, port = tcp_pair()
    reader = Reader(port)
    reader.start()
    server = accept_server(listener)
    try:
        resp = make_response(server)
        resp.start_response("206 Partial Content", [
            ("Content-Type", "application/octet-stream"),
            ("Content-Range", "bytes 0-1048575/1048576"),
            ("Content-Length", "1048576"),
        ])
        with open(path, "rb") as f:
            from gunicorn.http.wsgi import FileWrapper
            resp.write_file(FileWrapper(f, 1 << 20))
        write_file_raised = None
    except Exception as exc:  # noqa: BLE001
        write_file_raised = repr(exc)
    finally:
        time.sleep(0.2)
        server.close()
        listener.close()
    reader.join(10)
    hdr_text = reader.headers.decode("latin-1", "replace")
    cl = int([l for l in hdr_text.split("\r\n") if l.lower().startswith("content-length")][0].split(":", 1)[1])
    return {"case": "H1 sendfile short EOF vs CL",
            "declared_cl": cl, "received_body": reader.total,
            "resp_sent_accounted": resp.sent,
            "body_incomplete_flag": getattr(resp, "_body_incomplete", None),
            "must_close": resp.must_close,
            "write_file_raised": write_file_raised,
            "mismatch": reader.total != cl,
            "accounting_matches_wire": resp.sent == reader.total,
            "reader_error": reader.error}


def case_h3_mixed_write_and_wrapper(tmp):
    """App uses the write() callable first, then returns a file wrapper."""
    path = os.path.join(tmp, "h3.bin")
    with open(path, "wb") as f:
        f.write(b"F" * 4096)
    listener, port = tcp_pair()
    reader = Reader(port)
    reader.start()
    server = accept_server(listener)
    try:
        resp = make_response(server)
        write = resp.start_response("200 OK", [
            ("Content-Type", "application/octet-stream"),
            ("Content-Length", "100"),
        ])
        write(b"X" * 10)
        with open(path, "rb") as f:
            from gunicorn.http.wsgi import FileWrapper
            resp.write_file(FileWrapper(f, 1 << 20))
    except Exception as exc:  # noqa: BLE001
        return {"case": "H3 mixed write+wrapper", "raised": repr(exc)}
    finally:
        time.sleep(0.2)
        server.close()
        listener.close()
    reader.join(10)
    body = reader.body()
    return {"case": "H3 mixed write+wrapper",
            "declared_cl": 100, "received_body": len(body),
            "resp_sent_accounted": resp.sent,
            "exact_total": len(body) == 100,
            "over_send": len(body) > 100,
            "prefix_ok": body[:10] == b"X" * 10,
            "tail_sample": body[10:20]}


def case_h4_chunked_live_growth(tmp):
    """No CL: gunicorn fstat-derives one chunk while the file grows."""
    path = os.path.join(tmp, "h4.bin")
    with open(path, "wb") as f:
        f.write(b"A" * (1024 * 1024))
    stop = threading.Event()

    def grow():
        seq = 0
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        try:
            while not stop.is_set():
                os.write(fd, bytes([65 + (seq % 26)]) * 65536)
                seq += 1
                time.sleep(0.002)
        finally:
            os.close(fd)

    grower = threading.Thread(target=grow, daemon=True)
    grower.start()
    listener, port = tcp_pair()
    reader = Reader(port, slow=True)
    reader.start()
    server = accept_server(listener)
    try:
        resp = make_response(server)
        resp.start_response("200 OK", [("Content-Type", "application/octet-stream")])
        with open(path, "rb") as f:
            from gunicorn.http.wsgi import FileWrapper
            resp.write_file(FileWrapper(f, 1 << 20))
    except Exception as exc:  # noqa: BLE001
        result = {"case": "H4 chunked live growth", "raised": repr(exc)}
    else:
        result = None
    finally:
        stop.set()
        grower.join(5)
        time.sleep(0.3)
        server.close()
        listener.close()
    reader.join(15)
    raw = reader.body()
    headers = reader.headers
    # Parse the single chunk framing that sendfile path emits: SIZE\r\n<data>\r\n
    result = result or {"case": "H4 chunked live growth"}
    result.update({"received_wire_body_bytes": len(raw),
                   "headers_have_chunked": b"transfer-encoding: chunked" in headers.lower(),
                   "reader_error": reader.error})
    # The reader treated chunk markers as body (raw socket), so locate markers.
    return result


def case_h5_iterator_overproduce_clamp(tmp):
    """Generator yields unbounded file chunks; CL pins via write() clamp."""
    path = os.path.join(tmp, "h5.bin")
    with open(path, "wb") as f:
        f.write(bytes((i % 251 for i in range(2 * 1024 * 1024))))
    listener, port = tcp_pair()
    reader = Reader(port)
    reader.start()
    server = accept_server(listener)
    try:
        resp = make_response(server)
        resp.start_response("206 Partial Content", [
            ("Content-Range", "bytes 0-65535/2097152"),
            ("Content-Length", "65536"),
        ])
        with open(path, "rb") as f:
            def gen():
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    yield chunk
            for item in gen():
                resp.write(item)
        resp.close()
    except Exception as exc:  # noqa: BLE001
        raised = repr(exc)
    else:
        raised = None
    finally:
        time.sleep(0.2)
        server.close()
        listener.close()
    reader.join(10)
    return {"case": "H5 iterator CL clamp",
            "declared_cl": 65536, "received_body": reader.total,
            "resp_sent_accounted": resp.sent, "raised": raised,
            "exact": reader.total == 65536}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="/work")
    args = ap.parse_args()
    sys.path.insert(0, args.src)
    import importlib
    import gunicorn.http.wsgi as wsgi_mod  # noqa: F401
    print("gunicorn wsgi from:", wsgi_mod.__file__, flush=True)
    with tempfile.TemporaryDirectory(prefix="hole-") as tmp:
        results = [
            case_h1_short_sendfile(tmp),
            case_h3_mixed_write_and_wrapper(tmp),
            case_h5_iterator_overproduce_clamp(tmp),
            case_h4_chunked_live_growth(tmp),
        ]
    print(json_dumps(results))
    by_case = {r.get("case", "")[:2]: r for r in results}
    h1 = by_case.get("H1", {})
    h3 = by_case.get("H3", {})
    h5 = by_case.get("H5", {})
    hardened = (
        h3.get("exact_total") is True
        and h5.get("exact") is True
        and h1.get("accounting_matches_wire") is True
        and h1.get("body_incomplete_flag") is True
        and h1.get("must_close") is True
    )
    print("HOLE_PROBE_%s" % ("HARDENED" if hardened else "BASELINE_HOLES_PRESENT"))
    return 0 if hardened else 1


def json_dumps(results):
    import json
    return json.dumps(results, indent=2, default=str)


if __name__ == "__main__":
    sys.exit(main())
