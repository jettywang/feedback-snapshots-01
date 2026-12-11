import hashlib
import os
import resource
import socket
import struct
import sys
import threading
import time
import traceback

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from waitress.server import TcpWSGIServer  # noqa: E402


def open_fds():
    return set(os.listdir("/dev/fd"))


def rss_kb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def http_post(port, payload, delay=0.0, abort_after=None):
    """Return (status_line, digest_body) or raise; abort closes early."""
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    try:
        s.sendall(
            b"POST /digest HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
            % len(payload)
        )
        sent, step = 0, 4096
        while sent < len(payload):
            if abort_after is not None and sent >= abort_after:
                s.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
                return ("aborted", b"")
            n = min(step, len(payload) - sent)
            s.sendall(payload[sent:sent + n])
            sent += n
            if delay:
                time.sleep(delay)
        # read headers
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                raise RuntimeError("connection closed before headers")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        length = None
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1].strip())
        body = rest
        while len(body) < length:
            chunk = s.recv(65536)
            if not chunk:
                break
            body += chunk
        return (head.split(b"\r\n", 1)[0], body[:length])
    finally:
        try:
            s.close()
        except OSError:
            pass


def wait_fd_return(baseline):
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if open_fds() <= baseline:
            return True
        time.sleep(0.05)
    return False


def make_app():
    seen = {}

    def app(environ, start_response):
        cl = int(environ.get("CONTENT_LENGTH", "0"))
        body = environ["wsgi.input"].read(cl) if cl else b""
        digest = hashlib.sha256(body).hexdigest()
        seen[digest] = len(body)
        start_response(
            "200 OK",
            [("Content-Length", "64"), ("Content-Type", "text/plain")],
        )
        return [digest.encode()]

    app.seen = seen
    return app


class PostThread(threading.Thread):
    def __init__(self, port, payload, delay, abort_after=None):
        super().__init__(daemon=True)
        self.port, self.payload = port, payload
        self.delay, self.abort_after = delay, abort_after
        self.result, self.error = None, None

    def run(self):
        try:
            self.result = http_post(
                self.port, self.payload, self.delay, self.abort_after
            )
        except Exception as exc:  # noqa: BLE001
            self.error = exc


def main():
    app = make_app()
    server = TcpWSGIServer(
        app, host="127.0.0.1", port=0, threads=8, inbuf_overflow=1 << 20
    )
    port = int(server.effective_port)
    threading.Thread(target=server.run, daemon=True).start()
    time.sleep(0.2)
    print("server on", port, flush=True)

    size = 300_000
    payload = bytes((i * 7 + 3) & 0xFF for i in range(size))
    expected = hashlib.sha256(payload).hexdigest().encode()

    # S1/S2: a slow upload is buffered in memory when the threshold is lowered.
    fds_before = open_fds()
    slow = PostThread(port, payload, delay=0.05)
    slow.start()
    time.sleep(0.3)
    # Live threshold change. The adjustment applies to buffers created later;
    # the in-flight buffer is migrated explicitly so the lower limit takes
    # effect immediately without losing its buffered bytes.
    server.adj.inbuf_overflow = 4096
    for channel in server.active_channels.values():
        request = channel.request
        if request is not None and request.body_rcv is not None:
            request.body_rcv.getbuf().set_overflow(4096)
    slow.join(timeout=40)
    assert slow.error is None, slow.error
    status, body = slow.result
    assert status.endswith(b"200 OK"), status
    assert body == expected, (body, expected)
    assert app.seen.get(expected.decode()) == size, app.seen
    print("S1 healthy upload digest intact after live change: OK", flush=True)
    fd_ok = wait_fd_return(fds_before)
    print("S2 temp FDs returned within 2s:", "OK" if fd_ok else "FAIL", flush=True)
    assert fd_ok

    # S3: a healthy upload that started after the change still hashes right.
    status, body = http_post(port, payload)
    assert status.endswith(b"200 OK") and body == expected
    print("S3 follow-up upload digest intact: OK", flush=True)

    # S4/S5: actively disconnecting clients only affect their own bodies.
    rss0, fds0 = rss_kb(), open_fds()
    victims = [PostThread(port, payload, 0.02, abort_after=20_000) for _ in range(6)]
    healthy = [PostThread(port, payload, 0.0) for _ in range(6)]
    for t in victims + healthy:
        t.start()
    for t in victims:
        t.join(timeout=30)
    for t in healthy:
        t.join(timeout=30)
    for t in victims:
        assert t.error is None and t.result[0] == "aborted", (t.error, t.result)
    for t in healthy:
        assert t.error is None, t.error
        status, body = t.result
        assert status.endswith(b"200 OK") and body == expected, status
    print("S4 disconnects isolated; healthy uploads still 200 + digest: OK",
          flush=True)
    fd_ok = wait_fd_return(fds0)
    print("S5 FDs after disconnect returned within 2s:",
          "OK" if fd_ok else "FAIL", flush=True)
    assert fd_ok

    extra = (rss_kb() - rss0) / 1024.0
    print("S6 extra RSS across concurrent load: %.2f MiB" % extra, flush=True)
    assert extra < 24.0, extra
    print("ALL E2E CHECKS DONE", flush=True)
    server.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        sys.exit(1)
