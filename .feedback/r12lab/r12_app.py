"""R12 fixture WSGI app: paced slow streams that pin gthread slots and a
trivial fast endpoint used for first-byte latency measurements.

All timing/sizing is driven by environment variables so the same fixture is
usable from the Linux lab container and from a host review run.
"""
import hashlib
import os
import time

PID = str(os.getpid()).encode("ascii")
SLOW_CHUNKS = int(os.environ.get("R12_SLOW_CHUNKS", "16"))
SLOW_INTERVAL = float(os.environ.get("R12_SLOW_INTERVAL", "0.4"))
CHUNK_PAYLOAD = b"x" * 64


def chunk_bytes(index):
    return ("%05d:" % index).encode("ascii") + CHUNK_PAYLOAD + b"\n"


EXPECTED_BODY = b"".join(chunk_bytes(i) for i in range(SLOW_CHUNKS))
EXPECTED_SHA256 = hashlib.sha256(EXPECTED_BODY).hexdigest()


def _fast(environ, start_response):
    body = b"fast pid=" + PID + b"\n"
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
        ("X-Worker-Pid", PID.decode("ascii")),
    ])
    return [body]


def _pid(environ, start_response):
    body = PID + b"\n"
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
    ])
    return [body]


def _slow(environ, start_response):
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(EXPECTED_BODY))),
        ("X-Expected-Sha256", EXPECTED_SHA256),
    ])

    def generate():
        # The first chunk is emitted immediately so a client can confirm the
        # stream is live; the remaining chunks are paced. The worker thread
        # stays inside this generator (and therefore holds its pool slot) for
        # the whole duration, exactly like a slow streaming business response.
        for index in range(SLOW_CHUNKS):
            if index > 0:
                time.sleep(SLOW_INTERVAL)
            yield chunk_bytes(index)

    return generate()


def _health(environ, start_response):
    body = b"ok\n"
    start_response("200 OK", [("Content-Length", str(len(body)))])
    return [body]


def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path == "/fast":
        return _fast(environ, start_response)
    if path == "/pid":
        return _pid(environ, start_response)
    if path == "/slow":
        return _slow(environ, start_response)
    if path == "/health":
        return _health(environ, start_response)
    body = b"not found\n"
    start_response("404 Not Found", [("Content-Length", str(len(body)))])
    return [body]
