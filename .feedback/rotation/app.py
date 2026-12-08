"""WSGI app for the double-rotation handoff verification.

Endpoints:
  /r/<id>           trivial 200 with a Content-Length body carrying the id.
  /s/<id>?n=N&d=D   streaming 200: N chunks "<id>:<seq>\\n" spaced D seconds.

Every request id is unique across the whole scenario and is embedded in the
request path, so the default access-log line ("GET /r/123 HTTP/1.1") carries
it into whatever log generation the worker's handle points at.
"""

import time


def _quick(environ, start_response, rid):
    body = ("req-%s\n" % rid).encode("ascii")
    start_response("200 OK", [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("X-Req-Id", str(rid)),
    ])
    return [body]


def _stream(environ, start_response, sid):
    query = environ.get("QUERY_STRING", "")
    params = {}
    for part in query.split("&"):
        if "=" in part:
            key, value = part.split("=", 1)
            params[key] = value
    try:
        chunks = max(1, int(params.get("n", "40")))
    except ValueError:
        chunks = 40
    try:
        delay = max(0.0, float(params.get("d", "0.15")))
    except ValueError:
        delay = 0.15

    start_response("200 OK", [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("X-Stream-Id", str(sid)),
        ("X-Chunks", str(chunks)),
    ])

    def generate():
        for seq in range(chunks):
            yield ("%s:%04d\n" % (sid, seq)).encode("ascii")
            if delay:
                time.sleep(delay)

    return generate()


def application(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path.startswith("/r/"):
        return _quick(environ, start_response, path.rsplit("/", 1)[-1])
    if path.startswith("/s/"):
        return _stream(environ, start_response, path.rsplit("/", 1)[-1])
    body = b"rotation-lab app\n"
    start_response("200 OK", [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
    ])
    return [body]
