"""Growing-file range download WSGI app for the R14 exercise.

Contract under test
------------------
At request acceptance the app resolves the byte interval the client asked for
against the file size visible at that instant and declares that interval with
``206 Partial Content``, ``Content-Range`` and ``Content-Length``.  While the
file keeps growing, the bytes delivered for the response must be exactly the
agreed interval and exactly ``Content-Length`` bytes, regardless of whether
gunicorn uses the kernel ``sendfile`` path (``X-Mode: kernel`` /
``wrapper``) or the application block-read path (``X-Mode: blocks``).

Every acceptance and every application-observed terminal event is appended as
one JSON line to ``LAB_EVENTS`` so the orchestrator can reconcile outcomes.
"""
import json
import os
import threading
import time

DATA = os.environ.get("LAB_DATA", "/tmp/lab-grow/data.bin")
EVENTS = os.environ.get("LAB_EVENTS", "/tmp/lab-grow/events.jsonl")
CHUNK = int(os.environ.get("LAB_APP_CHUNK", "65536"))

_journal_lock = threading.Lock()


def journal(event):
    record = {"ts": round(time.monotonic(), 6), "pid": os.getpid(), **event}
    line = json.dumps(record, separators=(",", ":"))
    with _journal_lock:
        with open(EVENTS, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _parse_range(range_header, size):
    """Return (start, end_inclusive) resolved against the acceptance size."""
    if not range_header or not range_header.startswith("bytes="):
        return 0, size - 1
    spec = range_header[len("bytes="):].split(",", 1)[0].strip()
    start_s, _, end_s = spec.partition("-")
    if start_s == "":
        length = int(end_s)
        start = max(0, size - length)
        end = size - 1
    else:
        start = int(start_s)
        if end_s == "":
            end = size - 1
        else:
            end = int(end_s)
    if start < 0:
        start = 0
    if end >= size:
        end = size - 1
    if end < start:
        return None
    return start, end


def _json_response(environ, start_response, payload, status="200 OK"):
    body = json.dumps(payload).encode("utf-8")
    start_response(status, [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
    ])
    return [body]


def _serve_range(environ, start_response):
    mode = environ.get("HTTP_X_MODE", "kernel").lower()
    query = environ.get("QUERY_STRING", "")
    params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
    mode = params.get("mode", mode)

    try:
        size_at_accept = os.path.getsize(DATA)
        resolved = _parse_range(environ.get("HTTP_RANGE", ""), size_at_accept)
        if resolved is None:
            journal({"kind": "reject", "reason": "unsatisfiable",
                     "range": environ.get("HTTP_RANGE", "")})
            return _json_response(environ, start_response,
                                  {"error": "range not satisfiable"},
                                  "416 Range Not Satisfiable")
        start, end = resolved
        length = end - start + 1
    except (OSError, ValueError) as exc:
        journal({"kind": "error", "stage": "accept", "error": repr(exc)})
        return _json_response(environ, start_response,
                              {"error": "accept failed", "detail": repr(exc)},
                              "500 Internal Server Error")

    journal({"kind": "accept", "mode": mode, "start": start, "end": end,
             "length": length, "size_at_accept": size_at_accept,
             "range_header": environ.get("HTTP_RANGE", "")})

    headers = [
        ("Content-Type", "application/octet-stream"),
        ("Accept-Ranges", "bytes"),
        ("Content-Range", "bytes %d-%d/%d" % (start, end, size_at_accept)),
        ("Content-Length", str(length)),
        ("X-Accept-Size", str(size_at_accept)),
        ("X-Accept-Start", str(start)),
    ]
    start_response("206 Partial Content", headers)

    if mode == "blocks":
        handle = open(DATA, "rb")
        handle.seek(start)
        remaining = length

        def generate():
            delivered = 0
            try:
                while remaining > 0:
                    chunk = handle.read(min(CHUNK, remaining))
                    if not chunk:
                        journal({"kind": "terminal", "outcome": "short_eof",
                                 "start": start, "agreed": length,
                                 "delivered": delivered})
                        return
                    delivered += len(chunk)
                    remaining_local = length - delivered
                    yield chunk
                journal({"kind": "terminal", "outcome": "complete",
                         "start": start, "agreed": length,
                         "delivered": delivered})
            except GeneratorExit:
                journal({"kind": "terminal", "outcome": "client_disconnect",
                         "start": start, "agreed": length,
                         "delivered": delivered})
                raise
            except OSError as exc:
                journal({"kind": "terminal", "outcome": "write_error",
                         "start": start, "agreed": length,
                         "delivered": delivered, "error": repr(exc)})
                raise
            finally:
                handle.close()

        return generate()

    # kernel / wrapper: delegate the real fd to gunicorn's file wrapper so
    # Response.sendfile() takes the kernel sendfile path when available.
    handle = open(DATA, "rb")
    handle.seek(start)
    wrapper_cls = environ["wsgi.file_wrapper"]
    return wrapper_cls(handle, 1 << 20)


def _serve_live_stat(environ, start_response):
    """No Content-Length: lets gunicorn derive nbytes via fstat at send time.

    Used by the low-level race probe; the interval starts at ``?start=``.
    """
    query = environ.get("QUERY_STRING", "")
    params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
    start = int(params.get("start", "0"))
    handle = open(DATA, "rb")
    handle.seek(start)
    start_response("200 OK", [
        ("Content-Type", "application/octet-stream"),
        ("X-Live-Stat", "1"),
    ])
    journal({"kind": "accept_live", "start": start,
             "size_at_accept": os.path.getsize(DATA)})
    return environ["wsgi.file_wrapper"](handle, 1 << 20)


def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path == "/health":
        return _json_response(environ, start_response, {"ok": True})
    if path == "/control/state":
        try:
            size = os.path.getsize(DATA)
        except OSError:
            size = -1
        events = []
        try:
            with open(EVENTS, "r", encoding="utf-8") as handle:
                events = [json.loads(line) for line in handle if line.strip()]
        except OSError:
            pass
        return _json_response(environ, start_response,
                              {"size": size, "events": len(events),
                               "last": events[-5:] if events else []})
    if path == "/range":
        return _serve_range(environ, start_response)
    if path == "/live":
        return _serve_live_stat(environ, start_response)
    return _json_response(environ, start_response, {"error": "not found"},
                          "404 Not Found")
