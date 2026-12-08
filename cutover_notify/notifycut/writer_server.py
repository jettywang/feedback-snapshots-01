"""Independent writer service (the Django service under cutover).

Exposes the write API over HTTP so the load generator exercises real request
boundaries and thread-per-request Django connections. A process restart of
this server is the service "reload" used by the drill; the broker and consumer
keep running throughout.
"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .bootstrap import setup_django
from .paths import RunPaths
from . import service


class WriterStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.started_at = time.time()
        self.total_requests = 0
        self.created = 0
        self.replayed = 0
        self.rollback_scenarios = 0
        self.orphan_seeded = 0
        self.errors = 0
        self.last_error = None

    def record(self, outcome):
        with self.lock:
            self.total_requests += 1
            if outcome == "created":
                self.created += 1
            elif outcome == "replayed":
                self.replayed += 1
            elif outcome == "rollback_scenario":
                self.rollback_scenarios += 1
            elif outcome == "orphan_seeded":
                self.orphan_seeded += 1

    def record_error(self, exc):
        with self.lock:
            self.total_requests += 1
            self.errors += 1
            self.last_error = f"{type(exc).__name__}: {exc}"

    def snapshot(self):
        with self.lock:
            return dict(
                total_requests=self.total_requests,
                created=self.created,
                replayed=self.replayed,
                rollback_scenarios=self.rollback_scenarios,
                orphan_seeded=self.orphan_seeded,
                errors=self.errors,
                last_error=self.last_error,
                uptime_s=round(time.time() - self.started_at, 2),
            )


def make_handler(paths, stats):
    class WriterHandler(BaseHTTPRequestHandler):
        server_version = "NotifyWriter/1.0"

        def log_message(self, fmt, *args):
            super().log_message(fmt, *args)

        def _send_json(self, status, body):
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):  # noqa: N802
            route = self.path.split("?", 1)[0]
            if route == "/healthz":
                self._send_json(200, {
                    "ok": True, "service": "writer", "pid": __import__("os").getpid(),
                    "authority": paths.read_authority(),
                    "stats": stats.snapshot(),
                })
            elif route == "/stats":
                self._send_json(200, {"ok": True, "stats": stats.snapshot(),
                                      "authority": paths.read_authority()})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self):  # noqa: N802
            route = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": f"bad json: {exc}"})
                return
            try:
                if route == "/authority":
                    authority = body.get("authority")
                    if authority not in ("old", "new"):
                        self._send_json(400, {"ok": False,
                                              "error": "authority must be old|new"})
                        return
                    paths.write_authority(authority)
                    self._send_json(200, {"ok": True, "authority": authority})
                    return

                if route == "/seed":
                    result = service.seed_orphan_committed(
                        run_id=body["run_id"], credential=body["credential"],
                        alias=body.get("alias") or paths.read_authority(),
                        phase=body.get("phase", "recovery"),
                    )
                    stats.record("orphan_seeded")
                    self._send_json(200, result)
                    return

                if route != "/events":
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return

                run_id = body["run_id"]
                credential = body["credential"]
                kind = body.get("kind", "normal")
                phase = body.get("phase", "")
                alias = body.get("alias") or paths.read_authority()
                payload = body.get("payload")

                if kind == "inner_rollback":
                    result = service.inner_rollback_scenario(
                        run_id=run_id, credential=credential, alias=alias,
                        phase=phase, payload=payload,
                    )
                    stats.record("rollback_scenario")
                else:
                    result = service.submit_event(
                        run_id=run_id, credential=credential, alias=alias,
                        kind=kind, phase=phase, payload=payload,
                    )
                    stats.record(result["outcome"])
                self._send_json(200, result)
            except Exception as exc:  # noqa: BLE001 - report request failure
                stats.record_error(exc)
                print(f"[writer] request failed: {type(exc).__name__}: {exc}",
                      flush=True)
                self._send_json(500, {"ok": False,
                                      "error": f"{type(exc).__name__}: {exc}"})
            finally:
                # Release the thread-local Django connection for this request.
                from django.db import close_old_connections

                close_old_connections()

    return WriterHandler


def main(run_dir=None):
    import argparse
    import signal

    parser = argparse.ArgumentParser(description="T14 independent writer")
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()

    setup_django()
    paths = RunPaths.from_dir(args.run_dir)
    service.configure(broker_url=paths.broker_url)
    stats = WriterStats()

    server = ThreadingHTTPServer(("127.0.0.1", paths.writer_port),
                                 make_handler(paths, stats))
    server.daemon_threads = True

    stopping = {"value": False}

    def _stop(signum, frame):  # noqa: ARG001
        stopping["value"] = True
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    paths.writer_ready.write_text("ready\n", encoding="utf-8")
    print(f"[writer] listening on {paths.writer_url} "
          f"authority={paths.read_authority()}", flush=True)
    server.serve_forever(poll_interval=0.2)
    server.server_close()
    print(f"[writer] stopped stats={stats.snapshot()}", flush=True)


if __name__ == "__main__":
    main()
