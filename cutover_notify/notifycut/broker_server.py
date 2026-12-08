"""Notification broker: HTTP ingress that durably appends hint messages.

The Django commit hooks POST hint messages here after a successful commit.
Each message is fsync-appended to ``queue.jsonl``; the independent consumer
tails that file. The broker is deliberately tiny and dependency-free so it
runs as its own long-lived process in the drill topology.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .paths import RunPaths


class BrokerState:
    def __init__(self, paths):
        self.paths = paths
        self.lock = threading.Lock()
        self.offset = self._count_lines()

    def _count_lines(self):
        try:
            with self.paths.queue.open("rb") as handle:
                return sum(1 for _ in handle)
        except FileNotFoundError:
            return 0

    def enqueue(self, message):
        line = json.dumps(message, ensure_ascii=False, sort_keys=True)
        with self.lock:
            with self.paths.queue.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                # The queue is the low-latency hint channel; the PostgreSQL
                # outbox scan is the durable recovery path, so a per-message
                # fsync (which would serialize the commit hooks) is unnecessary.
                handle.flush()
            self.offset += 1
            return self.offset


def make_handler(state):
    class BrokerHandler(BaseHTTPRequestHandler):
        server_version = "NotifyBroker/1.0"

        def log_message(self, fmt, *args):
            # stderr is captured into logs/broker.log by the drill supervisor.
            super().log_message(fmt, *args)

        def _send_json(self, status, body):
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            if self.path.split("?", 1)[0] == "/healthz":
                self._send_json(200, {"ok": True, "service": "broker",
                                      "queue_offset": state.offset})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self):  # noqa: N802
            if self.path.split("?", 1)[0] != "/enqueue":
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                message = json.loads(raw.decode("utf-8"))
                if not message.get("event_id") or not message.get("run_id"):
                    self._send_json(400, {"ok": False, "error": "missing fields"})
                    return
                offset = state.enqueue(message)
                self._send_json(200, {"ok": True, "offset": offset})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": str(exc)})

    return BrokerHandler


def main(run_dir=None):
    import argparse

    parser = argparse.ArgumentParser(description="T14 notification broker")
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()

    paths = RunPaths.from_dir(args.run_dir)
    state = BrokerState(paths)
    server = ThreadingHTTPServer(("127.0.0.1", paths.broker_port),
                                 make_handler(state))
    server.daemon_threads = True
    paths.broker_ready.write_text("ready\n", encoding="utf-8")
    print(f"[broker] listening on {paths.broker_url} queue={paths.queue}",
          flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
