#!/usr/bin/env python3
"""Fault-injection TCP proxy for the legacy (old) Redis broker.

For every accepted client connection ONE thread runs a ``select`` loop that
forwards bytes both ways.  Client->broker (commands) is always forwarded
immediately.  Broker->client (replies) is buffered per chunk while the global
pause window is active and released when the window elapses, modelling
"pause the old broker's reply packets for half a second, then resume".

The single-thread-per-connection design (instead of two pump threads plus a
handler thread) keeps the thread count bounded and guarantees the thread exits
when either side closes, which matters inside the lab container's pid/thread
limit.  No CAP_NET_ADMIN / tc is required.

A tiny JSON-line control server accepts ``PAUSE <ms>`` / ``STATS`` /
``SHUTDOWN`` on 127.0.0.1.
"""
from __future__ import annotations

import argparse
import json
import select
import socket
import threading
import time
from pathlib import Path

from drill import config


class PauseController:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pause_until = 0.0
        self.pause_events = 0
        self.bytes_held = 0
        self.bytes_held_released = 0
        self.bytes_flushed = 0
        self.active_connections = 0
        self.total_connections = 0
        self.refused_connections = 0
        self.last_pause = None

    def pause(self, ms: int) -> dict:
        with self._lock:
            now = time.monotonic()
            until = now + ms / 1000.0
            # Extend an in-flight pause rather than shortening it.
            self._pause_until = max(self._pause_until, until)
            self.pause_events += 1
            self.last_pause = {"ms": ms, "started_monotonic": now,
                               "until_monotonic": self._pause_until,
                               "started_wall_ms": config.now_ms()}
            return dict(self.last_pause)

    def is_paused(self) -> bool:
        with self._lock:
            return time.monotonic() < self._pause_until

    def wait_until_resumed(self) -> None:
        while True:
            with self._lock:
                remaining = self._pause_until - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(0.01, remaining))

    def on_connect(self) -> None:
        with self._lock:
            self.active_connections += 1
            self.total_connections += 1

    def on_disconnect(self) -> None:
        with self._lock:
            self.active_connections = max(0, self.active_connections - 1)

    def add_held(self, n: int) -> None:
        with self._lock:
            self.bytes_held += n

    def add_held_released(self, n: int) -> None:
        with self._lock:
            self.bytes_held_released += n

    def add_flushed(self, n: int) -> None:
        with self._lock:
            self.bytes_flushed += n

    def add_refused(self) -> None:
        with self._lock:
            self.refused_connections += 1

    def stats(self) -> dict:
        with self._lock:
            return {
                "pause_events": self.pause_events,
                "bytes_held": self.bytes_held,
                "bytes_held_released": self.bytes_held_released,
                "bytes_flushed": self.bytes_flushed,
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
                "refused_connections": self.refused_connections,
                "last_pause": self.last_pause,
                "paused_now": time.monotonic() < self._pause_until,
            }


def handle_client(client: socket.socket, target_host: str, target_port: int,
                  controller: PauseController) -> None:
    upstream = None
    controller.on_connect()
    try:
        upstream = socket.create_connection((target_host, target_port), timeout=10)
        upstream.settimeout(None)
        client.settimeout(None)
        sockets = [client, upstream]
        while True:
            try:
                readable, _, _ = select.select(sockets, [], [], 0.5)
            except (OSError, ValueError):
                break
            for sock in readable:
                if sock is client:
                    try:
                        data = client.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return  # client closed
                    try:
                        upstream.sendall(data)  # commands always go through
                    except OSError:
                        return
                else:
                    try:
                        data = upstream.recv(65536)
                    except OSError:
                        return
                    if not data:
                        return  # upstream closed
                    if controller.is_paused():
                        controller.add_held(len(data))
                        controller.wait_until_resumed()
                        try:
                            client.sendall(data)
                        except OSError:
                            return
                        controller.add_held_released(len(data))
                        controller.add_flushed(len(data))
                    else:
                        try:
                            client.sendall(data)
                        except OSError:
                            return
                        controller.add_flushed(len(data))
    finally:
        controller.on_disconnect()
        for sock in (client, upstream):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def control_server(control_port: int, controller: PauseController,
                  stats_path: Path, stop_event: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", control_port))
    srv.listen(16)
    srv.settimeout(0.5)

    def flush_stats() -> None:
        while not stop_event.is_set():
            try:
                stats_path.write_text(
                    json.dumps(controller.stats(), ensure_ascii=False, indent=2),
                    encoding="utf-8")
            except OSError:
                pass
            stop_event.wait(0.5)

    threading.Thread(target=flush_stats, daemon=True).start()
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5)
            try:
                line = conn.recv(4096).decode("ascii", "replace").strip()
            except OSError:
                line = ""
            parts = line.split()
            cmd = parts[0].upper() if parts else ""
            if cmd == "PING":
                reply = "OK pong\n"
            elif cmd == "PAUSE" and len(parts) >= 2:
                ms = int(parts[1])
                info = controller.pause(ms)
                reply = "OK PAUSE " + json.dumps(info) + "\n"
            elif cmd == "STATS":
                reply = "OK " + json.dumps(controller.stats()) + "\n"
            elif cmd == "SHUTDOWN":
                reply = "OK bye\n"
                try:
                    conn.sendall(reply.encode())
                except OSError:
                    pass
                stop_event.set()
                break
            else:
                reply = "ERR unknown command\n"
            try:
                conn.sendall(reply.encode())
            except OSError:
                pass
    srv.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default=config.PROXY_LISTEN_HOST)
    parser.add_argument("--listen-port", type=int, default=config.PROXY_LISTEN_PORT)
    parser.add_argument("--target-host", default=config.old_endpoint()[0])
    parser.add_argument("--target-port", type=int, default=config.old_endpoint()[1])
    parser.add_argument("--control-port", type=int, default=config.CONTROL_PORT)
    parser.add_argument("--runtime", default=str(config.runtime_dir()))
    args = parser.parse_args()

    runtime = Path(args.runtime)
    runtime.mkdir(parents=True, exist_ok=True)
    stats_path = runtime / "proxy_stats.json"
    controller = PauseController()
    stop_event = threading.Event()

    proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy_srv.bind((args.listen_host, args.listen_port))
    proxy_srv.listen(128)
    proxy_srv.settimeout(0.5)

    ctl = threading.Thread(target=control_server,
                           args=(args.control_port, controller, stats_path, stop_event),
                           daemon=True)
    ctl.start()
    print(f"[proxy] listening {args.listen_host}:{args.listen_port} -> "
          f"{args.target_host}:{args.target_port} control=127.0.0.1:{args.control_port}",
          flush=True)

    try:
        while not stop_event.is_set():
            try:
                client, addr = proxy_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                threading.Thread(
                    target=handle_client,
                    args=(client, args.target_host, args.target_port, controller),
                    daemon=True, name="proxy-conn").start()
            except RuntimeError:
                # Thread/pid limit: shed this connection instead of killing
                # the proxy; the drill will record the refusal.
                controller.add_refused()
                try:
                    client.close()
                except OSError:
                    pass
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        try:
            proxy_srv.close()
        except OSError:
            pass
        stats_path.write_text(json.dumps(controller.stats(), ensure_ascii=False, indent=2),
                              encoding="utf-8")
        print(f"[proxy] final stats: {json.dumps(controller.stats(), ensure_ascii=False)}",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
