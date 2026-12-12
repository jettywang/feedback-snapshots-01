"""Shared in-process proxy/origin harness for the test-suite."""

from __future__ import annotations

import socket
import threading
import time

from tornado.httpserver import HTTPServer
from tornado.ioloop import IOLoop

from delivery_proxy import client
from delivery_proxy.origin import make_origin_app
from delivery_proxy.proxy import make_app

BUFFER_CAP = 12 * 1024 * 1024


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def server_port(server: HTTPServer) -> int:
    bound = next(iter(server._sockets.values()))
    return bound.getsockname()[1]


class ProxyCluster:
    """Starts origin and proxy on one background IOLoop and stops both."""

    def __init__(self, buffer_cap: int = BUFFER_CAP) -> None:
        self.buffer_cap = buffer_cap
        self.loop: IOLoop | None = None
        self.thread: threading.Thread | None = None
        self.proxy_port = 0
        self.origin_port = 0
        self._ready = threading.Event()
        self._servers: list[HTTPServer] = []

    def start(self) -> "ProxyCluster":
        def run() -> None:
            loop = IOLoop()
            self.loop = loop
            loop.make_current()
            origin = HTTPServer(make_origin_app())
            origin.listen(0, "127.0.0.1")
            self.origin_port = server_port(origin)
            app, _pool = make_app("127.0.0.1", self.origin_port, self.buffer_cap)
            proxy = HTTPServer(app, max_buffer_size=64 * 1024 * 1024)
            proxy.listen(0, "127.0.0.1")
            self.proxy_port = server_port(proxy)
            self._servers = [origin, proxy]
            self._ready.set()
            loop.start()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        if not self._ready.wait(10):
            raise RuntimeError("proxy cluster failed to start")
        # Give the listeners a moment to accept on slow CI kernels.
        time.sleep(0.1)
        return self

    def stop(self) -> None:
        if self.loop is not None:
            self.loop.add_callback(self.loop.stop)
        if self.thread is not None:
            self.thread.join(timeout=5)
        for server in self._servers:
            server.stop()

    def fetch(self, path: str, **kwargs) -> client.FetchResult:
        return client.fetch("127.0.0.1", self.proxy_port, path, **kwargs)

    def pause_fetch(self, path: str, pause_after: int, pause_seconds: float, **kwargs):
        return client.pause_fetch(
            "127.0.0.1",
            self.proxy_port,
            path,
            pause_after_bytes=pause_after,
            pause_seconds=pause_seconds,
            **kwargs,
        )

    def slow_fetch(self, path: str, read_interval: float, **kwargs):
        return client.slow_fetch(
            "127.0.0.1", self.proxy_port, path, read_interval=read_interval, **kwargs
        )
