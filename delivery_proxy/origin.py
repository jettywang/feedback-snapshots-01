"""Origin server used by the scenario script and the test-suite.

Endpoints:

* ``/short`` -- a small fixed body, used for the P95 overhead measurement.
* ``/stream/<n>`` -- ``n`` KiB streamed in regular small chunks, so clients can
  observe progress, pause and resume at their own pace.
* ``/slow/<kbps>`` -- bandwidth-shaped responses for slow-reader tests.
"""

from __future__ import annotations

import asyncio

from tornado import web

CHUNK = 4096


class ShortHandler(web.RequestHandler):
    async def get(self) -> None:
        self.set_header("Content-Type", "application/octet-stream")
        self.finish(b"x" * 1024)


class StreamHandler(web.RequestHandler):
    async def get(self, size_kib: int) -> None:
        size_kib = int(size_kib)
        total = size_kib * 1024
        self.set_header("Content-Type", "application/octet-stream")
        self.set_header("Content-Length", str(total))
        await self.flush()
        sent = 0
        chunk = b"o" * CHUNK
        while sent < total:
            piece = chunk[: min(CHUNK, total - sent)]
            self.write(piece)
            await self.flush()
            sent += len(piece)
            await asyncio.sleep(0.02)


class SlowHandler(web.RequestHandler):
    async def get(self, kbps: int) -> None:
        kbps = int(kbps)
        total = 512 * 1024
        self.set_header("Content-Type", "application/octet-stream")
        self.set_header("Content-Length", str(total))
        await self.flush()
        pace = max(1, (kbps * 1024 // 8) // CHUNK)
        delay = 1.0 / pace
        sent = 0
        chunk = b"s" * CHUNK
        while sent < total:
            piece = chunk[: min(CHUNK, total - sent)]
            self.write(piece)
            await self.flush()
            sent += len(piece)
            await asyncio.sleep(delay)


def make_origin_app() -> web.Application:
    return web.Application(
        [
            (r"/short", ShortHandler),
            # An optional leading segment lets tests address distinct proxy
            # routes (/alpha/..., /beta/...) while sharing one origin handler.
            (r"(?:/[A-Za-z0-9_-]+)?/stream/(\d+)", StreamHandler),
            (r"(?:/[A-Za-z0-9_-]+)?/slow/(\d+)", SlowHandler),
        ]
    )
