"""Command-line entry points for the proxy, origin and terminal view."""

from __future__ import annotations

import argparse
import asyncio

from tornado.httpserver import HTTPServer
from tornado.ioloop import IOLoop

from .monitor import print_once, watch
from .origin import make_origin_app
from .proxy import make_app


def run_origin(port: int) -> None:
    server = HTTPServer(make_origin_app())
    server.listen(port)
    print(f"origin listening on :{port}")
    IOLoop.current().start()


def run_proxy(port: int, upstream_host: str, upstream_port: int, buffer_cap: int) -> None:
    app, _pool = make_app(upstream_host, upstream_port, buffer_cap)
    server = HTTPServer(app, max_buffer_size=64 * 1024 * 1024)
    server.listen(port)
    print(f"proxy listening on :{port} -> {upstream_host}:{upstream_port}")
    IOLoop.current().start()


async def _watch(metrics_url: str, interval: float, once: bool) -> None:
    if once:
        print_once(metrics_url)
        return
    await watch(metrics_url, interval)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Back-pressure-aware delivery proxy")
    sub = parser.add_subparsers(dest="command", required=True)

    origin = sub.add_parser("origin", help="run the demo origin server")
    origin.add_argument("--port", type=int, default=9001)

    proxy = sub.add_parser("proxy", help="run the forwarding proxy")
    proxy.add_argument("--port", type=int, default=9000)
    proxy.add_argument("--upstream-host", default="127.0.0.1")
    proxy.add_argument("--upstream-port", type=int, default=9001)
    proxy.add_argument("--buffer-cap-mib", type=int, default=12)

    monitor = sub.add_parser("monitor", help="render the live terminal view")
    monitor.add_argument("--proxy-port", type=int, default=9000)
    monitor.add_argument("--interval", type=float, default=0.5)
    monitor.add_argument("--once", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "origin":
        run_origin(args.port)
    elif args.command == "proxy":
        run_proxy(
            args.port,
            args.upstream_host,
            args.upstream_port,
            args.buffer_cap_mib * 1024 * 1024,
        )
    else:
        url = f"http://127.0.0.1:{args.proxy_port}/__proxy__/metrics"
        asyncio.run(_watch(url, args.interval, args.once))


if __name__ == "__main__":
    main()
