"""
Service entry point wiring the listening forwarder, health monitor and
hot-reloadable configuration together.

Run with::

    python -m egress_cutover --config /path/to/config.json

A SIGHUP, or an atomic replacement of the config file, re-applies the egress
preference inside the same process without dropping the listening socket or
any established session.
"""
from __future__ import annotations

import argparse
import signal

from twisted.internet import reactor

from .config import ConfigWatcher
from .forwarder import EgressRouter, ForwarderMetrics, ProxyServerFactory
from .health import HealthMonitor


def build_service(config_path: str, probe_interval: float = 1.0):
    router = EgressRouter(preference=[])
    metrics = ForwarderMetrics()
    watcher = ConfigWatcher(reactor, config_path, router)
    config = watcher.start()

    monitor = HealthMonitor(
        reactor,
        router,
        interval=probe_interval,
        probe_timeout=max(1.0, config.connect_timeout),
        connect_timeout=max(1.0, config.connect_timeout),
    )
    monitor.start()

    factory = ProxyServerFactory(
        router, reactor, connect_timeout=config.connect_timeout, metrics=metrics
    )
    listening_port = reactor.listenTCP(config.listen_port, factory)

    def handle_hup(signum, frame) -> None:  # pragma: no cover - signal path
        watcher.reload_now()

    signal.signal(signal.SIGHUP, handle_hup)
    return router, metrics, watcher, monitor, listening_port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="path to egress JSON config")
    parser.add_argument(
        "--probe-interval", type=float, default=1.0, help="health sweep interval"
    )
    args = parser.parse_args(argv)

    router, metrics, watcher, monitor, listening_port = build_service(
        args.config, probe_interval=args.probe_interval
    )

    def shutdown() -> None:
        monitor.stop()
        watcher.stop()
        listening_port.stopListening()
        reactor.stop()

    signal.signal(signal.SIGTERM, lambda *a: reactor.callFromThread(shutdown))
    signal.signal(signal.SIGINT, lambda *a: reactor.callFromThread(shutdown))
    reactor.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
