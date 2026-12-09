"""
End-to-end cutover drill, runnable inside the isolated lab.

It stands up two upstream echo segments (old/new), one forwarder process, an
active health monitor and a config watcher, then:

  1. confirms new requests egress via the healthy segment,
  2. opens a long-lived session before the cutover,
  3. atomically rewrites the config (same process, no restart),
  4. proves the long session still flows over its original connection,
  5. proves new requests use the new confirmed-healthy egress,
  6. reports failures and connect-latency P99.
"""
from __future__ import annotations

import json
import os
import tempfile

from twisted.internet import defer, protocol, reactor, task
from twisted.internet.endpoints import TCP4ClientEndpoint, connectProtocol

from egress_cutover.config import ConfigWatcher
from egress_cutover.forwarder import (
    EgressRouter,
    ForwarderMetrics,
    ProxyServerFactory,
)
from egress_cutover.health import HealthMonitor


class Echo(protocol.Protocol):
    def dataReceived(self, data):
        self.transport.write(data)


class CountingEcho(protocol.ServerFactory):
    protocol = Echo

    def __init__(self):
        # Total TCP accepts (includes short-lived health probes).
        self.connections = 0

    def buildProtocol(self, addr):
        self.connections += 1
        return super().buildProtocol(addr)


class Client(protocol.Protocol):
    def __init__(self):
        self.data = defer.Deferred()

    def dataReceived(self, payload):
        if not self.data.called:
            self.data.callback(payload)


@defer.inlineCallbacks
def run_drill():
    old_factory = CountingEcho()
    new_factory = CountingEcho()
    old_port = yield reactor.listenTCP(0, old_factory, interface="127.0.0.1")
    new_port = yield reactor.listenTCP(0, new_factory, interface="127.0.0.1")

    workdir = tempfile.mkdtemp(prefix="cutover-drill-")
    config_path = os.path.join(workdir, "egress.json")
    listen = yield reactor.listenTCP(
        0, protocol.Factory(), interface="127.0.0.1"
    )
    listen_port_number = listen.getHost().port
    listen.stopListening()

    def write_config(healthy):
        payload = {
            "listen_port": listen_port_number,
            "connect_timeout": 2.0,
            "egress": [
                {"name": "old", "host": "127.0.0.1", "port": old_port.getHost().port},
                {"name": "new", "host": "127.0.0.1", "port": new_port.getHost().port},
            ],
            "healthy": healthy,
        }
        tmp = config_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        os.replace(tmp, config_path)

    write_config(["old"])

    router = EgressRouter(preference=[])
    metrics = ForwarderMetrics()
    watcher = ConfigWatcher(reactor, config_path, router, interval=0.1)
    watcher.start()
    monitor = HealthMonitor(
        reactor, router, interval=0.1, probe_timeout=1.0, connect_timeout=1.0
    )
    monitor.start()
    # Let the first sweep confirm "old" as healthy.
    yield task.deferLater(reactor, 0.3, lambda: None)

    factory = ProxyServerFactory(router, reactor, connect_timeout=2.0, metrics=metrics)

    # Count real forwarded sessions per egress, distinct from health probes.
    forwarded = {"old": 0, "new": 0}
    base_build = ProxyServerFactory.buildProtocol

    def counting_build(addr):
        proto = base_build(factory, addr)
        original_attach = proto.attachUpstream

        def attach_wrapper(upstream):
            forwarded[proto._egress.name] += 1
            return original_attach(upstream)

        proto.attachUpstream = attach_wrapper
        return proto

    factory.buildProtocol = counting_build
    forwarder_port = yield reactor.listenTCP(0, factory, interface="127.0.0.1")
    address = ("127.0.0.1", forwarder_port.getHost().port)

    @defer.inlineCallbacks
    def roundtrip(payload):
        client = yield connectProtocol(
            TCP4ClientEndpoint(reactor, *address), Client()
        )
        client.transport.write(payload)
        result = yield client.data
        client.transport.loseConnection()
        return result

    # 1. baseline: requests egress via old.
    first = yield roundtrip(b"baseline")
    assert first == b"baseline", first
    assert forwarded == {"old": 1, "new": 0}, forwarded

    # 2. long-lived session established before cutover.
    long_client = yield connectProtocol(TCP4ClientEndpoint(reactor, *address), Client())
    long_client.transport.write(b"long-before")
    assert (yield long_client.data) == b"long-before"
    # Baseline round trip + the long session both attach to the old segment.
    assert forwarded == {"old": 2, "new": 0}, forwarded
    old_sessions_at_cutover = forwarded["old"]

    # 3. simulated outage of the old segment + atomic config cutover.
    old_port.stopListening()
    write_config(["new"])
    yield task.deferLater(reactor, 0.4, lambda: None)  # watcher + health sweep

    # 4. the pre-existing long session is untouched and still carries data.
    long_client.data = defer.Deferred()
    long_client.transport.write(b"long-after")
    assert (yield long_client.data) == b"long-after"
    # No *new* session is attached to old after the cutover; the long session's
    # existing transport keeps working without re-dialling.
    assert forwarded["old"] == old_sessions_at_cutover, forwarded

    # 5. fresh requests now egress exclusively via the new healthy segment.
    for index in range(40):
        out = yield roundtrip(f"n{index}".encode())
        assert out == f"n{index}".encode()
    assert forwarded["new"] == 40, forwarded
    assert forwarded["old"] == old_sessions_at_cutover, forwarded

    # 6. zero healthy-traffic failures and P99 well inside the 90 ms budget.
    p99 = metrics.percentile(99)
    assert metrics.failures == 0, metrics.failures_by_egress
    assert p99 is not None and p99 < 90.0, p99

    long_client.transport.loseConnection()
    monitor.stop()
    watcher.stop()
    forwarder_port.stopListening()
    new_port.stopListening()
    print("DRILL OK")
    print(json.dumps(
        {
            "forwarded_sessions_by_egress": dict(forwarded),
            "successes": metrics.successes,
            "failures": metrics.failures,
            "refused_no_egress": metrics.refused_no_egress,
            "p99_connect_ms": round(p99, 4),
            "final_revision": router.revision,
            "healthy": sorted(router.healthy_names()),
        },
        indent=2,
    ))
    reactor.stop()


def main() -> None:
    reactor.callWhenRunning(run_drill)
    reactor.run()


if __name__ == "__main__":
    main()
