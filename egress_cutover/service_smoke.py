"""Boot the real service entry against a generated config and prove it listens."""
import json, os, tempfile
from twisted.internet import defer, protocol, reactor, task
from twisted.internet.endpoints import TCP4ClientEndpoint, connectProtocol
from egress_cutover.service import build_service


class Echo(protocol.Protocol):
    def dataReceived(self, data):
        self.transport.write(data)


class Client(protocol.Protocol):
    def __init__(self):
        self.data = defer.Deferred()

    def dataReceived(self, payload):
        if not self.data.called:
            self.data.callback(payload)


@defer.inlineCallbacks
def main():
    upstream = yield reactor.listenTCP(
        0, protocol.ServerFactory.forProtocol(Echo), interface="127.0.0.1"
    )
    workdir = tempfile.mkdtemp(prefix="svc-smoke-")
    cfg = os.path.join(workdir, "egress.json")
    with open(cfg, "w") as handle:
        json.dump(
            {
                "listen_port": 0,
                "connect_timeout": 1.0,
                "egress": [
                    {"name": "only", "host": "127.0.0.1",
                     "port": upstream.getHost().port}
                ],
                "healthy": ["only"],
            },
            handle,
        )
    router, metrics, watcher, monitor, listening = build_service(
        cfg, probe_interval=0.1
    )
    yield task.deferLater(reactor, 0.3, lambda: None)
    assert router.healthy_names() == frozenset({"only"}), router.healthy_names()
    client = yield connectProtocol(
        TCP4ClientEndpoint(
            reactor, "127.0.0.1", listening.getHost().port
        ),
        Client(),
    )
    client.transport.write(b"service")
    assert (yield client.data) == b"service"
    client.transport.loseConnection()
    monitor.stop()
    watcher.stop()
    listening.stopListening()
    upstream.stopListening()
    print("SERVICE SMOKE OK")
    reactor.stop()


reactor.callWhenRunning(main)
reactor.run()
