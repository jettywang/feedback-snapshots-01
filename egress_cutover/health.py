"""
Active health monitoring for egress endpoints.

A single :class:`HealthMonitor` periodically attempts a short TCP connection
to every egress in the router's current preference.  Only a *successful* probe
marks an egress healthy; a failed or timed-out probe marks it down.  Results
are applied through the router, so the data path's ``select()`` never sees a
half-updated view.

The monitor is read-only with respect to established sessions: it changes only
the flags that influence *future* request selection.
"""
from __future__ import annotations

from twisted.internet import protocol
from twisted.internet.interfaces import IDelayedCall, IReactorTCP
from twisted.logger import Logger
from twisted.python.failure import Failure

from .forwarder import Egress, EgressRouter


class _ProbeProtocol(protocol.Protocol):
    """Minimal protocol: connecting successfully is the whole signal."""

    factory: "_ProbeClientFactory"

    def connectionMade(self) -> None:
        self.factory._report(True)
        self.transport.loseConnection()


class _ProbeClientFactory(protocol.ClientFactory):
    protocol = _ProbeProtocol

    def __init__(self, egress: Egress, on_result) -> None:
        self.egress = egress
        self._on_result = on_result
        self._finished = False
        self.timeout_call: IDelayedCall | None = None

    def _report(self, healthy: bool) -> None:
        if self._finished:
            return
        self._finished = True
        if self.timeout_call is not None and self.timeout_call.active():
            self.timeout_call.cancel()
        self._on_result(self.egress.name, healthy)

    def clientConnectionFailed(self, connector, reason: Failure) -> None:
        self._report(False)

    def clientConnectionLost(self, connector, reason: Failure) -> None:
        # Fires after a successful probe's immediate disconnect; already settled.
        if not self._finished:  # pragma: no cover - defensive
            self._report(False)


class HealthMonitor:
    """Periodically probe every configured egress and update the router."""

    def __init__(
        self,
        reactor,
        router: EgressRouter,
        probe_timeout: float = 2.0,
        interval: float = 1.0,
        connect_timeout: float = 2.0,
        log: Logger | None = None,
    ) -> None:
        self.reactor: IReactorTCP = reactor
        self.router = router
        self.probe_timeout = probe_timeout
        self.interval = interval
        self.connect_timeout = connect_timeout
        self.log = log or Logger()
        self._sweep_call: IDelayedCall | None = None
        self._running = False

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        # Probe immediately so a healthy egress is confirmed without waiting a
        # full interval, then schedule the periodic sweep.
        self._sweep_call = self.reactor.callLater(0.0, self._sweep)

    def stop(self) -> None:
        self._running = False
        if self._sweep_call is not None and self._sweep_call.active():
            self._sweep_call.cancel()
        self._sweep_call = None

    def _schedule_next(self) -> None:
        if not self._running:
            return
        self._sweep_call = self.reactor.callLater(self.interval, self._sweep)

    def _sweep(self) -> None:
        for egress in self.router.snapshot():
            # At most one probe per egress at a time so a stuck probe cannot
            # pile up duplicate attempts.
            if not self.router.probe_due(egress.name):
                continue
            self._launch_probe(egress)
        self._schedule_next()

    def _launch_probe(self, egress: Egress) -> None:
        factory = _ProbeClientFactory(egress, self._on_probe_result)
        factory.timeout_call = self.reactor.callLater(
            self.probe_timeout, self._on_timeout, factory
        )
        try:
            self.reactor.connectTCP(
                egress.host,
                egress.port,
                factory,
                timeout=self.connect_timeout,
            )
        except Exception:  # pragma: no cover - defensive: keep monitor alive
            self.log.failure("failed to launch probe for {name}", name=egress.name)
            if factory.timeout_call.active():
                factory.timeout_call.cancel()
            self.router.probe_finished(egress.name)

    def _on_timeout(self, factory: _ProbeClientFactory) -> None:
        # No success/failure arrived within the budget: treat as unhealthy and
        # release the in-flight slot.  A healthy egress is re-confirmed next
        # sweep.
        factory._report(False)
        self.router.probe_finished(factory.egress.name)

    def _on_probe_result(self, name: str, healthy: bool) -> None:
        self.router.probe_finished(name)
        changed = self.router.mark_health(name, healthy)
        if changed:
            self.log.info(
                "health monitor: {name} reported healthy={healthy}",
                name=name,
                healthy=healthy,
            )
