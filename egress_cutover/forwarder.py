"""
Hot-reconfigurable TCP port forwarder.

Unlike :class:`twisted.protocols.portforward.ProxyFactory`, the upstream
(egress) endpoint is **not** frozen on a factory at construction time.  Every
newly accepted downstream connection asks the shared, lock-protected router
for the currently *confirmed healthy* egress at the moment that request is
served.

Guarantees provided by this module:

* Applying a new preference takes effect inside the running process; the
  listening socket and the reactor are never restarted.
* Already established sessions keep the exact upstream transport they were
  built on.  Nothing re-routes or touches a live session.
* A newly accepted request only ever opens a connection to a confirmed
  healthy egress.
* Each request owns its own :class:`UpstreamClientFactory` and therefore its
  own connection attempt.  A connection result that arrives late (after the
  downstream has gone away, or after a preference change) is consumed by the
  factory of the request that started it and is never handed to a different
  request.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock
from typing import Iterable, Sequence

from twisted.internet import protocol
from twisted.internet.endpoints import TCP4ClientEndpoint
from twisted.internet.error import ConnectionDone
from twisted.internet.interfaces import IAddress, IReactorTCP, IStreamClientEndpoint
from twisted.logger import Logger
from twisted.python.failure import Failure


@dataclass(frozen=True)
class Egress:
    """A candidate upstream egress endpoint."""

    name: str
    host: str
    port: int

    def endpoint(self, reactor: IReactorTCP, timeout: float) -> IStreamClientEndpoint:
        return TCP4ClientEndpoint(reactor, self.host, self.port, timeout=timeout)


@dataclass
class _EgressState:
    """Mutable bookkeeping for one egress."""

    egress: Egress
    healthy: bool = False
    in_flight_probes: int = 0


class EgressRouter:
    """
    Thread-safe holder of the egress preference and health knowledge.

    The router is the single source of truth consulted by newly accepted
    requests.  Configuration changes and probe results swap state atomically,
    so a request either sees the full old view or the full new view and never a
    partially applied configuration.
    """

    def __init__(
        self,
        preference: Sequence[Egress],
        healthy: Iterable[str] = (),
        log: Logger | None = None,
    ) -> None:
        self._lock = Lock()
        self._log = log or Logger()
        self._states: dict[str, _EgressState] = {}
        self._order: list[str] = []
        self._revision = 0
        self._apply_preference(list(preference), set(healthy), increment=False)

    # -- introspection ----------------------------------------------------

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def snapshot(self) -> list[Egress]:
        """Return the current preference order (a copy, safe to iterate)."""
        with self._lock:
            return [self._states[name].egress for name in self._order]

    def healthy_names(self) -> frozenset[str]:
        with self._lock:
            return frozenset(
                name for name in self._order if self._states[name].healthy
            )

    # -- configuration ----------------------------------------------------

    def apply_preference(
        self, preference: Sequence[Egress], healthy: Iterable[str] = ()
    ) -> int:
        """
        Replace the preference order and the confirmed-healthy set atomically.

        Only newly accepted connections are affected; established sessions are
        untouched because each one already holds its own bound egress.
        """
        return self._apply_preference(list(preference), set(healthy))

    def _apply_preference(
        self, preference: list[Egress], healthy: set[str], increment: bool = True
    ) -> int:
        names: list[str] = []
        states: dict[str, _EgressState] = {}
        for egress in preference:
            if egress.name in states:
                raise ValueError(f"duplicate egress name: {egress.name!r}")
            names.append(egress.name)
            states[egress.name] = _EgressState(
                egress=egress, healthy=egress.name in healthy
            )
        unknown = healthy.difference(names)
        if unknown:
            raise ValueError(
                f"healthy flags for unknown egress(es): {sorted(unknown)}"
            )
        with self._lock:
            if increment:
                self._revision += 1
            self._order = names
            self._states = states
            revision = self._revision
        self._log.info(
            "egress preference updated (revision {revision}): order={order} "
            "healthy={healthy}",
            revision=revision,
            order=names,
            healthy=sorted(healthy),
        )
        return revision

    # -- health -----------------------------------------------------------

    def mark_health(self, name: str, healthy: bool) -> bool:
        """
        Record a health-probe result.

        Returns True when the health flag actually changed.  Results for an
        egress that has since been removed from the preference are ignored so a
        stale probe cannot resurrect a retired address.
        """
        with self._lock:
            state = self._states.get(name)
            if state is None:
                self._log.info(
                    "ignoring health result for retired egress {name}", name=name
                )
                return False
            if state.healthy == healthy:
                return False
            state.healthy = healthy
            revision = self._revision
        self._log.info(
            "egress {name} health -> {healthy} (revision {revision})",
            name=name,
            healthy=healthy,
            revision=revision,
        )
        return True

    def select(self) -> Egress | None:
        """
        Return the first confirmed-healthy egress in preference order.

        ``None`` means there is no confirmed healthy egress right now; callers
        must fail the request rather than guessing an address.
        """
        with self._lock:
            for name in self._order:
                state = self._states[name]
                if state.healthy:
                    return state.egress
            return None

    # -- active probing bookkeeping --------------------------------------

    def probe_due(self, name: str) -> bool:
        """Register an in-flight probe if none is running for ``name``."""
        with self._lock:
            state = self._states.get(name)
            if state is None or state.in_flight_probes > 0:
                return False
            state.in_flight_probes += 1
            return True

    def probe_finished(self, name: str) -> None:
        with self._lock:
            state = self._states.get(name)
            if state is not None and state.in_flight_probes > 0:
                state.in_flight_probes -= 1


@dataclass
class ForwarderMetrics:
    """In-process counters and connect-latency samples for forwarded traffic."""

    successes: int = 0
    failures: int = 0
    refused_no_egress: int = 0
    failures_by_egress: dict[str, int] = field(default_factory=dict)
    _latency_ms: list[float] = field(default_factory=list)

    def record_success(self, latency_ms: float) -> None:
        self.successes += 1
        self._latency_ms.append(latency_ms)

    def record_failure(self, egress_name: str) -> None:
        self.failures += 1
        self.failures_by_egress[egress_name] = (
            self.failures_by_egress.get(egress_name, 0) + 1
        )

    def record_refused(self) -> None:
        self.refused_no_egress += 1

    def percentile(self, pct: float) -> float | None:
        if not self._latency_ms:
            return None
        ordered = sorted(self._latency_ms)
        if len(ordered) == 1:
            return ordered[0]
        rank = (pct / 100.0) * (len(ordered) - 1)
        low = int(rank)
        high = min(low + 1, len(ordered) - 1)
        frac = rank - low
        return ordered[low] + (ordered[high] - ordered[low]) * frac


class UpstreamClient(protocol.Protocol):
    """
    Upstream-side half of one forwarded session.

    Permanently paired with the single :class:`ProxyServer` that initiated it.
    """

    peer: "ProxyServer | None" = None
    factory: "UpstreamClientFactory"

    def setPeer(self, peer: "ProxyServer") -> None:
        self.peer = peer

    def connectionMade(self) -> None:
        assert self.peer is not None
        self.peer.attachUpstream(self)

    def dataReceived(self, data: bytes) -> None:
        assert self.peer is not None
        self.peer.transport.write(data)

    def connectionLost(self, reason: Failure = ConnectionDone) -> None:
        if self.peer is not None:
            peer = self.peer
            self.peer = None
            peer.upstreamLost(reason)


class UpstreamClientFactory(protocol.ClientFactory):
    """
    One factory instance per accepted downstream request.

    Because the factory is request-scoped, Twisted delivers the success or
    failure of *this* attempt back to *this* object.  A late result can only
    affect the request that started the attempt and can never be reassigned to
    another request sharing the process.
    """

    protocol = UpstreamClient

    def __init__(self, server: "ProxyServer", egress: Egress, log: Logger) -> None:
        self.server = server
        self.egress = egress
        self._log = log
        self._settled = False

    def buildProtocol(self, addr: IAddress | None) -> UpstreamClient:
        proto = UpstreamClient()
        proto.setPeer(self.server)
        return proto

    def clientConnectionFailed(self, connector, reason: Failure) -> None:
        # Idempotent: a result that arrives after the downstream left still
        # lands here, on this request's factory, and is dropped if already
        # settled, so it can never be reassigned to another request.
        if self._settled:
            return
        self._settled = True
        message = (
            reason.getErrorMessage()
            if isinstance(reason, Failure)
            else str(reason)
        )
        self._log.info(
            "upstream attempt to {name} ({host}:{port}) failed: {reason}",
            name=self.egress.name,
            host=self.egress.host,
            port=self.egress.port,
            reason=message,
        )
        self.server.upstreamAttemptFailed(self, reason)

    def clientConnectionLost(self, connector, reason: Failure) -> None:
        # A connected upstream that drops later is torn down through
        # UpstreamClient.connectionLost; nothing extra to do on the factory.
        return


class ProxyServer(protocol.Protocol):
    """
    One accepted downstream connection.

    On ``connectionMade`` it asks the router for a healthy egress and starts a
    private upstream attempt.  The chosen egress is bound to the request for
    its whole lifetime.
    """

    factory: "ProxyServerFactory"
    transport: protocol.Transport

    def __init__(self) -> None:
        self._upstream: UpstreamClient | None = None
        self._client_factory: UpstreamClientFactory | None = None
        self._connector = None
        self._closed = False
        self._buffered: list[bytes] = []
        self._start_time: float | None = None
        self._egress: Egress | None = None

    # -- lifecycle --------------------------------------------------------

    def connectionMade(self) -> None:
        # Hold all downstream data until a healthy upstream is attached.
        self.transport.pauseProducing()
        router = self.factory.router
        egress = router.select()
        if egress is None:
            self.factory.log.info(
                "no confirmed healthy egress; refusing request (revision {r})",
                r=router.revision,
            )
            self.factory.metrics.record_refused()
            self.transport.loseConnection()
            return
        self._startUpstreamAttempt(egress)

    def _startUpstreamAttempt(self, egress: Egress) -> None:
        self._egress = egress
        self._start_time = self.factory.reactor.seconds()
        client_factory = UpstreamClientFactory(
            server=self, egress=egress, log=self.factory.log
        )
        self._client_factory = client_factory
        self.factory.log.info(
            "new request -> egress {name} ({host}:{port}) revision {r}",
            name=egress.name,
            host=egress.host,
            port=egress.port,
            r=self.factory.router.revision,
        )
        self._connector = self.factory.reactor.connectTCP(
            egress.host,
            egress.port,
            client_factory,
            timeout=self.factory.connect_timeout,
        )

    # -- upstream wiring --------------------------------------------------

    def attachUpstream(self, upstream: UpstreamClient) -> None:
        if self._closed:
            # Downstream went away during the handshake; close the new upstream.
            upstream.transport.loseConnection()
            return
        self._upstream = upstream
        # Bidirectional flow control so a slow peer cannot balloon memory.
        # Each side's transport consumes data produced by the *other* side.
        upstream.transport.registerProducer(self.transport, True)
        self.transport.registerProducer(upstream.transport, True)
        # Note: this mirrors twisted.protocols.portforward, where the peer
        # transport is registered as the streaming producer of this one.
        if self._start_time is not None:
            latency_ms = (
                self.factory.reactor.seconds() - self._start_time
            ) * 1000.0
            self.factory.metrics.record_success(latency_ms)
        for chunk in self._buffered:
            upstream.transport.write(chunk)
        self._buffered.clear()
        self.transport.resumeProducing()

    def upstreamAttemptFailed(
        self, client_factory: UpstreamClientFactory, reason: Failure
    ) -> None:
        if self._closed:
            return
        # The selection contract guarantees the address was healthy when
        # chosen; a failure is an attempt-level failure for this request only.
        # We do not silently retry onto a different address here, because a
        # retried attempt could complete out of order and let a late result be
        # confused with another request.  The health checker will mark the
        # address down and the next request selects a healthy peer.
        self.factory.metrics.record_failure(client_factory.egress.name)
        self.transport.loseConnection()

    def upstreamLost(self, reason: Failure) -> None:
        self._upstream = None
        if not self._closed:
            self.transport.loseConnection()

    # -- downstream I/O ---------------------------------------------------

    def dataReceived(self, data: bytes) -> None:
        if self._upstream is not None:
            self._upstream.transport.write(data)
        else:
            # Still waiting for the upstream handshake; buffer briefly.
            self._buffered.append(data)

    def connectionLost(self, reason: Failure = ConnectionDone) -> None:
        self._closed = True
        if self._upstream is not None:
            upstream = self._upstream
            self._upstream = None
            upstream.transport.loseConnection()
        elif self._client_factory is not None and self._connector is not None:
            # Abort our own in-flight attempt.  Any result that still arrives is
            # delivered to this request's (idempotent) factory, never reused for
            # another request.
            if self._connector.state == "connecting":
                self._connector.stopConnecting()


class ProxyServerFactory(protocol.Factory):
    """
    Factory for the listening side.  Holds the router, reactor and metrics
    shared by every request, but never a per-request upstream endpoint.
    """

    protocol = ProxyServer

    def __init__(
        self,
        router: EgressRouter,
        reactor,
        connect_timeout: float = 5.0,
        metrics: ForwarderMetrics | None = None,
        log: Logger | None = None,
    ) -> None:
        self.router = router
        self.reactor = reactor
        self.connect_timeout = connect_timeout
        self.metrics = metrics or ForwarderMetrics()
        self.log = log or Logger()


def run_forwarder(
    reactor,
    listen_port: int,
    router: EgressRouter,
    connect_timeout: float = 5.0,
    interface: str = "0.0.0.0",
) -> object:
    """Wire the listening socket to a router.  Returns the listening port."""
    factory = ProxyServerFactory(router, reactor, connect_timeout=connect_timeout)
    return reactor.listenTCP(listen_port, factory, interface=interface)
