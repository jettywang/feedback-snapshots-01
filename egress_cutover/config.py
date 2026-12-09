"""
Hot-reloadable egress configuration.

The on-disk format is a small JSON document::

    {
      "listen_port": 9000,
      "connect_timeout": 5.0,
      "egress": [
        {"name": "healthy-a", "host": "127.0.0.1", "port": 9101},
        {"name": "healthy-b", "host": "127.0.0.1", "port": 9102}
      ],
      "healthy": ["healthy-a"]
    }

Reloading never restarts the listening socket or the reactor.  It atomically
swaps the router's preference; established sessions keep their bound egress
and only new requests consult the refreshed view.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

from twisted.internet.interfaces import IReactorTime
from twisted.logger import Logger

from .forwarder import Egress, EgressRouter


@dataclass(frozen=True)
class EgressConfig:
    listen_port: int
    egress: tuple[Egress, ...]
    healthy: frozenset[str]
    connect_timeout: float = 5.0


def parse_config(raw: dict) -> EgressConfig:
    egress_list = []
    for item in raw["egress"]:
        egress_list.append(
            Egress(name=str(item["name"]), host=str(item["host"]), port=int(item["port"]))
        )
    if not egress_list:
        raise ValueError("configuration must define at least one egress")
    healthy = frozenset(str(name) for name in raw.get("healthy", ()))
    known = frozenset(e.name for e in egress_list)
    unknown = healthy.difference(known)
    if unknown:
        raise ValueError(f"healthy names not present in egress list: {sorted(unknown)}")
    return EgressConfig(
        listen_port=int(raw["listen_port"]),
        egress=tuple(egress_list),
        healthy=healthy,
        connect_timeout=float(raw.get("connect_timeout", 5.0)),
    )


def load_config(path: str) -> EgressConfig:
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    return parse_config(raw)


class ConfigWatcher:
    """
    Poll a config file for atomic replacements and apply them to the router.

    The file is expected to be replaced atomically (write-temp + rename), so a
    reader never observes a half-written document.  A failed parse or missing
    file is logged and the previously applied configuration stays in force; a
    bad deploy can never empty the egress table silently.
    """

    def __init__(
        self,
        reactor: IReactorTime,
        path: str,
        router: EgressRouter,
        interval: float = 1.0,
        log: Logger | None = None,
    ) -> None:
        self.reactor = reactor
        self.path = path
        self.router = router
        self.interval = interval
        self.log = log or Logger()
        self._last_mtime: float | None = None
        self._call = None
        self._running = False

    def start(self) -> EgressConfig:
        config = self._apply(initial=True)
        self._running = True
        self._schedule()
        return config

    def stop(self) -> None:
        self._running = False
        if self._call is not None and self._call.active():
            self._call.cancel()
        self._call = None

    def _schedule(self) -> None:
        if self._running:
            self._call = self.reactor.callLater(self.interval, self._poll)

    def _poll(self) -> None:
        try:
            mtime = os.stat(self.path).st_mtime
        except FileNotFoundError:
            self.log.error("config {path} disappeared; keeping current preference", path=self.path)
            self._schedule()
            return
        if self._last_mtime is None or mtime != self._last_mtime:
            self._apply(initial=False)
            self._last_mtime = mtime
        self._schedule()

    def reload_now(self) -> EgressConfig | None:
        """Force a reload (used by the SIGHUP handler)."""
        return self._apply(initial=False)

    def _apply(self, initial: bool) -> EgressConfig:
        try:
            config = load_config(self.path)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            self.log.error(
                "ignoring invalid config {path}: {exc}", path=self.path, exc=exc
            )
            if initial:
                raise
            return self._current()
        self.router.apply_preference(config.egress, config.healthy)
        self._last_mtime = self._safe_mtime()
        self.log.info(
            "applied config revision {r} with {n} egress(es)",
            r=self.router.revision,
            n=len(config.egress),
        )
        return config

    def _safe_mtime(self) -> float | None:
        try:
            return os.stat(self.path).st_mtime
        except OSError:
            return None

    def _current(self) -> EgressConfig | None:
        snapshot = self.router.snapshot()
        if not snapshot:
            return None
        return EgressConfig(
            listen_port=0,
            egress=tuple(snapshot),
            healthy=self.router.healthy_names(),
        )
