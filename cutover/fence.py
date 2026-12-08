"""Generation fence: keep a cluster client's redirects inside its own cluster.

During an online cluster-to-cluster cutover the retired cluster keeps
resharding and its late ASK/MOVED replies (and a fault injector simulating a
late redirect from an old address) can name endpoints of the *other*
independent cluster. A plain client would patch its slot table with those
addresses and route new-generation writes back to the old cluster, which is
the reported counter regression.

``TopologyFence`` is passed to :class:`redis.cluster.RedisCluster` as
``redirect_guard``. It only accepts redirect targets whose remapped endpoint is
part of this client's own discovered topology (or an explicitly trusted seed).
"""

from __future__ import annotations

import threading
import time
from typing import Iterable, Tuple


class TopologyFence:
    def __init__(self, name: str, trusted: Iterable[Tuple[str, int]] = ()):
        self.name = name
        self._allowed: set[tuple[str, int]] = {
            (str(host), int(port)) for host, port in trusted
        }
        self._lock = threading.Lock()
        self.reject_count = 0
        self.accept_count = 0
        self.events: list[dict] = []

    def add_endpoint(self, host: str, port: int) -> None:
        with self._lock:
            self._allowed.add((str(host), int(port)))

    def sync_from_nodes_manager(self, nodes_manager) -> None:
        """Adopt the reachable (post-remap) endpoints of the current topology."""
        with nodes_manager._lock:
            nodes = list(nodes_manager.nodes_cache.values())
        for node in nodes:
            self.add_endpoint(node.host, node.port)

    def allow(self, host: str, port: int, kind: str) -> bool:
        endpoint = (str(host), int(port))
        with self._lock:
            ok = endpoint in self._allowed
            if ok:
                self.accept_count += 1
            else:
                self.reject_count += 1
                if len(self.events) < 200:
                    self.events.append(
                        {
                            "ts": time.monotonic(),
                            "host": endpoint[0],
                            "port": endpoint[1],
                            "kind": kind,
                            "fence": self.name,
                        }
                    )
        return ok

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "name": self.name,
                "allowed": sorted(self._allowed),
                "accept_count": self.accept_count,
                "reject_count": self.reject_count,
                "rejected": list(self.events),
            }
