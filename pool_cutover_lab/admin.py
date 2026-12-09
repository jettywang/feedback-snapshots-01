"""RabbitMQ Management HTTP API helpers (stdlib only).

Out-of-band broker evidence: live AMQP connection counts per endpoint and
queue depths.  The drill's publish truth comes from Kombu; this module lets
the verifier cross-check the real brokers instead of trusting client bookkeeping.
"""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import Endpoint


class AdminClient:
    def __init__(self, endpoint: Endpoint, timeout: float = 5.0):
        self.endpoint = endpoint
        self.timeout = timeout
        token = base64.b64encode(
            f"{endpoint.user}:{endpoint.password}".encode()).decode("ascii")
        self._auth = f"Basic {token}"
        # The brokers live on the private experiment network; never route
        # management traffic through an ambient HTTP(S) proxy.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))

    def _get(self, path: str):
        request = urllib.request.Request(
            self.endpoint.mgmt_base + path,
            headers={"Authorization": self._auth, "Accept": "application/json"})
        with self._opener.open(request, timeout=self.timeout) as response:
            raw = response.read()
        return json.loads(raw.decode("utf-8")) if raw else None

    def connection_count(self) -> int:
        try:
            connections = self._get("/api/connections") or []
            return len(connections)
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return -1

    def queue_depth(self, name: str) -> tuple[int, int]:
        encoded = urllib.parse.quote(name, safe="")
        vhost = urllib.parse.quote(self.endpoint.vhost, safe="")
        try:
            queue = self._get(f"/api/queues/{vhost}/{encoded}") or {}
            return int(queue.get("messages_ready", 0) or 0), int(
                queue.get("messages", 0) or 0)
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return -1, -1


class ConnectionSampler:
    """Polls /api/connections on both brokers and records the peak total."""

    def __init__(self, old: Endpoint, new: Endpoint, interval: float = 0.05):
        self.clients = {
            "old": None if old.memory else AdminClient(old),
            "new": None if new.memory else AdminClient(new),
        }
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[dict] = []
        self.peak_per_broker = {"old": 0, "new": 0}
        self.peak_total = 0

    def start(self) -> None:
        if all(client is None for client in self.clients.values()):
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            row = {"t": time.monotonic()}
            total = 0
            for label, client in self.clients.items():
                count = 0 if client is None else client.connection_count()
                row[label] = count
                if count > self.peak_per_broker[label]:
                    self.peak_per_broker[label] = max(
                        self.peak_per_broker[label], count)
                if count >= 0:
                    total += count
            row["total"] = total
            self.samples.append(row)
            if total > self.peak_total:
                self.peak_total = total
            self._stop.wait(self.interval)

    def stop(self) -> dict:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        return {"peak_per_broker": self.peak_per_broker,
                "peak_total": self.peak_total, "samples": len(self.samples)}
