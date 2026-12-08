"""Minimal RabbitMQ Management HTTP API client (stdlib only).

Used for broker-side, out-of-band evidence: actual queues, durable flags,
bindings, consumer counts and ready/unacked depths.  The delivery truth comes
from Kombu clients; this module lets the verifier cross-check the real broker
topology instead of trusting client-side bookkeeping.
"""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import BrokerEndpoint


class AdminError(RuntimeError):
    pass


class BrokerAdmin:
    def __init__(self, endpoint: BrokerEndpoint, timeout: float = 10.0):
        self.endpoint = endpoint
        self.timeout = timeout
        token = base64.b64encode(
            f"{endpoint.user}:{endpoint.password}".encode("utf-8")
        ).decode("ascii")
        self._auth = f"Basic {token}"
        # The brokers live on the private experiment network; never route
        # management traffic through an ambient HTTP(S) proxy.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(self, method: str, path: str, body: dict | None = None) -> Any:
        url = self.endpoint.mgmt_base + path
        data = None
        headers = {"Authorization": self._auth, "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read()
                if not raw:
                    return None
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise AdminError(f"{method} {path} -> HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise AdminError(f"{method} {path} unreachable: {exc.reason}") from exc

    @staticmethod
    def _vhost_path(suffix: str, vhost: str = "/") -> str:
        encoded_vhost = urllib.parse.quote(vhost, safe="")
        return f"/api/{suffix}/{encoded_vhost}"

    @staticmethod
    def _entity_path(kind: str, name: str, vhost: str = "/") -> str:
        # Management API routes are /api/<kind>/<vhost>/<name>; the default
        # vhost "/" must be encoded as "%2F" before the entity name.
        encoded_vhost = urllib.parse.quote(vhost, safe="")
        encoded_name = urllib.parse.quote(str(name), safe="")
        return f"/api/{kind}/{encoded_vhost}/{encoded_name}"

    # ---------------------------------------------------------------- queues
    def list_queues(self) -> list[dict]:
        return self._request("GET", self._vhost_path("queues")) or []

    def get_queue(self, name: str) -> dict | None:
        path = self._entity_path("queues", name)
        try:
            return self._request("GET", path)
        except AdminError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise

    def queue_depth(self, name: str) -> tuple[int, int, int]:
        """Return ``(messages_ready, messages_unacknowledged, consumers)``."""
        queue = self.get_queue(name)
        if queue is None:
            return (-1, -1, 0)
        return (
            int(queue.get("messages_ready", 0) or 0),
            int(queue.get("messages_unacknowledged", 0) or 0),
            int(queue.get("consumers", 0) or 0),
        )

    def wait_queue_drained(self, name: str, timeout: float = 45.0, interval: float = 0.25) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready, unacked, _ = self.queue_depth(name)
            if ready == 0 and unacked == 0:
                return True
            time.sleep(interval)
        ready, unacked, _ = self.queue_depth(name)
        return ready == 0 and unacked == 0

    def wait_consumers(self, name: str, min_count: int, timeout: float = 20.0, interval: float = 0.2) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _, _, consumers = self.queue_depth(name)
            if consumers >= min_count:
                return True
            time.sleep(interval)
        _, _, consumers = self.queue_depth(name)
        return consumers >= min_count

    # ------------------------------------------------------------- topology
    def list_bindings(self) -> list[dict]:
        return self._request("GET", self._vhost_path("bindings")) or []

    def bindings_from_exchange(self, exchange: str) -> list[dict]:
        return [
            binding
            for binding in self.list_bindings()
            if binding.get("source") == exchange and binding.get("vhost", "/") == self.endpoint.vhost
        ]

    def bound_queue_names(self, exchange: str) -> set[str]:
        return {
            binding.get("destination")
            for binding in self.bindings_from_exchange(exchange)
            if binding.get("destination_type") == "queue"
        }

    def list_exchanges(self) -> list[dict]:
        return self._request("GET", self._vhost_path("exchanges")) or []

    def list_consumers(self) -> list[dict]:
        return self._request("GET", "/api/consumers") or []

    def consumer_queue_names(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for consumer in self.list_consumers():
            queue = consumer.get("queue")
            if isinstance(queue, dict):
                name = queue.get("name")
            elif isinstance(queue, str):
                name = queue
            else:
                name = consumer.get("queue_name")
            if name:
                counts[name] = counts.get(name, 0) + 1
        return counts

    def snapshot(self, prefix: str, exchange: str) -> dict:
        queues = [
            {
                "name": q.get("name"),
                "durable": bool(q.get("durable")),
                "state": q.get("state"),
                "messages": q.get("messages"),
                "messages_ready": q.get("messages_ready"),
                "messages_unacknowledged": q.get("messages_unacknowledged"),
                "consumers": q.get("consumers"),
            }
            for q in self.list_queues()
            if str(q.get("name", "")).startswith(prefix)
        ]
        # Per-queue consumer counters from the list endpoint are the most
        # robust source; merge in the /api/consumers view as a cross-check.
        consumer_counts = {
            item["name"]: int(item.get("consumers") or 0)
            for item in queues if item.get("name")
        }
        for name, count in self.consumer_queue_names().items():
            if name.startswith(prefix):
                consumer_counts[name] = max(consumer_counts.get(name, 0), count)
        return {
            "broker": self.endpoint.label,
            "host": f"{self.endpoint.host}:{self.endpoint.port}",
            "queues": sorted(queues, key=lambda item: item["name"] or ""),
            "bound_queues_of_exchange": sorted(self.bound_queue_names(exchange)),
            "consumer_counts": {
                name: count for name, count in sorted(consumer_counts.items())
                if name.startswith(prefix)
            },
        }

    # -------------------------------------------------------------- cleanup
    def delete_queue(self, name: str) -> bool:
        path = self._entity_path("queues", name)
        try:
            self._request("DELETE", path)
            return True
        except AdminError as exc:
            if "HTTP 404" in str(exc):
                return False
            raise

    def delete_exchange(self, name: str) -> bool:
        path = self._entity_path("exchanges", name)
        try:
            self._request("DELETE", path)
            return True
        except AdminError as exc:
            if "HTTP 404" in str(exc):
                return False
            raise

    def reset_prefix(self, prefix: str) -> dict[str, int]:
        deleted_queues = 0
        deleted_exchanges = 0
        for queue in self.list_queues():
            name = str(queue.get("name", ""))
            if name.startswith(prefix):
                deleted_queues += int(self.delete_queue(name))
        for exchange in self.list_exchanges():
            name = str(exchange.get("name", ""))
            if name.startswith(prefix):
                deleted_exchanges += int(self.delete_exchange(name))
        return {"queues": deleted_queues, "exchanges": deleted_exchanges}
