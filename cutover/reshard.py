"""Drive real Redis Cluster slot migrations on the retired (old) cluster.

A migration cycle follows the server protocol that produces the ASK/MOVED
alternation from the prompt:

1. ``CLUSTER SETSLOT <s> MIGRATING <dst-id>`` on the source;
2. ``CLUSTER SETSLOT <s> IMPORTING <src-id>`` on the destination;
3. move the experiment's keys with ``MIGRATE`` (the group shares one hash tag,
   so every ledger/decoy key is in slot ``s``);
4. hold the migrating window briefly so live pipelines meet ``-ASK``;
5. ``CLUSTER SETSLOT <s> NODE <dst-id>`` on every node, after which the slot
   has a permanent new owner and clients observe ``-MOVED`` and patch.

Cycles alternate the slot between the three masters, so a run covers repeated
ASK-then-MOVED transitions under continuous writes.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Sequence

import redis

logger = logging.getLogger("cutover.reshard")


class ClusterResharder:
    def __init__(
        self,
        name: str,
        nodes: Sequence[tuple[str, int, str]],
        slot: int,
        keys: Sequence[str],
        record: Callable[[dict], None] | None = None,
        socket_timeout: float = 6.0,
        start_index: int = 0,
    ):
        self.name = name
        self.nodes = list(nodes)  # (host, port, node_id)
        self.slot = slot
        self.keys = list(keys)
        self.record = record or (lambda event: None)
        self._clients: dict[str, redis.Redis] = {}
        for host, port, _node_id in self.nodes:
            self._clients[f"{host}:{port}"] = redis.Redis(
                host=host,
                port=port,
                decode_responses=True,
                protocol=2,
                socket_timeout=socket_timeout,
                socket_connect_timeout=socket_timeout,
                retry_on_timeout=False,
            )
        self.cycles = 0
        self.migrated_keys_total = 0
        self.errors = 0
        self._stop = threading.Event()
        # Index of the node currently owning the slot. A fresh resharder for a
        # later phase must be told the real owner left by the previous phase,
        # otherwise its first MIGRATING/IMPORTING calls target a non-owner.
        self.current_index = start_index % len(self.nodes)

    def stop(self) -> None:
        self._stop.set()

    def _client(self, node: tuple[str, int, str]) -> redis.Redis:
        host, port, _ = node
        return self._clients[f"{host}:{port}"]

    def _admin(self, node: tuple[str, int, str], command: str, *args) -> None:
        try:
            self._client(node).execute_command(
                "CLUSTER", "SETSLOT", self.slot, command, *args
            )
        except Exception as exc:  # noqa: BLE001 - admin best effort, keep cycling
            self.errors += 1
            logger.warning("SETSLOT %s on %s failed: %s", command, node[0], exc)
            self.record(
                {
                    "kind": "admin_error",
                    "cluster": self.name,
                    "command": command,
                    "node": f"{node[0]}:{node[1]}",
                    "error": str(exc)[:200],
                    "ts": time.time(),
                }
            )

    def _migrate_keys(
        self, src: tuple[str, int, str], dst: tuple[str, int, str]
    ) -> int:
        moved = 0
        src_client = self._client(src)
        for key in self.keys:
            try:
                reply = src_client.execute_command(
                    "MIGRATE",
                    dst[0],
                    dst[1],
                    key,
                    0,
                    3000,
                    "REPLACE",
                )
                if reply == "OK":
                    moved += 1
            except redis.ResponseError as exc:
                # NOKEY / key already moved: nothing to transfer.
                if "NOKEY" not in str(exc):
                    self.errors += 1
            except Exception as exc:  # noqa: BLE001
                self.errors += 1
                logger.debug("MIGRATE %s failed: %s", key, exc)
        self.migrated_keys_total += moved
        return moved

    def _finalize_all(self, owner: tuple[str, int, str]) -> None:
        for node in self.nodes:
            self._admin(node, "NODE", owner[2])

    def run_cycle(
        self, cycle_index: int, ask_hold: float = 0.7, settle: float = 1.1
    ) -> None:
        src_index = self.current_index
        dst_index = (self.current_index + 1) % len(self.nodes)
        src = self.nodes[src_index]
        dst = self.nodes[dst_index]
        started = time.time()
        self._admin(src, "MIGRATING", dst[2])
        self._admin(dst, "IMPORTING", src[2])
        moved = self._migrate_keys(src, dst)
        # Keep the MIGRATING/IMPORTING window open long enough for live
        # pipelines to receive ASK redirects.
        deadline = time.monotonic() + ask_hold
        while time.monotonic() < deadline and not self._stop.is_set():
            time.sleep(0.05)
        self._finalize_all(dst)
        self.current_index = dst_index
        self.cycles += 1
        self.record(
            {
                "kind": "slot_cycle",
                "cluster": self.name,
                "cycle": cycle_index,
                "slot": self.slot,
                "src": f"{src[0]}:{src[1]}",
                "dst": f"{dst[0]}:{dst[1]}",
                "dst_node_id": dst[2],
                "keys_migrated": moved,
                "ask_hold": ask_hold,
                "elapsed": round(time.time() - started, 3),
                "ts": time.time(),
            }
        )
        settle_deadline = time.monotonic() + settle
        while time.monotonic() < settle_deadline and not self._stop.is_set():
            time.sleep(0.05)

    def run(self, duration: float, cycle_index_offset: int = 0) -> None:
        """Run cycles until ``duration`` seconds elapse or stop() is called."""
        deadline = time.monotonic() + duration
        cycle = cycle_index_offset
        try:
            while time.monotonic() < deadline and not self._stop.is_set():
                self.run_cycle(cycle)
                cycle += 1
        finally:
            # Leave the slot stably owned by the current node on every member.
            try:
                self._finalize_all(self.nodes[self.current_index])
            except Exception:  # noqa: BLE001
                pass

    def stats(self) -> dict:
        return {
            "cluster": self.name,
            "slot": self.slot,
            "cycles": self.cycles,
            "keys_migrated_total": self.migrated_keys_total,
            "admin_errors": self.errors,
            "current_owner": f"{self.nodes[self.current_index][0]}:{self.nodes[self.current_index][1]}",
        }

    def close(self) -> None:
        for client in self._clients.values():
            with __import__("contextlib").suppress(Exception):
                client.close()
