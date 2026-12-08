"""A small RESP-aware TCP fault proxy used by the cutover drill.

The proxy fronts one or more nodes of the *new* cluster inside the peer-0
container; the other peer containers reach it over the private experiment
network and the migration clients map the real node addresses onto the proxy
ports via redis-py's ``address_remap``.

It provides the two target-side fault classes the acceptance requires:

* ``drop`` - for a short window the proxy refuses new connections and closes
  established tunnels, simulating a short disconnect of the target address;
* ``stale_redirect`` - for a bounded window it replaces the reply of matching
  slot writes with a synthetic ``-MOVED <slot> <old-cluster-address>`` frame,
  i.e. a late redirect from the retired cluster's address. A generation fence
  must reject that target instead of patching the new cluster's slot table.

The frame splitter is RESP2-only by design (drill clients force ``protocol=2``)
but skips the common RESP3 frame shapes well enough to stay in sync.
"""

from __future__ import annotations

import contextlib
import logging
import socket
import threading
import time
from collections import deque

from redis.crc import key_slot

logger = logging.getLogger("cutover.proxy")


class FrameSplitter:
    """Incremental RESP frame parser yielding raw complete frames."""

    def __init__(self) -> None:
        self._buf = b""

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        frames: list[bytes] = []
        while True:
            end = _frame_end(self._buf, 0)
            if end is None:
                break
            frames.append(self._buf[:end])
            self._buf = self._buf[end:]
        return frames


def _line_end(data: bytes, pos: int) -> int | None:
    crlf = data.find(b"\r\n", pos)
    return None if crlf == -1 else crlf + 2


def _frame_end(data: bytes, pos: int) -> int | None:
    if pos >= len(data):
        return None
    kind = data[pos : pos + 1]
    if kind in (b"+", b"-", b":", b",", b"("):
        return _line_end(data, pos + 1)
    if kind in (b"$", b"!", b"="):
        line_end = _line_end(data, pos + 1)
        if line_end is None:
            return None
        try:
            length = int(data[pos + 1 : line_end - 2])
        except ValueError:
            return line_end
        if length < 0:
            return line_end
        end = line_end + length + 2
        return end if end <= len(data) else None
    if kind in (b"*", b">"):
        line_end = _line_end(data, pos + 1)
        if line_end is None:
            return None
        try:
            count = int(data[pos + 1 : line_end - 2])
        except ValueError:
            return line_end
        if count < 0:
            return line_end
        cursor = line_end
        for _ in range(count):
            nxt = _frame_end(data, cursor)
            if nxt is None:
                return None
            cursor = nxt
        return cursor
    if kind == b"_":
        return _line_end(data, pos + 1)
    # Unknown frame: give up framing rather than desync; callers treat this as
    # a tunnel error and reconnect.
    raise ValueError(f"unsupported RESP frame type {kind!r}")


def decode_command(frame: bytes) -> tuple[bytes, list[bytes]]:
    """Decode a client command array into (command name, bulk args)."""
    if not frame.startswith(b"*"):
        return b"", []
    line_end = frame.find(b"\r\n")
    count = int(frame[1:line_end])
    tokens: list[bytes] = []
    cursor = line_end + 2
    for _ in range(count):
        if frame[cursor : cursor + 1] != b"$":
            # Only bulk-string arrays are sent by redis-py commands.
            return b"", []
        le = frame.find(b"\r\n", cursor)
        length = int(frame[cursor + 1 : le])
        start = le + 2
        tokens.append(frame[start : start + length])
        cursor = start + length + 2
    return tokens[0].upper() if tokens else b"", tokens[1:]


def eval_slot(frame: bytes) -> int | None:
    """Return the hash slot of an EVAL/EVALSHA frame's first key.

    Frame layout after the command name is ``<script> <numkeys> <key...>
    <arg...>``, so ``numkeys`` is args[1] and the first key is args[2].
    """
    try:
        command, args = decode_command(frame)
    except Exception:  # noqa: BLE001
        return None
    if command not in (b"EVAL", b"EVALSHA") or len(args) < 2:
        return None
    try:
        numkeys = int(args[1])
    except (ValueError, IndexError):
        return None
    if numkeys <= 0 or len(args) < 2 + numkeys:
        return None
    first_key = args[2]
    try:
        return key_slot(first_key)
    except Exception:  # noqa: BLE001
        return None


class FaultControl:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.drop_until = 0.0
        self.stale_until = 0.0
        self.stale_slot = -1
        self.stale_addr = ""
        self.stale_budget = 0
        self.stale_injected = 0
        self.stale_min_interval = 0.2
        self._last_inject = 0.0
        self.drop_events: list[dict] = []
        self.stale_events: list[dict] = []

    def set_drop(self, seconds: float) -> None:
        with self._lock:
            self.drop_until = time.monotonic() + seconds
            self.drop_events.append({"ts": time.monotonic(), "seconds": seconds})

    def drop_active(self) -> bool:
        with self._lock:
            return time.monotonic() < self.drop_until

    def begin_stale(
        self,
        seconds: float,
        slot: int,
        addr: str,
        budget: int,
        min_interval: float = 0.2,
    ) -> None:
        with self._lock:
            self.stale_until = time.monotonic() + seconds
            self.stale_slot = slot
            self.stale_addr = addr
            self.stale_budget = budget
            self.stale_injected = 0
            self.stale_min_interval = min_interval
            self.stale_events.append(
                {
                    "ts": time.monotonic(),
                    "seconds": seconds,
                    "slot": slot,
                    "addr": addr,
                    "budget": budget,
                }
            )

    def take_stale_redirect(self, slot: int) -> str | None:
        """Return the stale address to inject for a matching slot, or None."""
        now = time.monotonic()
        with self._lock:
            if now >= self.stale_until:
                return None
            if slot != self.stale_slot:
                return None
            if self.stale_injected >= self.stale_budget:
                return None
            if now - self._last_inject < self.stale_min_interval:
                return None
            self.stale_injected += 1
            self._last_inject = now
            return self.stale_addr

    def stats(self) -> dict:
        with self._lock:
            return {
                "drop_events": len(self.drop_events),
                "stale_windows": len(self.stale_events),
                "stale_injected": self.stale_injected,
            }


class NodeProxy:
    """One listening port relaying to one upstream Redis node."""

    def __init__(
        self, listen_host: str, listen_port: int, up_host: str, up_port: int, name: str
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.up_host = up_host
        self.up_port = up_port
        self.name = name
        self.control = FaultControl()
        self._listen: socket.socket | None = None
        self._stop = threading.Event()
        self._client_sockets: set[socket.socket] = set()
        self._sockets_lock = threading.Lock()
        self.tunnels = 0
        self.injected = 0
        self.relayed_frames = 0

    def start(self) -> None:
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind((self.listen_host, self.listen_port))
        self._listen.listen(64)
        self._listen.settimeout(0.5)
        threading.Thread(
            target=self._accept_loop, name=f"proxy-accept-{self.name}", daemon=True
        ).start()

    def stop(self) -> None:
        self._stop.set()
        with self._sockets_lock:
            sockets = list(self._client_sockets)
        for sock in sockets:
            with contextlib.suppress(Exception):
                sock.close()
        if self._listen is not None:
            with contextlib.suppress(Exception):
                self._listen.close()

    def close_active_tunnels(self) -> None:
        with self._sockets_lock:
            sockets = list(self._client_sockets)
        for sock in sockets:
            with contextlib.suppress(Exception):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(Exception):
                sock.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _addr = self._listen.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self.control.drop_active():
                with contextlib.suppress(Exception):
                    client.close()
                continue
            client.settimeout(None)
            threading.Thread(
                target=self._tunnel,
                args=(client,),
                name=f"proxy-tunnel-{self.name}",
                daemon=True,
            ).start()

    def _track(self, client: socket.socket, add: bool) -> None:
        with self._sockets_lock:
            if add:
                self._client_sockets.add(client)
            else:
                self._client_sockets.discard(client)

    def _tunnel(self, client: socket.socket) -> None:
        self.tunnels += 1
        self._track(client, True)
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection((self.up_host, self.up_port), timeout=5)
            upstream.settimeout(None)
        except OSError:
            with contextlib.suppress(Exception):
                client.close()
            self._track(client, False)
            return

        pending: deque[dict] = deque()
        splitter_c2s = FrameSplitter()
        splitter_s2c = FrameSplitter()
        client_send_lock = threading.Lock()

        def send_client(data: bytes) -> None:
            with client_send_lock:
                client.sendall(data)

        def pump_c2s() -> None:
            try:
                while not self._stop.is_set():
                    try:
                        data = client.recv(65536)
                    except OSError:
                        break
                    if not data:
                        break
                    for frame in splitter_c2s.feed(data):
                        slot = eval_slot(frame)
                        pending.append({"slot": slot, "write": slot is not None})
                        try:
                            upstream.sendall(frame)
                        except OSError:
                            return
            finally:
                with contextlib.suppress(Exception):
                    upstream.shutdown(socket.SHUT_WR)

        def pump_s2c() -> None:
            try:
                while not self._stop.is_set():
                    try:
                        data = upstream.recv(65536)
                    except OSError:
                        break
                    if not data:
                        break
                    for frame in splitter_s2c.feed(data):
                        meta = (
                            pending.popleft()
                            if pending
                            else {"slot": None, "write": False}
                        )
                        stale = None
                        if meta.get("write") and meta.get("slot") is not None:
                            stale = self.control.take_stale_redirect(meta["slot"])
                        if stale is not None:
                            self.injected += 1
                            synthetic = f"-MOVED {meta['slot']} {stale}\r\n".encode(
                                "utf-8"
                            )
                            send_client(synthetic)
                            logger.info(
                                "proxy %s injected stale MOVED slot=%s -> %s",
                                self.name,
                                meta["slot"],
                                stale,
                            )
                        else:
                            self.relayed_frames += 1
                            send_client(frame)
            except OSError:
                pass
            finally:
                with contextlib.suppress(Exception):
                    client.shutdown(socket.SHUT_WR)

        t1 = threading.Thread(target=pump_c2s, daemon=True)
        t2 = threading.Thread(target=pump_s2c, daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join(timeout=2)
        with contextlib.suppress(Exception):
            client.close()
        if upstream is not None:
            with contextlib.suppress(Exception):
                upstream.close()
        self._track(client, False)


class ProxyFleet:
    """One NodeProxy per proxied new-cluster node."""

    def __init__(
        self,
        proxy_host: str,
        node_endpoints: list[tuple[str, int, str]],
        base_port: int = 16400,
    ):
        self.proxy_host = proxy_host
        self.base_port = base_port
        self.proxies: dict[tuple[str, int], NodeProxy] = {}
        self.remap: dict[tuple[str, int], tuple[str, int]] = {}
        for index, (host, port, node_id) in enumerate(node_endpoints):
            listen_port = base_port + index
            proxy = NodeProxy(
                listen_host="0.0.0.0",
                listen_port=listen_port,
                up_host=host,
                up_port=port,
                name=f"new{index}-{node_id[:8]}",
            )
            proxy.start()
            self.proxies[(host, int(port))] = proxy
            self.remap[(host, int(port))] = (proxy_host, listen_port)

    def address_remap(self, endpoint: tuple[str, int]) -> tuple[str, int]:
        host, port = endpoint
        return self.remap.get((host, int(port)), (host, int(port)))

    def proxy_for_slot_owner(self, owner: tuple[str, int, str]) -> NodeProxy:
        return self.proxies[(owner[0], int(owner[1]))]

    @property
    def injected_total(self) -> int:
        return sum(proxy.injected for proxy in self.proxies.values())

    def close(self) -> None:
        for proxy in self.proxies.values():
            proxy.stop()

    def stats(self) -> dict:
        return {
            "proxy_host": self.proxy_host,
            "remap": {
                f"{h}:{p}": f"{rh}:{rp}" for (h, p), (rh, rp) in self.remap.items()
            },
            "injected_total": self.injected_total,
            "nodes": {
                f"{key[0]}:{key[1]}": {
                    "tunnels": proxy.tunnels,
                    "relayed_frames": proxy.relayed_frames,
                    "injected": proxy.injected,
                    "control": proxy.control.stats(),
                }
                for key, proxy in self.proxies.items()
            },
        }


def discover_source_ip(target_host: str, target_port: int = 6379) -> str:
    """Return the local source IP used to reach the lab network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_host, target_port))
        return sock.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        sock.close()
