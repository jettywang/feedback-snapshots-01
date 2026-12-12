"""Raw-socket HTTP client with real read pauses and paced reading.

Using a plain socket (rather than Tornado's IOStream) lets us genuinely stop
calling ``recv`` during a pause: the kernel receive buffer fills, the client
TCP window closes, the proxy write buffer backs up and the pump's pause
detection fires.  ``slow_fetch`` paces ``recv`` to emulate a low-bandwidth
client that never fully stops.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field


@dataclass
class FetchResult:
    status: int
    headers: dict[str, str]
    body: bytes
    chunks: list[int] = field(default_factory=list)
    # Monotonic timestamps of every successful read, for progress assertions.
    read_times: list[float] = field(default_factory=list)
    paused_seconds: float = 0.0

    @property
    def total_bytes(self) -> int:
        return len(self.body)


def _open(host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def fetch(
    host: str,
    port: int,
    path: str,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> FetchResult:
    sock = _open(host, port, timeout)
    try:
        request = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close"]
        for name, value in (extra_headers or {}).items():
            request.append(f"{name}: {value}")
        sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode())
        chunks: list[int] = []
        read_times: list[float] = []
        raw = bytearray()
        while True:
            piece = sock.recv(65536)
            if not piece:
                break
            raw.extend(piece)
            chunks.append(len(piece))
            read_times.append(time.monotonic())
        return _parse_response(bytes(raw), chunks, read_times, 0.0)
    finally:
        sock.close()


def pause_fetch(
    host: str,
    port: int,
    path: str,
    pause_after_bytes: int,
    pause_seconds: float,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> FetchResult:
    """Read until ``pause_after_bytes`` of body, stop reading, then resume."""
    sock = _open(host, port, timeout)
    try:
        request = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close"]
        for name, value in (extra_headers or {}).items():
            request.append(f"{name}: {value}")
        sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode())

        header_blob = b""
        while b"\r\n\r\n" not in header_blob:
            header_blob += sock.recv(65536)
        header_bytes, _, first_body = header_blob.partition(b"\r\n\r\n")
        status, headers = _parse_header_blob(header_bytes)

        body = bytearray(first_body)
        chunks: list[int] = []
        read_times: list[float] = []
        if first_body:
            chunks.append(len(first_body))
            read_times.append(time.monotonic())
        paused = 0.0
        pause_done = False
        while True:
            if not pause_done and len(body) >= pause_after_bytes:
                # Stop calling recv entirely: the kernel receive buffer and
                # then the proxy write buffer fill, producing real back-pressure.
                pause_start = time.monotonic()
                time.sleep(pause_seconds)
                paused = time.monotonic() - pause_start
                pause_done = True
            piece = sock.recv(65536)
            if not piece:
                break
            body.extend(piece)
            chunks.append(len(piece))
            read_times.append(time.monotonic())
        result = FetchResult(
            status=status,
            headers=headers,
            body=bytes(body),
            chunks=chunks,
            read_times=read_times,
            paused_seconds=paused,
        )
        return result
    finally:
        sock.close()


def slow_fetch(
    host: str,
    port: int,
    path: str,
    read_interval: float,
    recv_size: int = 4096,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> FetchResult:
    """Continuously read, but pace ``recv`` calls to emulate a slow client."""
    sock = _open(host, port, timeout)
    try:
        request = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close"]
        for name, value in (extra_headers or {}).items():
            request.append(f"{name}: {value}")
        sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode())
        chunks: list[int] = []
        read_times: list[float] = []
        raw = bytearray()
        while True:
            piece = sock.recv(recv_size)
            if not piece:
                break
            raw.extend(piece)
            chunks.append(len(piece))
            read_times.append(time.monotonic())
            time.sleep(read_interval)
        return _parse_response(bytes(raw), chunks, read_times, 0.0)
    finally:
        sock.close()


def _parse_response(
    raw: bytes, chunks: list[int], read_times: list[float], paused: float
) -> FetchResult:
    header_blob, _, body = raw.partition(b"\r\n\r\n")
    status, headers = _parse_header_blob(header_blob)
    return FetchResult(
        status=status,
        headers=headers,
        body=body,
        chunks=chunks,
        read_times=read_times,
        paused_seconds=paused,
    )


def _parse_header_blob(blob: bytes) -> tuple[int, dict[str, str]]:
    lines = blob.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return status, headers
