"""ASGI adapter that exposes the forwarding service over HTTP.

The tenant identifier is taken from the ``X-Tenant-Id`` request header (or a
per-deployment override). The incoming request body and the upstream response
body are both streamed, so long responses never get buffered in full.
"""
from __future__ import annotations

from typing import Awaitable, Callable

import httpx

from .errors import ForwarderClosed, TenantNotFound
from .routing import TENANT_HEADER
from .service import Forwarder

__all__ = ["ASGIForwarder", "asgi_app"]

Scope = dict
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]


class _ASGIRequestBody(httpx.AsyncByteStream):
    """Expose the ASGI ``receive`` callable as an httpx async byte stream."""

    def __init__(self, receive: Receive) -> None:
        self._receive = receive

    async def __aiter__(self):
        while True:
            message = await self._receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                if body:
                    yield body
                if not message.get("more_body", False):
                    break
            elif message["type"] == "http.disconnect":
                break


class ASGIForwarder:
    def __init__(
        self,
        forwarder: Forwarder,
        tenant_header: bytes = TENANT_HEADER,
    ) -> None:
        self._forwarder = forwarder
        self._tenant_header = tenant_header

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise ValueError(f"Unsupported ASGI scope type: {scope['type']!r}")

        headers = httpx.Headers(
            [(k.decode("latin1"), v.decode("latin1")) for k, v in scope["headers"]]
        )
        tenant = headers.get(self._tenant_header.decode("latin1"))
        path = scope.get("raw_path", scope["path"].encode()).decode("latin1")
        query = scope.get("query_string", b"").decode("latin1")
        target = path + (f"?{query}" if query else "")

        if tenant is None:
            await self._send_plain(send, 404, b"unknown tenant\n")
            return

        try:
            response = await self._forwarder.forward(
                scope["method"],
                target,
                tenant=tenant,
                headers=headers,
                content=_ASGIRequestBody(receive),
            )
        except TenantNotFound:
            await self._send_plain(send, 404, b"unknown tenant\n")
            return
        except ForwarderClosed:
            await self._send_plain(send, 503, b"forwarder shutting down\n")
            return

        try:
            await send(
                {
                    "type": "http.response.start",
                    "status": response.status_code,
                    "headers": [
                        (k.lower().encode("latin1"), v.encode("latin1"))
                        for k, v in response.headers.multi_items()
                    ],
                }
            )
            if response.is_stream_consumed:
                # Buffered responses are already fully read by the inner client.
                await send(
                    {
                        "type": "http.response.body",
                        "body": response.content,
                        "more_body": False,
                    }
                )
            else:
                async for chunk in response.aiter_raw():
                    await send(
                        {
                            "type": "http.response.body",
                            "body": chunk,
                            "more_body": True,
                        }
                    )
                await send(
                    {"type": "http.response.body", "body": b"", "more_body": False}
                )
        finally:
            await response.aclose()

    @staticmethod
    async def _send_plain(send: Send, status: int, body: bytes) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8")],
            }
        )
        await send({"type": "http.response.body", "body": body})


def asgi_app(forwarder: Forwarder, **kwargs: object) -> ASGIForwarder:
    """Convenience constructor used by an ASGI server entrypoint."""
    return ASGIForwarder(forwarder, **kwargs)
