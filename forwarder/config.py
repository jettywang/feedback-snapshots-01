"""Routing configuration for the multi-tenant forwarding service.

A :class:`Route` describes how traffic for one tenant reaches its upstream.
The same process serves two uplink styles:

* ``proxy is None``  -> a direct ``httpx.AsyncHTTPTransport`` connection pool.
* ``proxy`` is set   -> an ``httpx.AsyncHTTPTransport`` whose pool dials
  through the given HTTP/HTTPS (or SOCKS) proxy.

Routes are immutable value objects. Reconfiguring a tenant replaces its route
with a fresh object; the connection pool owned by the previous object is then
drained rather than mutated in place.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable

import httpx

__all__ = ["DEFAULT_LIMITS", "Route", "TransportFactory", "default_transport_factory"]

DEFAULT_LIMITS = httpx.Limits(
    max_connections=100,
    max_keepalive_connections=20,
    keepalive_expiry=5.0,
)

# A transport factory isolates pool construction so tests can inject
# ``httpx.MockTransport`` while production code builds real network pools.
TransportFactory = Callable[["Route"], httpx.AsyncBaseTransport]


def default_transport_factory(route: "Route") -> httpx.AsyncHTTPTransport:
    """Build the per-route network transport (direct or proxy uplink)."""
    return httpx.AsyncHTTPTransport(
        proxy=route.proxy,
        limits=route.limits,
        http1=route.http1,
        http2=route.http2,
    )


@dataclass(frozen=True)
class Route:
    """An immutable tenant uplink description.

    :param upstream: Base URL of the tenant origin, e.g. ``https://old.example``.
    :param proxy: Proxy URL. ``None`` selects a direct uplink; an
        ``http://``/``https://``/``socks5://`` URL selects a forwarded uplink.
    :param limits: Per-route connection-pool limits. Each route owns a pool,
        so keep-alive caps apply independently per tenant revision.
    :param timeout: Default request timeout for the route's client.
    """

    upstream: str
    proxy: str | None = None
    limits: httpx.Limits = field(default_factory=lambda: DEFAULT_LIMITS)
    timeout: float = 30.0
    http1: bool = True
    http2: bool = False

    def __post_init__(self) -> None:
        # Fail fast on a malformed route rather than on the first request.
        upstream_url = httpx.URL(self.upstream)
        if not upstream_url.scheme or not upstream_url.host:
            raise ValueError(
                "Route.upstream must be an absolute http(s) URL, "
                f"got {self.upstream!r}"
            )
        if self.proxy is not None:
            proxy_url = httpx.URL(self.proxy)
            if proxy_url.scheme not in ("http", "https", "socks5", "socks5h"):
                raise ValueError(
                    "Route.proxy must be an http(s) or socks5 URL, "
                    f"got {self.proxy!r}"
                )

    @property
    def kind(self) -> str:
        """``"direct"`` or ``"proxy"`` depending on the uplink style."""
        return "proxy" if self.proxy is not None else "direct"

    def with_upstream(self, upstream: str, **changes: object) -> "Route":
        """Return a copy with a new origin, used for a cutover."""
        return replace(self, upstream=upstream, **changes)
