"""Multi-tenant async HTTP forwarding service built on httpx.

Supports runtime per-tenant route cutover between a direct uplink and a
proxy uplink. Each route revision owns an independent connection pool; when a
tenant is reconfigured the old pool is drained until in-flight (including
streaming) responses finish, then closed so idle keep-alive sockets are
reclaimed.
"""
from .config import DEFAULT_LIMITS, Route, TransportFactory, default_transport_factory
from .errors import (
    ConfigurationError,
    ForwarderClosed,
    ForwarderError,
    TenantNotFound,
)
from .routing import TENANT_EXTENSION_KEY, TENANT_HEADER, RouteEntry, RoutingTransport
from .service import Forwarder
from .asgi import ASGIForwarder, asgi_app

__all__ = [
    "DEFAULT_LIMITS",
    "Route",
    "TransportFactory",
    "default_transport_factory",
    "ConfigurationError",
    "ForwarderClosed",
    "ForwarderError",
    "TenantNotFound",
    "TENANT_EXTENSION_KEY",
    "TENANT_HEADER",
    "RouteEntry",
    "RoutingTransport",
    "Forwarder",
    "ASGIForwarder",
    "asgi_app",
]

__version__ = "0.1.0"
