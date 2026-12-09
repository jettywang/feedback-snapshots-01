"""Exceptions raised by the forwarding service."""
from __future__ import annotations

__all__ = [
    "ForwarderError",
    "ConfigurationError",
    "TenantNotFound",
    "ForwarderClosed",
]


class ForwarderError(Exception):
    """Base class for forwarding service errors."""


class ConfigurationError(ForwarderError):
    """A route or tenant configuration is invalid."""


class TenantNotFound(ForwarderError):
    """No route is registered for the resolved tenant identifier."""

    def __init__(self, tenant: str) -> None:
        super().__init__(f"No route registered for tenant {tenant!r}")
        self.tenant = tenant


class ForwarderClosed(ForwarderError):
    """The forwarding service has been shut down and rejects new requests."""
