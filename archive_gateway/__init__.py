"""Dual-route archive read gateway built on Litestar.

The package implements a service that streams members out of two archive
backends ("a" and "b").  Routing can be tightened at runtime while reads that
were already dispatched keep using the backend snapshot they started with.
"""

from archive_gateway.app import create_app

__all__ = ("create_app",)
