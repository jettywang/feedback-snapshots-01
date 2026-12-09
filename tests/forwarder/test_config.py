"""Tests for route configuration value objects and validation."""
from __future__ import annotations

import httpx
import pytest

from forwarder import Route


def test_direct_route_kind():
    route = Route(upstream="https://origin.example")
    assert route.kind == "direct"
    assert route.proxy is None


def test_proxy_route_kind():
    route = Route(upstream="https://origin.example", proxy="http://proxy:3128")
    assert route.kind == "proxy"
    assert route.proxy == "http://proxy:3128"


def test_invalid_upstream_raises():
    with pytest.raises(Exception):
        Route(upstream="not a url")


def test_invalid_proxy_scheme_raises():
    with pytest.raises(ValueError, match="proxy"):
        Route(upstream="https://origin.example", proxy="ftp://proxy:21")


def test_routes_are_immutable():
    route = Route(upstream="https://a.example")
    with pytest.raises(Exception):
        route.upstream = "https://b.example"  # type: ignore[misc]


def test_with_upstream_preserves_proxy_for_cutover():
    proxied = Route(upstream="https://old.example", proxy="http://proxy:3128")
    moved = proxied.with_upstream("https://new.example")
    assert moved.upstream == "https://new.example"
    assert moved.proxy == "http://proxy:3128"
    assert moved.kind == "proxy"
    assert proxied.upstream == "https://old.example"


def test_default_limits_are_httpx_limits():
    from forwarder import DEFAULT_LIMITS

    assert isinstance(DEFAULT_LIMITS, httpx.Limits)
