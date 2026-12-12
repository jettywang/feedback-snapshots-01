"""Per-route token-bucket rate limiting with live reconfiguration.

Throttling a route means slowing *delivery to the client*, not reads from the
origin.  The pump awaits :meth:`TokenBucket.acquire` before flushing each chunk;
while it waits the origin read is held back by back-pressure instead of
accumulating unbounded data.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class BucketConfig:
    #: Bytes per second, or None for no limit.
    rate_bps: Optional[float] = None
    #: Burst allowance in bytes (bucket capacity).
    burst_bytes: int = 1024 * 1024


class TokenBucket:
    """An async token bucket shared by every stream on one route.

    A single lock serialises waiters, so concurrent requests on the throttled
    route share the configured bandwidth fairly instead of one stream starving
    the rest.
    """

    def __init__(self, config: Optional[BucketConfig] = None) -> None:
        self._lock = asyncio.Lock()
        self._config = config or BucketConfig()
        self._tokens = float(self._config.burst_bytes)
        self._last_refill = time.monotonic()

    @property
    def config(self) -> BucketConfig:
        return self._config

    def update(self, config: BucketConfig) -> None:
        """Apply a new rate without resetting accumulated tokens."""
        self._refill()
        old_capacity = self._config.burst_bytes
        self._config = config
        if self._tokens > config.burst_bytes:
            self._tokens = float(config.burst_bytes)
        elif config.burst_bytes > old_capacity:
            self._tokens += config.burst_bytes - old_capacity

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._last_refill = now
        rate = self._config.rate_bps
        if rate is None:
            self._tokens = float(self._config.burst_bytes)
            return
        if elapsed > 0:
            self._tokens = min(
                float(self._config.burst_bytes), self._tokens + elapsed * rate
            )

    async def acquire(self, size: int) -> float:
        """Wait until ``size`` tokens are available.

        Returns the number of seconds spent waiting, which the caller books
        against the stream's throttled clock.
        """
        if self._config.rate_bps is None:
            return 0.0
        async with self._lock:
            self._refill()
            if self._tokens >= size:
                self._tokens -= size
                return 0.0
            rate = self._config.rate_bps
            assert rate is not None
            wait = (size - self._tokens) / rate
            await asyncio.sleep(wait)
            self._tokens = 0.0
            return wait


class RouteLimiterRegistry:
    """Holds one bucket per route and records throttle change events."""

    def __init__(self) -> None:
        self._buckets: dict[str, TokenBucket] = {}
        self._configs: dict[str, BucketConfig] = {}

    def get(self, route: str) -> TokenBucket:
        bucket = self._buckets.get(route)
        if bucket is None:
            config = self._configs.get(route, BucketConfig())
            bucket = TokenBucket(config)
            self._buckets[route] = bucket
        return bucket

    def set_rate(
        self, route: str, rate_bps: Optional[float], burst_bytes: Optional[int] = None
    ) -> BucketConfig:
        existing = self._configs.get(route, BucketConfig())
        config = BucketConfig(
            rate_bps=rate_bps,
            burst_bytes=burst_bytes
            if burst_bytes is not None
            else existing.burst_bytes,
        )
        self._configs[route] = config
        if route in self._buckets:
            self._buckets[route].update(config)
        return config

    def configs(self) -> dict[str, BucketConfig]:
        return dict(self._configs)
