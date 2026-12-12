import asyncio
import unittest

from delivery_proxy.ratelimit import BucketConfig, RouteLimiterRegistry, TokenBucket


class TokenBucketTest(unittest.TestCase):
    def test_unlimited_bucket_never_waits(self) -> None:
        async def scenario() -> float:
            bucket = TokenBucket(BucketConfig(rate_bps=None))
            return await bucket.acquire(10_000_000)

        waited = asyncio.run(scenario())
        self.assertEqual(waited, 0.0)

    def test_limited_bucket_shapes_traffic(self) -> None:
        async def scenario() -> float:
            bucket = TokenBucket(BucketConfig(rate_bps=100_000, burst_bytes=0))
            total = 0.0
            for _ in range(3):
                total += await bucket.acquire(10_000)
            return total

        waited = asyncio.run(scenario())
        # 3 x 10 KB at 100 KB/s -> ~0.3s of cumulative waiting.
        self.assertAlmostEqual(waited, 0.3, delta=0.08)

    def test_live_update_changes_rate(self) -> None:
        async def scenario() -> None:
            bucket = TokenBucket(BucketConfig(rate_bps=100_000))
            bucket.update(BucketConfig(rate_bps=1_000_000))
            self.assertEqual(bucket.config.rate_bps, 1_000_000)
            waited = await bucket.acquire(10_000)
            self.assertLess(waited, 0.05)

        asyncio.run(scenario())

    def test_registry_creates_and_updates_buckets(self) -> None:
        registry = RouteLimiterRegistry()
        registry.set_rate("alpha", 12_345)
        self.assertEqual(registry.get("alpha").config.rate_bps, 12_345)
        # Retrieving again returns the same live bucket.
        same = registry.get("alpha")
        registry.set_rate("alpha", None)
        self.assertIsNone(same.config.rate_bps)


if __name__ == "__main__":
    unittest.main()
