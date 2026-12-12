import time
import unittest

from delivery_proxy.metrics import StreamMetrics, StreamPhase


class MetricsTest(unittest.TestCase):
    def test_eta_uses_delivery_rate_not_source_rate(self) -> None:
        metrics = StreamMetrics("s1", "alpha", "GET", "/alpha/x")
        metrics.content_length = 1_000_000
        metrics.note_streaming()

        # Source keeps supplying fast while the client drains slowly.
        for _ in range(10):
            metrics.note_source(b"o" * 50_000)
            metrics.note_pumped(10_000)
            metrics.note_client_drained(10_000)
            metrics.active_seconds += 0.1
            metrics.tick()
            time.sleep(0)

        snapshot = metrics.snapshot()
        self.assertEqual(snapshot["source_bytes"], 500_000)
        self.assertEqual(snapshot["delivered_bytes"], 100_000)
        rate = snapshot["delivery_rate_bps"]
        self.assertIsNotNone(rate)
        # ~100 KiB/s -> 900 KiB remaining -> about 9 active seconds.
        self.assertAlmostEqual(rate, 100_000, delta=25_000)
        eta = snapshot["eta_active_seconds"]
        self.assertIsNotNone(eta)
        self.assertAlmostEqual(eta, 9.0, delta=2.5)

    def test_pause_freezes_active_clock_and_eta(self) -> None:
        metrics = StreamMetrics("s2", "alpha", "GET", "/alpha/x")
        metrics.content_length = 500_000
        metrics.note_streaming()
        now = metrics.started_at
        for step in range(1, 7):
            now += 0.1
            metrics.note_source(b"o" * 20_000)
            metrics.note_pumped(20_000)
            metrics.note_client_drained(20_000)
            metrics.tick(now)

        rate_before = metrics.delivery_rate()
        eta_before = metrics.eta_active_seconds()
        metrics.set_paused(True)
        # Advance the injected wall clock through a pause with no delivery.
        for _ in range(8):
            now += 0.1
            metrics.tick(now)
        metrics.set_paused(False)

        self.assertGreaterEqual(metrics.paused_seconds, 0.7)
        # No bytes delivered during the pause: ETA and rate are unchanged.
        self.assertEqual(metrics.delivery_rate(), rate_before)
        self.assertEqual(metrics.eta_active_seconds(), eta_before)
        self.assertEqual(metrics.phase, StreamPhase.STREAMING)
        # Active time excludes the pause; wall time includes it.
        self.assertAlmostEqual(metrics.active_seconds, 0.5, delta=0.05)

    def test_buffer_accounting_caps_at_limit(self) -> None:
        metrics = StreamMetrics("s3", "alpha", "GET", "/alpha/x", buffer_cap=1024)
        metrics.note_source(b"a" * 512)
        self.assertTrue(metrics.buffer_cap_reached(600))
        self.assertFalse(metrics.buffer_cap_reached(512))
        # Moving to the outgoing buffer frees internal queue space; the cap is
        # measured over internal queue + in-flight combined.
        metrics.note_pumped(512)
        self.assertEqual(metrics.buffered_bytes, 0)
        self.assertEqual(metrics.in_flight_bytes, 512)
        self.assertFalse(metrics.buffer_cap_reached(512))
        self.assertTrue(metrics.buffer_cap_reached(600))
        # Once the client drains the in-flight bytes the cap fully reopens.
        metrics.note_client_drained(512)
        self.assertFalse(metrics.buffer_cap_reached(900))
        self.assertEqual(metrics.max_buffered_bytes, 512)


if __name__ == "__main__":
    unittest.main()
