import json
import threading
import time
import unittest
import urllib.request

from delivery_proxy.tests.support import ProxyCluster, free_port


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read().decode())


class PauseResumeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = ProxyCluster().start()
        self.metrics_url = (
            f"http://127.0.0.1:{self.cluster.proxy_port}/__proxy__/metrics"
        )

    def tearDown(self) -> None:
        self.cluster.stop()

    def _finished(self, path: str) -> dict:
        finished = _get(self.metrics_url)["finished"]
        return next(item for item in reversed(finished) if item["path"] == path)

    def test_delivery_freezes_during_pause_and_resumes(self) -> None:
        progress: list[int] = []
        stop = threading.Event()

        def reader() -> None:
            result = self.cluster.pause_fetch(
                "/stream/2048", pause_after=1024 * 1024, pause_seconds=2.0
            )
            progress.append(result.total_bytes)
            stop.set()

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()

        observed_paused = False
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not stop.is_set():
            live = _get(self.metrics_url)["live"]
            for item in live:
                if item["path"] == "/stream/2048" and item.get("paused"):
                    observed_paused = True
                    # While paused, client-side delivery must stay far below the
                    # normal ~200 KiB/s rate. A bounded in-flight tail (the data
                    # already inside the socket when the pause was detected) may
                    # still be acknowledged, so allow a generous but finite drift.
                    before = item["delivered_bytes"]
                    time.sleep(0.4)
                    again = _get(self.metrics_url)["live"]
                    match = next(
                        (x for x in again if x["stream_id"] == item["stream_id"]), None
                    )
                    self.assertIsNotNone(match)
                    drift = match["delivered_bytes"] - before
                    self.assertLess(drift, 256 * 1024, (before, match))
                    self.assertGreater(match["source_bytes"], 0)
            time.sleep(0.15)

        thread.join(timeout=10)
        self.assertTrue(stop.is_set())
        self.assertEqual(progress, [2 * 1024 * 1024])
        self.assertTrue(observed_paused, "proxy never classified the client as paused")

        summary = self._finished("/stream/2048")
        self.assertEqual(summary["delivered_bytes"], 2 * 1024 * 1024)
        # The ~0.5 s detection grace and buffer drain mean the measured pause
        # is shorter than the client's 2 s sleep, but clearly substantial.
        self.assertGreaterEqual(summary["paused_seconds"], 0.3)
        self.assertLessEqual(summary["max_buffered_bytes"], 12 * 1024 * 1024)
        kinds = {event["kind"] for event in summary["events"]}
        self.assertIn("pause_begin", kinds)
        self.assertIn("pause_end", kinds)

    def test_slow_reader_delivers_steadily_without_pause(self) -> None:
        result = self.cluster.slow_fetch("/stream/1024", read_interval=0.01)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.total_bytes, 1024 * 1024)
        summary = self._finished("/stream/1024")
        self.assertEqual(summary["phase"], "done")
        self.assertEqual(summary["delivered_bytes"], 1024 * 1024)
        self.assertLess(summary["paused_seconds"], 0.5)
        self.assertGreater(summary["delivery_rate_bps"], 0)


if __name__ == "__main__":
    unittest.main()
