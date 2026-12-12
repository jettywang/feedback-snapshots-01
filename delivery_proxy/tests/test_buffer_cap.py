import json
import threading
import time
import unittest
import urllib.request

from delivery_proxy.tests.support import ProxyCluster


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read().decode())


class BufferCapTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = ProxyCluster().start()
        self.metrics_url = (
            f"http://127.0.0.1:{self.cluster.proxy_port}/__proxy__/metrics"
        )

    def tearDown(self) -> None:
        self.cluster.stop()

    def test_queued_data_never_exceeds_12_mib(self) -> None:
        observed_max = 0
        saw_pause = False
        done = threading.Event()

        def reader() -> None:
            self.cluster.pause_fetch(
                "/stream/20480",
                pause_after=1024 * 1024,
                pause_seconds=4.0,
                timeout=120,
            )
            done.set()

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()

        cap = 12 * 1024 * 1024
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not done.is_set():
            payload = _get(self.metrics_url)
            for item in payload["live"]:
                if item["path"] == "/stream/20480":
                    if item.get("paused"):
                        saw_pause = True
                    # Total memory held for this request = internal queue plus
                    # bytes still in flight to the client socket.
                    total_queued = (
                        item["buffered_bytes"] + item["in_flight_bytes"]
                    )
                    observed_max = max(observed_max, total_queued)
                    self.assertLessEqual(total_queued, cap, item)
                    self.assertLessEqual(item["max_buffered_bytes"], cap, item)
            time.sleep(0.1)

        thread.join(timeout=120)
        self.assertTrue(done.is_set())
        finished = _get(self.metrics_url)["finished"]
        summary = next(
            item for item in reversed(finished) if item["path"] == "/stream/20480"
        )
        self.assertEqual(summary["delivered_bytes"], 20 * 1024 * 1024)
        self.assertLessEqual(summary["max_buffered_bytes"], cap)
        # Back-pressure genuinely engaged: the client pause was detected and
        # held the proxy instead of buffering the whole 20 MiB response.
        self.assertTrue(saw_pause, "client pause was never detected")
        self.assertLess(observed_max, cap)


if __name__ == "__main__":
    unittest.main()
