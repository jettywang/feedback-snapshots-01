import json
import threading
import time
import unittest
import urllib.request

from delivery_proxy import client
from delivery_proxy.tests.support import ProxyCluster


def _request(method: str, url: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode())


class ThrottleSLATest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = ProxyCluster().start()
        self.base = f"http://127.0.0.1:{self.cluster.proxy_port}"

    def tearDown(self) -> None:
        self.cluster.stop()

    def _post(self, path: str, payload: dict) -> dict:
        return _request("POST", f"{self.base}{path}", payload)

    def _get(self, path: str) -> dict:
        return _request("GET", f"{self.base}{path}")

    def test_healthy_request_survives_two_throttles(self) -> None:
        order = self._post("/__proxy__/workorder", {"route": "alpha", "reason": "x"})
        work_order_id = order["work_order_id"]
        self._post(
            "/__proxy__/control",
            {
                "route": "alpha",
                "rate_bps": 64 * 1024,
                "burst_bytes": 4096,
                "work_order_id": work_order_id,
            },
        )

        errors: list[Exception] = []

        def healthy() -> None:
            try:
                result = client.fetch(
                    "127.0.0.1",
                    self.cluster.proxy_port,
                    "/beta/stream/1024",
                    extra_headers={"X-Max-Seconds": "60"},
                )
                assert result.status == 200
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        def throttled() -> None:
            try:
                result = client.fetch(
                    "127.0.0.1",
                    self.cluster.proxy_port,
                    "/alpha/stream/1024",
                    extra_headers={
                        "X-Max-Seconds": "60",
                        "X-Work-Order-Id": work_order_id,
                    },
                )
                assert result.status == 200
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        t1 = threading.Thread(target=healthy, daemon=True)
        t2 = threading.Thread(target=throttled, daemon=True)
        t1.start()
        t1.join(0.3)
        t2.start()

        # Let the slow rate accumulate measurable throttled time before the
        # second adjustment, so the test does not depend on scheduling races.
        time.sleep(2.0)
        # Second throttle adjustment while both are streaming.
        self._post(
            "/__proxy__/control",
            {
                "route": "alpha",
                "rate_bps": 512 * 1024,
                "burst_bytes": 4096,
                "work_order_id": work_order_id,
            },
        )
        t1.join(timeout=60)
        t2.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())

        metrics = self._get("/__proxy__/metrics")["finished"]
        healthy_item = next(
            item for item in metrics if item["path"] == "/beta/stream/1024"
        )
        throttled_item = next(
            item for item in metrics if item["path"] == "/alpha/stream/1024"
        )
        self.assertEqual(healthy_item["phase"], "done")
        self.assertEqual(throttled_item["phase"], "done")
        self.assertEqual(healthy_item["throttled_seconds"], 0.0)
        self.assertGreater(throttled_item["throttled_seconds"], 0.5)

        self._post(f"/__proxy__/workorder/{work_order_id}/close", {})
        summary = self._get(f"/__proxy__/workorder/{work_order_id}")
        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["min_rate_bps"], 64 * 1024)
        self.assertFalse(summary["open"])
        self.assertEqual(summary["affected_stream_count"], 1)

    def test_sla_aborts_only_genuinely_too_slow_delivery(self) -> None:
        # A very tight budget on a 1 MiB stream must trip the guard.
        result = client.fetch(
            "127.0.0.1",
            self.cluster.proxy_port,
            "/stream/1024",
            extra_headers={"X-Max-Seconds": "0.001"},
        )
        # The connection is aborted mid-body once the warm-up window passes.
        self.assertLess(len(result.body), 1024 * 1024)

        metrics = self._get("/__proxy__/metrics")["finished"]
        item = next(x for x in reversed(metrics) if x["path"] == "/stream/1024")
        self.assertEqual(item["phase"], "aborted")
        self.assertIsNotNone(item["abort_reason"])


if __name__ == "__main__":
    unittest.main()
