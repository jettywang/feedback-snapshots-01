import json
import threading
import unittest
import urllib.request

from tornado.httpserver import HTTPServer
from tornado.ioloop import IOLoop

from delivery_proxy import client
from delivery_proxy.proxy import make_app
from delivery_proxy.tests.support import ProxyCluster, free_port, server_port


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read().decode())


class BasicProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = ProxyCluster().start()

    def tearDown(self) -> None:
        self.cluster.stop()

    def test_short_response_is_forwarded(self) -> None:
        result = self.cluster.fetch("/short")
        self.assertEqual(result.status, 200)
        self.assertEqual(len(result.body), 1024)

    def test_streamed_response_complete(self) -> None:
        result = self.cluster.fetch("/stream/256")
        self.assertEqual(result.status, 200)
        self.assertEqual(len(result.body), 256 * 1024)
        metrics = _get(
            f"http://127.0.0.1:{self.cluster.proxy_port}/__proxy__/metrics"
        )
        finished = metrics["finished"]
        self.assertTrue(any(item["path"] == "/stream/256" for item in finished))

    def test_dead_origin_returns_502(self) -> None:
        dead_port = free_port()  # nothing listens here
        ready = threading.Event()
        holder: dict = {}

        def run() -> None:
            loop = IOLoop()
            loop.make_current()
            app, _pool = make_app("127.0.0.1", dead_port, 12 * 1024 * 1024)
            server = HTTPServer(app)
            server.listen(0, "127.0.0.1")
            holder["port"] = server_port(server)
            holder["loop"] = loop
            ready.set()
            loop.start()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        ready.wait(5)
        try:
            fetched = client.fetch("127.0.0.1", holder["port"], "/short")
            self.assertEqual(fetched.status, 502)
        finally:
            holder["loop"].add_callback(holder["loop"].stop)
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
