import json
import os

from twisted.internet import reactor, task
from twisted.trial import unittest

from egress_cutover.config import ConfigWatcher, load_config, parse_config
from egress_cutover.forwarder import Egress, EgressRouter


def _write(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    os.replace(tmp, path)


class ParseConfigTests(unittest.TestCase):
    def test_parse_valid_document(self):
        config = parse_config(
            {
                "listen_port": 9000,
                "egress": [
                    {"name": "a", "host": "10.0.0.1", "port": 1},
                    {"name": "b", "host": "10.0.0.2", "port": 2},
                ],
                "healthy": ["b"],
            }
        )
        self.assertEqual(config.listen_port, 9000)
        self.assertEqual(
            config.egress,
            (Egress("a", "10.0.0.1", 1), Egress("b", "10.0.0.2", 2)),
        )
        self.assertEqual(config.healthy, frozenset({"b"}))

    def test_parse_rejects_empty_egress(self):
        self.assertRaises(ValueError, parse_config, {"listen_port": 1, "egress": []})

    def test_parse_rejects_unknown_healthy(self):
        self.assertRaises(
            ValueError,
            parse_config,
            {
                "listen_port": 1,
                "egress": [{"name": "a", "host": "h", "port": 1}],
                "healthy": ["ghost"],
            },
        )


class ConfigWatcherTests(unittest.TestCase):
    def setUp(self):
        self.router = EgressRouter(preference=[])
        self.path = os.path.join(self.mktemp(), "egress.json")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.watcher = ConfigWatcher(
            reactor, self.path, self.router, interval=0.02
        )

    def tearDown(self):
        self.watcher.stop()

    def _document(self, healthy):
        return {
            "listen_port": 9000,
            "egress": [
                {"name": "old", "host": "127.0.0.1", "port": 9001},
                {"name": "new", "host": "127.0.0.1", "port": 9002},
            ],
            "healthy": healthy,
        }

    def test_start_applies_initial_preference(self):
        _write(self.path, self._document(["old"]))
        config = self.watcher.start()
        self.assertEqual(config.listen_port, 9000)
        self.assertEqual([e.name for e in self.router.snapshot()], ["old", "new"])
        self.assertEqual(self.router.healthy_names(), frozenset({"old"}))

    def test_invalid_reload_keeps_current_preference(self):
        _write(self.path, self._document(["old"]))
        self.watcher.start()
        revision_before = self.router.revision
        _write(self.path, {"listen_port": 9000, "egress": []})
        result = self.watcher.reload_now()
        # The bad document is rejected and the previously applied preference is
        # returned unchanged rather than emptying the egress table.
        self.assertIsNotNone(result)
        self.assertEqual(result.healthy, frozenset({"old"}))
        self.assertEqual(self.router.revision, revision_before)
        self.assertEqual(self.router.healthy_names(), frozenset({"old"}))

    def test_poll_detects_atomic_replacement(self):
        _write(self.path, self._document(["old"]))
        self.watcher.start()
        _write(self.path, self._document(["new"]))
        d = task.deferLater(reactor, 0.1, lambda: None)
        d.addCallback(
            lambda _: self.assertEqual(
                self.router.healthy_names(), frozenset({"new"})
            )
        )
        return d

    def test_load_config_roundtrip(self):
        _write(self.path, self._document(["old"]))
        loaded = load_config(self.path)
        self.assertEqual(loaded.healthy, frozenset({"old"}))
        self.assertEqual(len(loaded.egress), 2)
