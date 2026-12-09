"""End-to-end wiring test for the cutover publisher without a real broker.

A fake Pika connection simulates confirms and the NEW-side blocked/unblocked
timeline. The real ``PeerPublisher`` process logic, bounded windows, JSONL
ledgers and ``evaluate_run`` verdict all run against it.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import pika
from cutover_lab.ledger import evaluate_run
from cutover_lab.publisher import PeerPublisher
from pika import spec


class FakeController:

    def __init__(self) -> None:
        self.new_blocked = threading.Event()
        self.confirm_callbacks: list = []


class FakeChannel:

    def __init__(self, connection: 'FakeConnection', side: str,
                 controller: FakeController) -> None:
        self.connection = connection
        self.side = side
        self.controller = controller
        self.confirm_callback = None
        self._tags = 0

    def queue_declare(self, **_kwargs):
        return None

    def confirm_delivery(self, callback, timeout=None):
        self.confirm_callback = callback
        return SimpleNamespace()

    def basic_consume(self, **_kwargs):
        return 'fake-consumer'

    def queue_purge(self, **_kwargs):
        return SimpleNamespace()

    def basic_publish(self,
                      exchange,
                      routing_key,
                      body,
                      properties=None,
                      mandatory=False,
                      on_publish=None):
        self._tags += 1
        tag = self._tags
        if on_publish is not None:
            on_publish(tag)
        if self.side == 'new':
            thread = threading.Thread(target=self._deliver_new_confirm,
                                      args=(tag,),
                                      daemon=True)
        else:
            thread = threading.Thread(target=self._deliver_ack,
                                      args=(tag, 0.002),
                                      daemon=True)
        thread.start()

    def _deliver_ack(self, tag: int, delay: float) -> None:
        time.sleep(delay)
        self._invoke_ack(tag)

    def _deliver_new_confirm(self, tag: int) -> None:
        while self.controller.new_blocked.is_set():
            time.sleep(0.01)
        time.sleep(0.002)
        self._invoke_ack(tag)

    def _invoke_ack(self, tag: int) -> None:
        if self.confirm_callback is not None:
            frame = SimpleNamespace(
                method=spec.Basic.Ack(delivery_tag=tag, multiple=False))
            self.confirm_callback(frame)

    def close(self) -> None:
        pass


class FakeConnection:

    def __init__(self,
                 parameters=None,
                 on_close_callback=None,
                 timeout=None,
                 **_kwargs) -> None:
        self.parameters = parameters
        self.on_close_callback = on_close_callback
        self.is_open = True
        self.host = getattr(parameters, 'host', 'unknown')
        self._blocked_callback = None
        self._unblocked_callback = None
        controller = getattr(FakeConnection, '_controller', None)
        self._controller = controller
        self._channel = None
        if self.host == 'new-broker' and controller is not None:
            threading.Timer(1.2, self._fire_blocked).start()
            threading.Timer(2.2, self._fire_unblocked).start()

    def channel(self, timeout=None):
        self._channel = FakeChannel(self, self.host, self._controller)
        return self._channel

    def add_on_connection_blocked_callback(self, callback) -> None:
        self._blocked_callback = callback

    def add_on_connection_unblocked_callback(self, callback) -> None:
        self._unblocked_callback = callback

    def _fire_blocked(self) -> None:
        if self._controller is not None:
            self._controller.new_blocked.set()
        if self._blocked_callback is not None:
            frame = SimpleNamespace(method=SimpleNamespace(
                reason='fake disk alarm'))
            self._blocked_callback(self, frame)

    def _fire_unblocked(self) -> None:
        if self._controller is not None:
            self._controller.new_blocked.clear()
        if self._unblocked_callback is not None:
            frame = SimpleNamespace(method=SimpleNamespace(reason=''))
            self._unblocked_callback(self, frame)

    def close(self, timeout=None) -> None:
        self.is_open = False


@pytest.fixture
def fake_pika(monkeypatch):
    controller = FakeController()
    FakeConnection._controller = controller
    monkeypatch.setattr(pika, 'Connection', FakeConnection)
    yield controller
    FakeConnection._controller = None


def _config(run_dir: Path) -> dict:
    endpoint = lambda host, queue: {  # noqa: E731 - test shorthand
        'host': host,
        'port': 5672,
        'username': 'lab',
        'password': 'lab',
        'queue': queue
    }
    return {
        'run_dir': str(run_dir),
        'old': endpoint('old-broker', 'cutover-traffic-old'),
        'new': endpoint('new-broker', 'cutover-traffic-new'),
        'total_seconds': 4.0,
        'cutover_at': 0.0,
        'rate_per_peer': 400.0,
        'body_size': 64,
        'window_max_messages': 64,
        'window_max_bytes': 1024 * 1024,
        'drain_timeout': 8.0,
        'connect_timeout': 5.0,
        'peer_count': 1,
    }


def test_peer_publisher_wires_ledgers_and_verdict(tmp_path: Path,
                                                  fake_pika) -> None:
    run_dir = tmp_path / 'run'
    run_dir.mkdir()
    publisher = PeerPublisher(0, _config(run_dir), run_dir)
    start = threading.Event()
    start.set()
    publisher.run(start)

    produced = [
        json.loads(line)
        for line in (run_dir /
                     'produced-peer-0.jsonl').read_text().splitlines()
    ]
    receipts = [
        json.loads(line)
        for line in (run_dir /
                     'receipts-peer-0.jsonl').read_text().splitlines()
    ]
    events = [
        json.loads(line)
        for line in (run_dir / 'events-peer-0.jsonl').read_text().splitlines()
    ]
    assert len(produced) >= 30
    acked = [r for r in receipts if r['result'] == 'ack']
    assert len(acked) == len(produced)
    assert {r['msg_id'] for r in acked} == {p['msg_id'] for p in produced}
    assert any(e['event'] == 'blocked' and e['side'] == 'new' for e in events)
    assert any(e['event'] == 'unblocked' and e['side'] == 'new' for e in events)

    # Simulate the verifier consumers delivering every acknowledged message.
    for side in ('old', 'new'):
        lines = [
            json.dumps({
                'kind': 'delivery',
                'side': side,
                'msg_id': r['msg_id'],
                'peer': 0,
                'epoch': r['epoch'],
                'body_bytes': 64,
                'ts_mono': r['ts_mono'] + 0.01,
                'ts_wall': 't',
            }) for r in acked if r['side'] == side
        ]
        (run_dir / f'deliveries-{side}.jsonl').write_text(
            '\n'.join(lines) + ('\n' if lines else ''), encoding='utf-8')

    mem = json.loads((run_dir / 'mem-peer-0.json').read_text())
    assert mem['pending_peak_bytes'] < 12 * 1024 * 1024

    (run_dir / 'timeline.json').write_text(json.dumps({
        'run_id': 'fake',
        'publishers': 1,
        'children': [{
            'peer': 0,
            'pid': 1,
            'exitcode': 0
        }],
        'milestones': {},
    }),
                                           encoding='utf-8')

    verdict = evaluate_run(run_dir)
    if not verdict['passed']:
        failures = [c for c in verdict['checks'] if not c['ok']]
        pytest.fail('verdict failed: ' + json.dumps(failures, indent=1))
    counts = verdict['counts']
    assert counts['old_acks_during_block'] >= 10
    assert counts['new_acks_before_block'] >= 10
    assert counts['new_acks_after_recovery'] >= 10
