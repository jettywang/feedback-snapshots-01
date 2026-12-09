import json
import threading
import time
from typing import Callable, Dict, List, Optional

import pytest

from prometheus_client import (
    CollectorRegistry,
    Counter,
    GuardedCollector,
    GuardedCollectorGroup,
    generate_latest,
    make_wsgi_app,
)
from prometheus_client.exposition import ThreadingWSGIServer
from prometheus_client.metrics_core import Metric


class ControllableDevice:
    """Fake local device: counts successful reads and can block on a gate."""

    def __init__(self, name: str, block_after: int = 0) -> None:
        self.name = name
        self.reads = 0
        self.lock = threading.Lock()
        self._mode = 'healthy'
        self._gate: Optional[threading.Event] = None
        self.block_after = block_after
        self._blocks = 0

    def block(self) -> None:
        with self.lock:
            self._mode = 'block'
            self._gate = threading.Event()

    def fail(self, message: str = 'device unavailable') -> None:
        with self.lock:
            self._mode = 'error'
            self._error = message

    def recover(self) -> None:
        with self.lock:
            gate = self._gate
            self._mode = 'healthy'
            self._gate = None
        if gate is not None:
            gate.set()

    def collect(self) -> List[Metric]:
        with self.lock:
            mode = self._mode
            gate = self._gate
            error = getattr(self, '_error', 'device unavailable')
        if mode == 'error':
            raise RuntimeError(error)
        if mode == 'block' and gate is not None:
            self._blocks += 1
            gate.wait()
        with self.lock:
            self.reads += 1
            value = self.reads
        metric = Metric(
            'device_reads',
            'Cumulative successful reads from the local device.',
            'counter',
        )
        metric.add_sample('device_reads_total', {'device': self.name}, float(value))
        return [metric]


class RaisingDevice:
    def __init__(self, message: str = 'no such device') -> None:
        self.message = message

    def collect(self) -> List[Metric]:
        raise OSError(self.message)


def wait_for(predicate: Callable[[], bool], timeout: float = 3.0, interval: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def render(registry: CollectorRegistry) -> str:
    return generate_latest(registry).decode('utf-8')


def extract_sample(text: str, sample_name: str, label: Optional[Dict[str, str]] = None) -> Optional[float]:
    """Return the value of the first matching ``name{labels} value`` line."""
    for line in text.splitlines():
        if not line.startswith(sample_name):
            continue
        if '{' in line:
            head, _, rest = line.partition('{')
            label_part, _, value_part = rest.partition('}')
            labels = dict(
                pair.split('=', 1) for pair in label_part.split(',') if pair
            )
            labels = {k: v.strip('"') for k, v in labels.items()}
            if label is not None and labels != label:
                continue
            return float(value_part.strip())
        if label is None:
            return float(line[len(sample_name):].strip())
    return None


def count_sample_lines(text: str, sample_name: str, label: Dict[str, str]) -> int:
    needle = '{}{{'.format(sample_name)
    count = 0
    for line in text.splitlines():
        if line.startswith(needle) and '{}="{}"'.format(
            next(iter(label)), next(iter(label.values()))
        ) in line:
            count += 1
    return count


@pytest.fixture
def registry() -> CollectorRegistry:
    return CollectorRegistry()


def test_status_family_and_cached_device_samples(registry: CollectorRegistry) -> None:
    device = ControllableDevice('dev-baseline')
    group = GuardedCollectorGroup(
        {'dev-baseline': device}, timeout=0.5, poll_interval=0.01,
    )
    try:
        assert wait_for(lambda: group.states()[0].available)
        registry.register(group)
        text = render(registry)
        assert 'device_collector_up{device="dev-baseline"} 1.0' in text
        assert extract_sample(text, 'device_reads_total', {'device': 'dev-baseline'}) >= 1.0
        assert 'device_collector_last_success_timestamp_seconds{device="dev-baseline"}' in text
        assert 'device_collector_timeouts_total{device="dev-baseline"} 0.0' in text
        json.dumps(group.diagnostics())
    finally:
        group.close()
        assert wait_for(lambda: group.worker_thread_count() == 0)


def test_blocked_item_isolated_status_down_counters_monotonic(
    registry: CollectorRegistry,
) -> None:
    device = ControllableDevice('dev-stuck')
    health = Counter('site_health_events', 'Healthy collector counter.', registry=registry)
    group = GuardedCollectorGroup(
        {'dev-stuck': device}, timeout=0.15, poll_interval=0.01,
    )
    try:
        assert wait_for(lambda: group.states()[0].available)
        registry.register(group)

        before = extract_sample(
            render(registry), 'device_reads_total', {'device': 'dev-stuck'}
        )
        assert before is not None and before >= 1.0

        device.block()
        assert wait_for(lambda: group.states()[0].stuck, timeout=3.0)
        assert wait_for(lambda: not group.states()[0].available, timeout=2.0)

        cached_values: List[float] = []
        health_values: List[float] = []
        for _ in range(6):
            health.inc()
            text = render(registry)
            assert 'device_collector_up{device="dev-stuck"} 0.0' in text
            cached = extract_sample(
                text, 'device_reads_total', {'device': 'dev-stuck'}
            )
            assert cached == before
            assert count_sample_lines(
                text, 'device_reads_total', {'device': 'dev-stuck'}
            ) == 1
            cached_values.append(cached or 0.0)
            health_values.append(extract_sample(text, 'site_health_events_total') or 0.0)
            time.sleep(0.02)

        assert cached_values == [before] * len(cached_values)
        assert list(sorted(health_values)) == health_values
        assert health_values[-1] > health_values[0]

        device.recover()
        assert wait_for(lambda: group.states()[0].available, timeout=4.0)
        text = render(registry)
        assert 'device_collector_up{device="dev-stuck"} 1.0' in text
        after = extract_sample(
            text, 'device_reads_total', {'device': 'dev-stuck'}
        )
        assert after is not None and after > before
        assert count_sample_lines(
            text, 'device_reads_total', {'device': 'dev-stuck'}
        ) == 1
    finally:
        device.recover()
        group.close()


def test_two_items_one_stuck_keeps_other_item_flowing(registry: CollectorRegistry) -> None:
    stuck = ControllableDevice('dev-a')
    healthy = ControllableDevice('dev-b')
    group = GuardedCollectorGroup(
        {'dev-a': stuck, 'dev-b': healthy}, timeout=0.15, poll_interval=0.01,
    )
    try:
        assert wait_for(lambda: all(state.available for state in group.states()))
        registry.register(group)
        stuck.block()
        assert wait_for(lambda: group.states()[0].stuck)

        text = render(registry)
        assert 'device_collector_up{device="dev-a"} 0.0' in text
        assert 'device_collector_up{device="dev-b"} 1.0' in text
        b_before = extract_sample(text, 'device_reads_total', {'device': 'dev-b'})

        time.sleep(0.25)
        text = render(registry)
        b_after = extract_sample(text, 'device_reads_total', {'device': 'dev-b'})
        assert (b_after or 0.0) > (b_before or 0.0)
        assert count_sample_lines(text, 'device_reads_total', {'device': 'dev-b'}) == 1

        stuck.recover()
        assert wait_for(lambda: all(state.available for state in group.states()), timeout=4.0)
    finally:
        stuck.recover()
        group.close()


def test_repeated_recovery_keeps_thread_budget(registry: CollectorRegistry) -> None:
    first = ControllableDevice('cycle-a')
    second = ControllableDevice('cycle-b')
    group = GuardedCollectorGroup(
        {'cycle-a': first, 'cycle-b': second}, timeout=0.15, poll_interval=0.01,
    )
    try:
        assert wait_for(lambda: all(state.available for state in group.states()))
        registry.register(group)
        thread_names = {state.thread_name for state in group.states()}
        assert thread_names == {'pgdev-cycle-a', 'pgdev-cycle-b'}
        assert group.worker_thread_count() == 2

        for cycle in range(12):
            first.block()
            assert wait_for(lambda: group.states()[0].stuck, timeout=3.0), cycle
            assert group.worker_thread_count() == 2
            first.recover()
            assert wait_for(lambda: group.states()[0].available, timeout=4.0), cycle
            assert group.stuck_thread_count() == 0
            assert group.worker_thread_count() == 2

        diagnostics = group.diagnostics()
        assert diagnostics['guard_collection_threads'] == 2
        assert diagnostics['stuck_threads'] == 0
        live_names = {
            thread['name'] for thread in diagnostics['managed_threads'] if thread['alive']
        }
        assert live_names == thread_names
    finally:
        first.recover()
        second.recover()
        group.close()
        assert wait_for(lambda: group.worker_thread_count() == 0, timeout=3.0)
        leftover = [
            thread.name for thread in threading.enumerate()
            if thread.name in {'pgdev-cycle-a', 'pgdev-cycle-b'} and thread.is_alive()
        ]
        assert leftover == []


def test_failing_collector_reports_down_without_breaking_scrape(
    registry: CollectorRegistry,
) -> None:
    group = GuardedCollectorGroup(
        {'broken': RaisingDevice()}, timeout=0.2, poll_interval=0.01,
    )
    try:
        assert wait_for(lambda: group.states()[0].error_events >= 2)
        registry.register(group)
        text = render(registry)
        assert 'device_collector_up{device="broken"} 0.0' in text
        assert 'device_collector_timeouts_total{device="broken"}' in text
        assert group.states()[0].last_error == 'OSError: no such device'
    finally:
        group.close()


def test_single_guarded_collector_default_status_names(registry: CollectorRegistry) -> None:
    device = ControllableDevice('sensor-1')
    guard = GuardedCollector(device, name='sensor-1', timeout=0.3, poll_interval=0.01)
    try:
        assert wait_for(lambda: guard.states()[0].available)
        registry.register(guard)
        text = render(registry)
        assert 'collector_up{collector="sensor-1"} 1.0' in text
        assert 'collector_last_success_timestamp_seconds{collector="sensor-1"}' in text
        assert 'collector_timeouts_total{collector="sensor-1"} 0.0' in text
    finally:
        guard.close()


def test_constructor_validation() -> None:
    with pytest.raises(ValueError):
        GuardedCollectorGroup({})
    with pytest.raises(ValueError):
        GuardedCollectorGroup([('a', ControllableDevice('a')), ('a', ControllableDevice('a'))])
    with pytest.raises(ValueError):
        GuardedCollectorGroup({'a': ControllableDevice('a')}, timeout=0)


def test_concurrent_generate_latest_fast_and_complete(registry: CollectorRegistry) -> None:
    device = ControllableDevice('concurrent')
    Counter('health_total', 'Health counter.', registry=registry)
    group = GuardedCollectorGroup(
        {'concurrent': device}, timeout=0.5, poll_interval=0.01,
    )
    registry.register(group)
    try:
        assert wait_for(lambda: group.states()[0].available)
        barrier = threading.Barrier(20)
        latencies: List[float] = []
        errors: List[BaseException] = []

        def scrape() -> None:
            barrier.wait()
            start = time.perf_counter()
            try:
                payload = generate_latest(registry)
                assert b'device_collector_up{device="concurrent"} 1.0' in payload
                assert b'device_reads_total{device="concurrent"}' in payload
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                latencies.append((time.perf_counter() - start) * 1000.0)

        threads = [threading.Thread(target=scrape) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        assert errors == []
        assert len(latencies) == 20
        latencies.sort()
        p99 = latencies[min(len(latencies) - 1, int(round(0.99 * (len(latencies) - 1))))]
        assert p99 < 1000.0  # generous unit-test bound; 80 ms gate is in the lab acceptance
    finally:
        group.close()


def test_wsgi_app_concurrent_scrapes(registry: CollectorRegistry) -> None:
    device = ControllableDevice('wsgi-dev')
    group = GuardedCollectorGroup(
        {'wsgi-dev': device}, timeout=0.5, poll_interval=0.01,
    )
    registry.register(group)
    app = make_wsgi_app(registry)
    try:
        assert wait_for(lambda: group.states()[0].available)
        barrier = threading.Barrier(20)
        bodies: List[bytes] = []

        def call() -> None:
            barrier.wait()
            captured: Dict[str, str] = {}

            def start_response(status: str, headers: List[tuple]) -> None:
                captured['status'] = status

            environ = {
                'REQUEST_METHOD': 'GET',
                'PATH_INFO': '/metrics',
                'QUERY_STRING': '',
                'SERVER_NAME': 'test',
                'SERVER_PORT': '0',
                'wsgi.url_scheme': 'http',
            }
            chunks = list(app(environ, start_response))
            assert captured['status'] == '200 OK'
            bodies.append(b''.join(chunks))

        threads = [threading.Thread(target=call) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert len(bodies) == 20
        assert all(b'device_collector_up{device="wsgi-dev"} 1.0' in body for body in bodies)
    finally:
        group.close()


def test_threading_server_keeps_generous_listen_backlog() -> None:
    # A backlog of 5 (socketserver default) drops SYNs under a 20-way fresh
    # connection burst and adds ~1 s retransmit tails to scrape P99.
    assert ThreadingWSGIServer.request_queue_size >= 128
