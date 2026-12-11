from __future__ import annotations

import os
import threading
import time
import urllib.request as request
from threading import Thread

import pytest

import dramatiq
from dramatiq import Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware import AgeLimit
from dramatiq.middleware.prometheus import Prometheus, _run_exposition_server


@pytest.fixture(autouse=True)
def fresh_metrics_dir(tmp_path, monkeypatch):
    # Prometheus keeps multiprocess counters in files on disk, so give
    # every test its own directory to keep the values independent, and
    # restore the process-wide environment afterwards.
    monkeypatch.setattr("dramatiq.middleware.prometheus.DB_PATH", str(tmp_path))
    env = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(env)


def test_prometheus_middleware_exposes_metrics():
    # Given an instance of the exposition server
    thread = Thread(target=_run_exposition_server, daemon=True)
    thread.start()

    # When I give it time to boot up
    time.sleep(1)

    # And I request metrics via HTTP
    with request.urlopen("http://127.0.0.1:9191") as resp:
        # Then the response should be successful
        assert resp.getcode() == 200


def test_prometheus_delayed_messages_are_counted_against_the_canonical_queue():
    # Given a broker with the Prometheus middleware
    prometheus = Prometheus()
    broker = StubBroker(middleware=[prometheus])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    try:

        @dramatiq.actor
        def slow():
            pass

        # And a message whose eta has not arrived yet
        baseline = prometheus.inprogress_delayed_messages.labels(slow.queue_name, slow.actor_name)._value.get()
        slow.send_with_options(delay=10_000)

        # When a worker loads it into its in-memory delay queue
        with _worker(broker):
            _wait_until(lambda: prometheus.inprogress_delayed_messages._metrics)
            _wait_until(lambda: prometheus.detail_snapshot()["delayed_counts"])

            # Then the delayed gauge should use the message's own queue
            # rather than the .DQ queue the consumer received it from.
            assert set(prometheus.inprogress_delayed_messages._metrics) == {(slow.queue_name, slow.actor_name)}
            current = prometheus.inprogress_delayed_messages._metrics[(slow.queue_name, slow.actor_name)]._value.get()
            assert current == baseline + 1
    finally:
        broker.close()

    # And when the worker shut down, the delayed message was requeued
    # and the gauge returned to zero instead of keeping an unmatched
    # increment or a negative series.
    assert set(prometheus.inprogress_delayed_messages._metrics) == {(slow.queue_name, slow.actor_name)}
    assert prometheus.inprogress_delayed_messages._metrics[(slow.queue_name, slow.actor_name)]._value.get() == baseline


def test_prometheus_skipped_messages_do_not_lose_in_progress_accounting():
    # Given a broker where the skip decision happens after Prometheus
    # has already recorded the message as in progress
    prometheus = Prometheus()
    broker = StubBroker(middleware=[prometheus, AgeLimit(max_age=1)])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    try:

        @dramatiq.actor
        def work():
            raise AssertionError("should have been skipped")

        # And a message that has already expired
        baseline = prometheus.inprogress_messages.labels("default", "work")._value.get()
        work.send()
        time.sleep(0.01)

        # When the worker tries to process it
        with _worker(broker):
            _wait_until(lambda: prometheus.total_rejected_messages._metrics)

        # Then the in-progress gauge should be back where it started...
        assert prometheus.inprogress_messages._metrics[("default", "work")]._value.get() == baseline

        # ...and the skipped message should not count as completed.
        assert prometheus.total_messages._metrics == {}
        assert prometheus.total_rejected_messages._metrics[("default", "work")]._value.get() == 1
    finally:
        broker.close()


def test_prometheus_in_flight_message_keeps_its_terminal_state_after_detail_is_withdrawn():
    prometheus = Prometheus()
    broker = StubBroker(middleware=[prometheus])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    started, release = threading.Event(), threading.Event()
    try:

        @dramatiq.actor
        def slow():
            started.set()
            release.wait(5)

        prometheus.enable_detail()
        base_total = prometheus.total_messages.labels("default", "slow")._value.get()
        base_inprogress = prometheus.inprogress_messages.labels("default", "slow")._value.get()

        # Given a worker with one slow message in flight
        with _worker(broker):
            slow.send()
            assert started.wait(2)

            # When detail sampling is withdrawn mid-flight
            assert prometheus.disable_detail() is not None

            # Then the message must still finish cleanly.
            release.set()
            _wait_until(lambda: prometheus.total_messages._metrics.get(("default", "slow")) is not None)

        # And it must be counted exactly once, with the gauge balanced.
        assert prometheus.total_messages._metrics[("default", "slow")]._value.get() == base_total + 1
        assert prometheus.inprogress_messages._metrics[("default", "slow")]._value.get() == base_inprogress
    finally:
        broker.close()


def test_prometheus_detail_samples_expire_after_the_ttl():
    prometheus = Prometheus(detail_ttl=20)
    broker = StubBroker(middleware=[prometheus])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    try:

        @dramatiq.actor
        def work():
            pass

        prometheus.enable_detail()

        # Given a completed message
        work.send()
        with _worker(broker):
            _wait_until(lambda: prometheus.detail_snapshot()["completed_messages"])

            # When its detail outlives the configured ttl
            time.sleep(0.05)
            snapshot = prometheus.detail_snapshot()

            # Then it should be evicted without affecting the counters.
            assert snapshot["completed_messages"] == {}
            assert snapshot["evicted"] >= 1
            assert prometheus.total_messages._metrics[("default", "work")]._value.get() >= 1
    finally:
        broker.close()


def test_prometheus_pending_message_can_withdraw_detail_and_finish_later():
    prometheus = Prometheus()
    broker = StubBroker(middleware=[prometheus])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    try:

        @dramatiq.actor
        def work():
            pass

        prometheus.enable_detail()
        total_before = prometheus.total_messages.labels("default", "work")._value.get()

        # Given a message still waiting on the in-memory delay queue
        message = work.send_with_options(delay=100)

        with _worker(broker):
            _wait_until(lambda: prometheus.detail_snapshot()["delayed_messages"])

            # When detail is withdrawn before it runs
            assert prometheus.disable_detail() == 1
            assert prometheus.delayed_messages == set()

            # Then the delayed gauge balances when it leaves the queue,
            # and the message still completes exactly once.
            _wait_until(lambda: prometheus.total_messages._metrics.get(("default", "work")) is not None)
            _wait_until(
                lambda: not prometheus.inprogress_delayed_messages._metrics
                or all(child._value.get() == 0 for child in prometheus.inprogress_delayed_messages._metrics.values())
            )

        # Counters live in shared multiprocess files, so use a delta.
        assert prometheus.total_messages._metrics[("default", "work")]._value.get() == total_before + 1
        assert prometheus.inprogress_messages._metrics[("default", "work")]._value.get() == 0
        assert message.message_id not in prometheus.detail_snapshot()["completed_messages"]
    finally:
        broker.close()


def test_prometheus_detail_sampling_is_bounded():
    prometheus = Prometheus(detail_limit=3)
    broker = StubBroker(middleware=[prometheus])
    dramatiq.set_broker(broker)
    broker.emit_after("process_boot")
    started, release = threading.Event(), threading.Event()
    try:

        @dramatiq.actor
        def quick():
            pass

        @dramatiq.actor
        def slow():
            started.set()
            release.wait(5)

        prometheus.enable_detail()

        # Given more delayed messages than the detail budget allows
        for _ in range(10):
            quick.send_with_options(delay=10_000)

        with _worker(broker):
            _wait_until(lambda: len(prometheus.delayed_messages) == 3)

            # Then optional per-id detail stays within its budget...
            snapshot = prometheus.detail_snapshot()
            assert len(snapshot["delayed_messages"]) == 3
            assert snapshot["evicted"] >= 1

            # ...while the aggregate count continues to reflect every
            # delayed message the consumer actually holds, rather than
            # being capped by the detail budget.
            delayed = snapshot["delayed_counts"][("default", "quick")]
            gauge = prometheus.inprogress_delayed_messages._metrics[("default", "quick")]._value.get()
            assert delayed == gauge
            assert delayed > len(snapshot["delayed_messages"])

            # And withdrawing detail drops every tracked id in place
            # without disturbing the aggregate gauge.
            assert prometheus.disable_detail() == 3
            assert prometheus.delayed_messages == set()
            assert prometheus.detail_snapshot()["delayed_messages"] == {}
            assert prometheus.detail_snapshot()["delayed_counts"][("default", "quick")] == delayed

            # Messages that were already running when detail was
            # withdrawn still finish and count exactly once.
            before = prometheus.total_messages.labels("default", "slow")._value.get()
            slow.send()
            assert started.wait(2)
            release.set()
            _wait_until(lambda: not prometheus.message_start_times)
            assert prometheus.total_messages._metrics[("default", "slow")]._value.get() == before + 1
            assert prometheus.inprogress_messages._metrics[("default", "slow")]._value.get() == 0
    finally:
        broker.close()


def _worker(broker):
    return _WorkerContext(broker)


class _WorkerContext:
    def __init__(self, broker):
        self.worker = Worker(broker, worker_threads=2, worker_timeout=20)

    def __enter__(self):
        self.worker.start()
        return self.worker

    def __exit__(self, *exc_info):
        self.worker.stop()


def _wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition was not met before the timeout")
