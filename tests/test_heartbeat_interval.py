import logging
import os
import time
import unittest

from redis import Redis

from rq import Queue, Worker
from rq.command import handle_command, send_set_heartbeat_interval_command
from rq.utils import current_timestamp
from tests import RQTestCase
from tests.fixtures import say_hello


class TestHeartbeatIntervalPolicy(unittest.TestCase):
    """Pure policy logic: no Redis connection is touched."""

    def _worker(self, **kwargs):
        return Worker(['default'], name='policy-worker', connection=Redis(), prepare_for_work=False, **kwargs)

    def test_defaults_keep_legacy_pacing(self):
        worker = self._worker()
        self.assertIsNone(worker.heartbeat_interval)
        self.assertEqual(worker.effective_monitoring_interval, 30.0)
        self.assertEqual(worker.monitoring_tick_seconds(), 30)
        # Historical lease math: monitoring interval + 60s margin.
        self.assertEqual(worker.heartbeat_lease_ttl(), 90)
        # Idle cycles stay paced by the worker_ttl-derived dequeue timeout.
        self.assertEqual(worker.idle_dequeue_timeout(), worker.dequeue_timeout)
        # Socket timeout keeps the historical dequeue_timeout + 10 margin exactly.
        self.assertEqual(worker.dequeue_timeout, 405)
        self.assertEqual(worker.connection_timeout, 415)

    def test_connection_timeout_legacy_values_preserved(self):
        worker = self._worker(worker_ttl=500)
        self.assertEqual(worker.dequeue_timeout, 485)
        self.assertEqual(worker.connection_timeout, 495)

    def test_connection_timeout_widens_only_for_long_unified_cadence(self):
        short = self._worker(heartbeat_interval=6)
        self.assertEqual(short.connection_timeout, 415)
        long = self._worker(heartbeat_interval=600)
        self.assertEqual(long.idle_dequeue_timeout(), 600)
        self.assertEqual(long.connection_timeout, 610)

    def test_unified_interval_drives_cadence_and_lease(self):
        worker = self._worker(heartbeat_interval=2, heartbeat_lease_margin=5)
        self.assertEqual(worker.heartbeat_interval, 2.0)
        self.assertEqual(worker.effective_monitoring_interval, 2.0)
        self.assertEqual(worker.monitoring_tick_seconds(), 2)
        self.assertEqual(worker.idle_dequeue_timeout(), 2)
        self.assertEqual(worker.heartbeat_lease_ttl(), 7)

    def test_float_interval_is_ceiled_for_blocking_calls(self):
        worker = self._worker(heartbeat_interval=0.4, heartbeat_lease_margin=2)
        self.assertEqual(worker.heartbeat_interval, 0.4)
        # signal.alarm and BLPOP timeouts need whole seconds; never below 1.
        self.assertEqual(worker.monitoring_tick_seconds(), 1)
        self.assertEqual(worker.idle_dequeue_timeout(), 1)
        self.assertEqual(worker.heartbeat_lease_ttl(), 3)

    def test_interval_precedence_over_legacy_monitoring_interval(self):
        worker = self._worker(job_monitoring_interval=30, heartbeat_interval=6)
        self.assertEqual(worker.effective_monitoring_interval, 6.0)
        self.assertEqual(worker.monitoring_tick_seconds(), 6)
        # The legacy attribute is left intact for backwards compatibility.
        self.assertEqual(worker.job_monitoring_interval, 30)

    def test_invalid_intervals_rejected(self):
        for bad in (0, -1, -0.5, 'soon', float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                self._worker(heartbeat_interval=bad)

    def test_lease_always_outlives_cadence(self):
        for interval in (0.1, 1, 2, 5.5, 60, 300):
            worker = self._worker(heartbeat_interval=interval, heartbeat_lease_margin=0)
            self.assertGreaterEqual(worker.heartbeat_lease_ttl(), worker.monitoring_tick_seconds())


class HeartbeatRedisTestCase(RQTestCase):
    """Redis-backed checks.

    Uses the standard RQ test database on localhost when available; inside the
    isolated Linux lab the Redis service is exposed via LAB_OLD_HOST/LAB_OLD_PORT.
    """

    @classmethod
    def setUpClass(cls):
        url = os.environ.get('RQ_REDIS_URL')
        if url:
            cls.connection = Redis.from_url(url)
        elif os.environ.get('LAB_OLD_HOST'):
            cls.connection = Redis(
                host=os.environ['LAB_OLD_HOST'],
                port=int(os.environ.get('LAB_OLD_PORT', '6379')),
                db=int(os.environ.get('RQ_TEST_DB', '15')),
            )
        else:
            super().setUpClass()
            return
        logging.disable(logging.ERROR)

    def test_set_interval_persists_and_renews_idle_worker(self):
        worker = Worker(
            Queue('hb-idle', connection=self.connection),
            name='hb-idle-worker',
            connection=self.connection,
            heartbeat_interval=1,
            heartbeat_lease_margin=5,
        )
        try:
            worker.register_birth()
            self.assertEqual(str(worker.pid), self.connection.hget(worker.key, 'pid').decode())

            result = worker.set_heartbeat_interval(6)
            self.assertEqual(result['previous'], 1.0)
            self.assertEqual(result['interval'], 6.0)

            # Policy is persisted on the worker hash for reconciliation.
            self.assertEqual(self.connection.hget(worker.key, 'heartbeat_interval'), b'6.0')
            # Immediate idle renewal kept the worker key alive.
            self.assertGreater(self.connection.ttl(worker.key), 0)
            # PID is untouched by an online adjustment.
            self.assertEqual(self.connection.hget(worker.key, 'pid'), str(os.getpid()).encode())
        finally:
            worker.register_death()

    def test_set_interval_renews_busy_execution_leases(self):
        queue = Queue('hb-busy', connection=self.connection)
        job = queue.enqueue(say_hello)
        worker = Worker(
            queue,
            name='hb-busy-worker',
            connection=self.connection,
            heartbeat_interval=1,
            heartbeat_lease_margin=2,
        )
        worker.register_birth()
        execution = worker.prepare_execution(job)
        worker.prepare_job_execution(job)

        registry = job.started_job_registry
        composite = execution.composite_key
        score_before = self.connection.zscore(registry.key, composite)
        ttl_exec_before = self.connection.ttl(execution.key)
        self.assertIsNotNone(score_before)
        self.assertGreater(ttl_exec_before, 0)

        # Increase the cadence mid-execution: the handler must renew every lease
        # immediately under the new TTL instead of waiting for the next tick.
        worker.set_heartbeat_interval(4)

        score_after = self.connection.zscore(registry.key, composite)
        ttl_exec_after = self.connection.ttl(execution.key)
        ttl_worker_after = self.connection.ttl(worker.key)
        now = current_timestamp()
        members = [m.decode() if isinstance(m, bytes) else m for m in self.connection.zrange(registry.key, 0, -1)]

        self.assertIsNotNone(score_after)
        # New lease horizon is now + ceil(4) + margin(2) = ~6s.
        self.assertAlmostEqual(score_after, now + 6, delta=2)
        self.assertGreater(score_after, score_before)
        self.assertAlmostEqual(ttl_exec_after, 6, delta=1)
        self.assertAlmostEqual(ttl_worker_after, 6, delta=1)
        # The execution record stays in the Started registry and hash.
        self.assertIn(composite, members)
        self.assertTrue(self.connection.exists(execution.key))

        # Hydrating a fresh worker from Redis recovers the online-tuned interval.
        hydrated = Worker.find_by_key(worker.key, connection=self.connection)
        self.assertIsNotNone(hydrated)
        self.assertEqual(hydrated.heartbeat_interval, 4.0)
        self.assertEqual(hydrated.pid, os.getpid())

    def test_command_handler_applies_interval(self):
        worker = Worker(
            Queue('hb-cmd', connection=self.connection),
            name='hb-cmd-worker',
            connection=self.connection,
            heartbeat_interval=2,
        )
        handle_command(worker, {'command': 'set-heartbeat-interval', 'interval': 9})
        self.assertEqual(worker.heartbeat_interval, 9.0)
        self.assertEqual(self.connection.hget(worker.key, 'heartbeat_interval'), b'9.0')

    def test_invalid_command_is_logged_not_raised(self):
        worker = Worker(Queue('hb-bad-cmd', connection=self.connection), name='hb-bad-cmd', connection=self.connection)
        for payload in (
            {'command': 'set-heartbeat-interval', 'interval': 0},
            {'command': 'set-heartbeat-interval', 'interval': 'not-a-number'},
            {'command': 'set-heartbeat-interval'},
        ):
            handle_command(worker, payload)  # must not raise
        self.assertIsNone(worker.heartbeat_interval)

    def test_pubsub_command_reaches_live_worker(self):
        worker = Worker(
            Queue('hb-pubsub', connection=self.connection),
            name='hb-pubsub-worker',
            connection=self.connection,
            heartbeat_interval=1,
        )
        worker.subscribe()
        try:
            self.assertTrue(worker.pubsub_thread.is_alive())
            send_set_heartbeat_interval_command(self.connection, worker.name, 7)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and worker.heartbeat_interval != 7.0:
                time.sleep(0.05)
            self.assertEqual(worker.heartbeat_interval, 7.0)
            self.assertEqual(self.connection.hget(worker.key, 'heartbeat_interval'), b'7.0')
        finally:
            worker.unsubscribe()


if __name__ == '__main__':
    unittest.main()
