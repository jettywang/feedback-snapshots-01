import threading
import time
import unittest

from huey.constants import EmptyData
from huey.contrib.cutover import ACTIVE
from huey.contrib.cutover import CUTOVER
from huey.contrib.cutover import CutoverError
from huey.contrib.cutover import CutoverHuey
from huey.contrib.cutover import DRAINED
from huey.contrib.cutover import DualStorage
from huey.contrib.cutover import DUAL_WRITE
from huey.contrib.cutover import NEW
from huey.contrib.cutover import OLD
from huey.storage import MemoryStorage
from huey.tests.base import BaseTestCase


def make_storage():
    return DualStorage(MemoryStorage('old'), MemoryStorage('new'),
                       name='cutover', poll_interval=0.01)


def drain_next(huey, attempts=20):
    """Poll until a task is dequeued, insensitive to round-robin order."""
    for _ in range(attempts):
        task = huey.dequeue()
        if task is not None:
            return task
    return None


class DualStorageStateTests(unittest.TestCase):
    def setUp(self):
        self.s = make_storage()

    def test_initial_state(self):
        self.assertEqual(self.s.state, ACTIVE)
        self.assertEqual(self.s.status()['active_side'], OLD)

    def test_state_transitions(self):
        self.s.begin_cutover()
        self.assertEqual(self.s.state, DUAL_WRITE)
        self.s.complete_cutover()
        self.assertEqual(self.s.state, CUTOVER)
        self.assertEqual(self.s.status()['active_side'], NEW)
        self.s.mark_drained()
        self.assertEqual(self.s.state, DRAINED)
        transitions = [e['kind'] for e in self.s.events() if e['kind'] ==
                       'state']
        self.assertEqual(len(transitions), 3)

    def test_state_cannot_move_backwards(self):
        self.s.begin_cutover()
        self.s.complete_cutover()
        with self.assertRaises(CutoverError):
            self.s.begin_cutover()  # back to dual_write after cutover.

    def test_state_persisted_to_both_sides(self):
        self.s.begin_cutover()
        self.assertEqual(self.s.old.peek_data('cutover:state'), b'dual_write')
        self.assertEqual(self.s.new.peek_data('cutover:state'), b'dual_write')

        # A fresh facade over the same backends restores the state.
        restored = DualStorage(self.s.old, self.s.new, name='cutover')
        self.assertEqual(restored.state, DUAL_WRITE)

    def test_reload_state_advances_after_peer_transition(self):
        # Another process moved the cutover forward on the backends.
        self.s.old.put_data('cutover:state', b'cutover')
        self.s.new.put_data('cutover:state', b'cutover')
        self.assertEqual(self.s.reload_state(), CUTOVER)
        self.assertEqual(self.s.state, CUTOVER)


class DualStorageQueueTests(unittest.TestCase):
    def setUp(self):
        self.s = make_storage()

    def test_active_writes_old_only(self):
        self.s.enqueue(b'a')
        self.assertEqual(self.s.old.queue_size(), 1)
        self.assertEqual(self.s.new.queue_size(), 0)
        self.assertEqual(self.s.dequeue(), b'a')

    def test_dual_write_enqueues_both_sides(self):
        self.s.begin_cutover()
        self.s.enqueue(b'a')
        self.assertEqual(self.s.old.queue_size(), 1)
        self.assertEqual(self.s.new.queue_size(), 1)
        # First dequeue claims it; the duplicate on the other side is dropped.
        self.assertEqual(self.s.dequeue(), b'a')
        self.assertIsNone(self.s.dequeue())
        self.assertEqual(self.s.queue_size(), 0)

    def test_dequeue_dedup_under_concurrency(self):
        self.s.begin_cutover()
        for i in range(50):
            self.s.enqueue(b'msg-%d' % i)
        consumed = []
        lock = threading.Lock()

        def worker():
            while True:
                data = self.s.dequeue()
                if data is None:
                    return
                with lock:
                    consumed.append(data)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(consumed), sorted(b'msg-%d' % i
                                                  for i in range(50)))
        self.assertEqual(len(consumed), 50)

    def test_backlog_drains_from_both_sides(self):
        self.s.enqueue(b'old-1')
        self.s.begin_cutover()
        self.s.enqueue(b'new-1')
        drained = sorted(self.s.dequeue() for _ in range(2))
        self.assertEqual(drained, [b'new-1', b'old-1'])
        self.assertIsNone(self.s.dequeue())


class DualStorageResultTests(unittest.TestCase):
    def setUp(self):
        self.s = make_storage()

    def test_fallback_read_backfills_new_side(self):
        # Result only exists on the old side when authority flips to new.
        self.s.old.put_data('k', b'v')
        self.s.complete_cutover()
        self.assertEqual(self.s.peek_data('k'), b'v')
        # Back-filled so the new side now holds it too.
        self.assertEqual(self.s.new.peek_data('k'), b'v')
        event = next(e for e in self.s.events() if e['kind'] == 'read')
        self.assertEqual(event['side'], OLD)

    def test_pop_is_preserved_during_window(self):
        self.s.old.put_data('k', b'v')
        self.s.begin_cutover()
        self.assertEqual(self.s.pop_data('k'), b'v')
        # Still present: a UI read cannot steal a terminal result.
        self.assertEqual(self.s.old.peek_data('k'), b'v')
        self.assertEqual(self.s.peek_data('k'), b'v')

    def test_pop_is_destructive_after_drained(self):
        self.s.old.put_data('k', b'v')
        self.s.begin_cutover()
        self.s.complete_cutover()
        self.s.mark_drained()
        self.assertEqual(self.s.pop_data('k'), b'v')
        self.assertEqual(self.s.peek_data('k'), EmptyData)

    def test_dual_written_results_on_both_sides(self):
        self.s.begin_cutover()
        self.s.put_data('k', b'v', is_result=True)
        self.assertEqual(self.s.old.peek_data('k'), b'v')
        self.assertEqual(self.s.new.peek_data('k'), b'v')

    def test_terminal_confirmation_is_idempotent(self):
        self.s.begin_cutover()
        self.assertTrue(self.s.confirm_terminal('t1'))
        self.assertFalse(self.s.confirm_terminal('t1'))
        self.assertTrue(self.s.is_confirmed('t1'))
        # Visible on both sides independently.
        self.assertTrue(self.s.old.has_data_for_key(
            'cutover:confirmed:t1'))
        self.assertTrue(self.s.new.has_data_for_key(
            'cutover:confirmed:t1'))


class CutoverHueyTests(BaseTestCase):
    def get_huey(self):
        return CutoverHuey(
            old_storage=MemoryStorage('old'),
            new_storage=MemoryStorage('new'),
            utc=False, gate_retry_delay=0.01, gate_max_wait=2.0)

    def test_pipeline_runs_when_parent_confirmed(self):
        @self.huey.task()
        def stage1(x):
            return x + 1

        @self.huey.task()
        def stage2(x):
            return x * 10

        pipeline = stage1.s(1).then(stage2)
        result = self.huey.enqueue(pipeline)
        t1 = self.huey.dequeue()
        self.huey.execute(t1)
        self.assertTrue(self.huey.storage.is_confirmed(t1.id))

        t2 = self.huey.dequeue()
        self.huey.execute(t2)
        self.assertEqual(result.get(preserve=True)[-1], 20)

    def test_stage2_waits_for_unconfirmed_parent(self):
        @self.huey.task()
        def stage1(x):
            return x

        @self.huey.task()
        def stage2(x):
            return x

        pipeline = stage1.s(1).then(stage2)
        self.huey.enqueue(pipeline)
        t1 = drain_next(self.huey)
        child = t1.on_complete

        # Enqueue the child while the parent has not produced a terminal.
        self.huey.enqueue(child)
        parked = drain_next(self.huey)
        self.assertEqual(parked.id, child.id)
        self.huey.execute(parked)

        # The child was visibly retried into the schedule, not executed.
        retries = [e for e in self.huey.storage.events()
                   if e['kind'] == 'gate_retry']
        self.assertEqual(len(retries), 1)
        self.assertEqual(self.huey.storage.schedule_size(), 1)
        self.assertIsNone(self.huey.dequeue())

        # Once the parent reaches a terminal state, the scheduled child runs.
        self.huey.execute(t1)
        time.sleep(self.huey.gate_retry_delay * 1.5)
        due = self.huey.read_schedule(self.huey._get_timestamp())
        self.assertEqual(len(due), 1)
        self.huey.enqueue(due[0])
        requeued = drain_next(self.huey)
        self.huey.execute(requeued)
        self.assertTrue(self.huey.storage.is_confirmed(child.id))

    def test_gate_exhaustion_is_a_visible_terminal_failure(self):
        @self.huey.task()
        def stage1(x):
            return x

        @self.huey.task()
        def stage2(x):
            return x

        self.huey.gate_max_wait = 0.0
        pipeline = stage1.s(1).then(stage2)
        self.huey.enqueue(pipeline)
        t1 = drain_next(self.huey)
        child = t1.on_complete
        # The parent never reaches a terminal; release only its queue claim so
        # it does not pollute the in-flight count we assert on.
        self.huey.storage.release_claim(self.huey.serialize_task(t1))
        self.huey.enqueue(child)
        parked = drain_next(self.huey)
        from huey.exceptions import ConfigurationError
        with self.assertRaises(ConfigurationError):
            self.huey.execute(parked)
        exhausted = [e for e in self.huey.storage.events()
                     if e['kind'] == 'gate_exhausted']
        self.assertEqual(len(exhausted), 1)
        # The child's claim is released so the task is not permanently stuck.
        self.assertEqual(self.huey.storage.status()['in_flight'], 0)

    def test_viewing_result_does_not_start_tasks(self):
        @self.huey.task()
        def stage1(x):
            return x

        result = stage1(5)
        task = self.huey.dequeue()
        self.huey.execute(task)
        before = self.huey.storage.queue_size()
        value = result.get(preserve=True)
        self.assertEqual(value, 5)
        self.assertEqual(self.huey.storage.queue_size(), before)
        # Result remains available for subsequent readers.
        self.assertEqual(result.get(preserve=True), 5)

    def test_retry_error_is_not_terminal_confirmation(self):
        calls = {'n': 0}

        @self.huey.task(retries=1, retry_delay=0)
        def flaky():
            calls['n'] += 1
            if calls['n'] == 1:
                raise ValueError('boom')
            return 'ok'

        flaky()
        task = self.huey.dequeue()
        self.huey.execute(task)
        self.assertFalse(self.huey.storage.is_confirmed(task.id))
        # Retried task is back on the queue.
        again = self.huey.dequeue()
        self.assertEqual(again.id, task.id)
        self.huey.execute(again)
        self.assertTrue(self.huey.storage.is_confirmed(task.id))

    def test_cutover_window_end_to_end(self):
        storage = self.huey.storage
        storage.begin_cutover()

        @self.huey.task()
        def stage1(x):
            return x + 100

        @self.huey.task()
        def stage2(x):
            return x - 50

        result = self.huey.enqueue(stage1.s(1).then(stage2))
        t1 = self.huey.dequeue()
        self.huey.execute(t1)
        # Authority flips before the child is picked up.
        storage.complete_cutover()
        t2 = self.huey.dequeue()
        self.huey.execute(t2)
        self.assertEqual(result.get(preserve=True)[-1], 51)
        # Every result read and terminal was recorded.
        kinds = {e['kind'] for e in storage.events()}
        self.assertIn('terminal', kinds)
        self.assertIn('enqueue', kinds)


class FailingStorage(MemoryStorage):
    """MemoryStorage whose writes/reads can be switched off to simulate a
    temporarily unreachable Redis side."""
    def __init__(self, *args, **kwargs):
        super(FailingStorage, self).__init__(*args, **kwargs)
        self.down = False

    def _check(self):
        if self.down:
            raise RuntimeError('side unreachable')

    def put_data(self, key, value, is_result=False):
        self._check()
        return super(FailingStorage, self).put_data(key, value, is_result)

    def peek_data(self, key):
        self._check()
        return super(FailingStorage, self).peek_data(key)

    def enqueue(self, data, priority=None):
        self._check()
        return super(FailingStorage, self).enqueue(data, priority)

    def dequeue(self):
        self._check()
        return super(FailingStorage, self).dequeue()


class DualStorageResilienceTests(unittest.TestCase):
    def setUp(self):
        self.old = FailingStorage('old')
        self.new = FailingStorage('new')
        self.s = DualStorage(self.old, self.new, name='cutover',
                             poll_interval=0.01)
        self.s.begin_cutover()

    def test_read_survives_active_side_outage(self):
        self.old.put_data('k', b'v')
        # Authority flips to new, then the new side briefly goes unreachable.
        self.s.complete_cutover()
        self.new.down = True
        with self.assertRaises(RuntimeError):
            self.s.peek_data('k')
        # The failure is visible, and recovery restores fallback reads.
        self.assertTrue(any(e['kind'] == 'side_error'
                            for e in self.s.events()))
        self.new.down = False
        self.assertEqual(self.s.peek_data('k'), b'v')

    def test_enqueue_failure_is_visible_not_silent(self):
        self.new.down = True
        with self.assertRaises(RuntimeError):
            self.s.enqueue(b'x')
        events = [e for e in self.s.events() if e['kind'] == 'side_error']
        self.assertTrue(events)


class CutoverObservabilityTests(BaseTestCase):
    def get_huey(self):
        return CutoverHuey(
            old_storage=MemoryStorage('old'),
            new_storage=MemoryStorage('new'),
            utc=False, gate_retry_delay=0.01)

    def test_status_reports_both_sides_and_in_flight(self):
        @self.huey.task()
        def echo(x):
            return x

        echo(1)
        task = self.huey.dequeue()
        status = self.huey.storage.status()
        self.assertEqual(status['state'], ACTIVE)
        self.assertIn(OLD, status['queue_size'])
        self.assertIn(NEW, status['queue_size'])
        self.assertEqual(status['in_flight'], 1)
        self.huey.execute(task)
        self.assertEqual(self.huey.storage.status()['in_flight'], 0)

    def test_reads_and_terminals_are_recorded(self):
        @self.huey.task()
        def echo(x):
            return x

        result = echo(7)
        task = self.huey.dequeue()
        self.huey.execute(task)
        result.get(preserve=True)
        kinds = [e['kind'] for e in self.huey.storage.events()]
        self.assertIn('terminal', kinds)
        self.assertIn('read', kinds)


class CutoverPerformanceTests(BaseTestCase):
    def get_huey(self):
        return CutoverHuey(
            old_storage=MemoryStorage('old'),
            new_storage=MemoryStorage('new'),
            utc=False, gate_retry_delay=0.01)

    def test_steady_state_zero_failures_and_read_latency(self):
        @self.huey.task()
        def echo(x):
            return x

        storage = self.huey.storage
        storage.begin_cutover()
        latencies = []
        failures = 0
        for i in range(400):
            result = echo(i)
            task = self.huey.dequeue()
            try:
                self.huey.execute(task)
                start = time.perf_counter()
                value = result.get(preserve=True)
                latencies.append((time.perf_counter() - start) * 1000.0)
                assert value == i
            except Exception:
                failures += 1
        self.assertEqual(failures, 0)
        latencies.sort()
        p99 = latencies[int(len(latencies) * 0.99) - 1]
        # In-memory backends are sub-millisecond; real Redis stays well under
        # the 80ms budget since steady-state reads hit the active side once.
        self.assertLess(p99, 80.0)

    def test_backlog_drains_within_budget(self):
        @self.huey.task()
        def echo(x):
            return x

        storage = self.huey.storage
        storage.begin_cutover()
        backlog = 500
        for i in range(backlog):
            echo(i)
        start = time.monotonic()
        processed = 0
        idle_polls = 0
        while processed < backlog:
            task = self.huey.dequeue()
            if task is None:
                idle_polls += 1
                if idle_polls > 10:
                    break
                time.sleep(0.005)
                continue
            idle_polls = 0
            self.huey.execute(task)
            processed += 1
        elapsed = time.monotonic() - start
        self.assertEqual(processed, backlog)
        self.assertEqual(storage.queue_size(), 0)
        # Dual-side de-dup and round-robin keep drain time inside the 2s SLO.
        self.assertLess(elapsed, 2.0)


class CutoverConcurrencyTests(BaseTestCase):
    def get_huey(self):
        return CutoverHuey(
            old_storage=MemoryStorage('old'),
            new_storage=MemoryStorage('new'),
            utc=False, gate_retry_delay=0.01)

    def test_each_task_executed_exactly_once_under_workers(self):
        # Each worker gets its own facade (separate local claims and locks),
        # exactly like independent worker processes, while sharing the same two
        # backends. This exercises cross-process de-dup, not just in-process
        # locking.
        old, new = MemoryStorage('old'), MemoryStorage('new')
        primary = DualStorage(old, new, name='cutover', poll_interval=0.01)
        primary.begin_cutover()
        total = 200
        for i in range(total):
            primary.enqueue(b'task-%d' % i)

        executed = []
        lock = threading.Lock()

        def worker():
            facade = DualStorage(old, new, name='cutover', poll_interval=0.01)
            facade._state = DUAL_WRITE
            for _ in range(total):
                data = facade.dequeue()
                if data is not None:
                    with lock:
                        executed.append(data)
                    facade.release_claim(data)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        expected = sorted(b'task-%d' % i for i in range(total))
        self.assertEqual(sorted(executed), expected)
        self.assertEqual(len(executed), total)
        self.assertEqual(primary.queue_size(), 0)
        self.assertEqual(primary.status()['in_flight'], 0)


    def test_terminal_twin_is_never_executed_twice(self):
        storage = self.huey.storage
        storage.begin_cutover()

        @self.huey.task()
        def work(x):
            return x

        result = work(1)
        task = drain_next(self.huey)
        self.huey.execute(task)
        self.assertTrue(storage.is_confirmed(task.id))
        # Simulate a stale twin copy surviving on the other queue.
        storage.enqueue(self.huey.serialize_task(task))
        again = drain_next(self.huey)
        self.assertIsNone(again)
        self.assertTrue(any(e['kind'] == 'dequeue_terminal'
                            for e in storage.events()))
        # The confirmed result is still readable exactly once in value terms.
        self.assertEqual(result.get(preserve=True), 1)


if __name__ == '__main__':
    unittest.main()
