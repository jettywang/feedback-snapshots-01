"""Regression tests for canceled timer lifecycle.

The incident behind these tests: a slow downstream makes a relay arm many
short timeouts; shrinking one route's wait bursts timer creation and
cancellation.  The shared hub must (1) let canceled records stop owning the
next wake deadline, (2) compact the heap without detaching the traversal of a
timer currently firing, and (3) tie ``eventlet.Timeout`` timers to the
greenthread that owns the wait so an abandoned wait never wakes later.
"""
import eventlet
from eventlet import hubs
from eventlet.hubs import timer as timer_module

import tests


class TestCanceledDeadline(tests.LimitedTestCase):
    TEST_TIMEOUT = 5

    def test_sleep_until_ignores_canceled_minimum(self):
        # Use a detached hub so leftovers from other tests cannot become the
        # earliest live deadline in the shared process hub.
        from eventlet.hubs import hub as hub_module
        local_hub = hub_module.BaseHub()
        dead = local_hub.schedule_call_global(0.05, lambda: None)
        local_hub.prepare_timers()
        dead_when = next(when for when, item in local_hub.timers if item is dead)
        dead.cancel()
        live = local_hub.schedule_call_global(60, lambda: None)
        local_hub.prepare_timers()
        live_when = next(when for when, item in local_hub.timers if item is live)
        try:
            wake_at = local_hub.sleep_until()
            self.assertIsNotNone(wake_at)
            # The canceled 0.05s record used to own the heap minimum and
            # make the loop wake at its obsolete deadline; only the live
            # 60s timer may set the wake deadline now.
            self.assertGreater(wake_at, dead_when)
            self.assertEqual(wake_at, live_when)
        finally:
            live.cancel()


class TestCompactionRace(tests.LimitedTestCase):
    TEST_TIMEOUT = 10

    def test_compaction_during_callback_preserves_fires(self):
        hub = hubs.get_hub()
        fired = []
        canceled = set()
        total = 1400

        def driver():
            scheduled = []
            for index in range(total):
                timer = hub.schedule_call_global(
                    0.02 + (index % 7) * 0.001, fired.append, index)
                scheduled.append(timer)
            # Cancel half of the burst from inside a timer callback; the
            # cancellation-driven compaction runs while fire_timers is on
            # the stack of the driver timer.
            for index, timer in enumerate(scheduled):
                if index % 2 == 0:
                    timer.cancel()
                    canceled.add(index)

        driver_timer = hub.schedule_call_global(0.03, driver)
        try:
            eventlet.sleep(0.9)
            live_expected = {i for i in range(total) if i % 2 == 1}
            self.assertEqual(set(fired), live_expected)
            self.assertFalse(canceled & set(fired))
            self.assertGreaterEqual(hub.timers_canceled, 0)
            eventlet.sleep(0.3)
            hub._compact_timers()
            dead = sum(1 for _, item in hub.timers if item.called)
            self.assertEqual(dead, 0)
        finally:
            driver_timer.cancel()
            hub._compact_timers()


class TestTimeoutOwnership(tests.LimitedTestCase):
    TEST_TIMEOUT = 5

    def test_orphaned_timeout_is_neutralized_when_owner_exits(self):
        hub = hubs.get_hub()
        holder = {}

        def owner():
            timeout = eventlet.Timeout(0.2)
            holder["timer"] = timeout.timer
            eventlet.sleep(0.02)

        greenlet = eventlet.spawn(owner)
        greenlet.wait()
        eventlet.sleep(0.05)

        scheduled = holder["timer"]
        self.assertIsInstance(scheduled, timer_module.LocalTimer)
        self.assertTrue(scheduled.greenlet.dead)
        # LocalTimer.pending is False once its owning greenthread is gone.
        self.assertFalse(scheduled.pending)
        # Simulate the obsolete deadline being reached: it must not throw
        # into the dead owner (which used to surface as a hub traceback).
        scheduled()
        self.assertTrue(scheduled.called)
        eventlet.sleep(0.4)
        hub._compact_timers()

    def test_burst_of_short_timeouts_converges(self):
        hub = hubs.get_hub()
        pool = eventlet.GreenPool(300)

        def worker(index):
            try:
                if index % 3 == 0:
                    with eventlet.Timeout(0.01):
                        eventlet.sleep(0.05)
                else:
                    with eventlet.Timeout(0.05):
                        eventlet.sleep(0.001)
            except eventlet.Timeout:
                pass

        for index in range(600):
            pool.spawn(worker, index)
        pool.waitall()
        eventlet.sleep(0.5)
        hub._compact_timers()
        dead_heap = sum(1 for _, item in hub.timers if item.called)
        dead_next = sum(1 for _, item in hub.next_timers if item.called)
        self.assertEqual((dead_heap, dead_next), (0, 0))
        self.assertGreaterEqual(hub.timers_canceled, 0)
