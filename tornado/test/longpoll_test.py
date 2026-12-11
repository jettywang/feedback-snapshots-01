# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

import asyncio

from tornado import gen, longpoll
from tornado.test.util import AsyncTestCase
from tornado.testing import gen_test


class ResultBusTakeTest(AsyncTestCase):
    def test_invalid_max_size(self):
        with self.assertRaises(ValueError):
            longpoll.ResultBus(max_size=0)

    @gen_test
    async def test_take_returns_only_newer_results(self):
        bus = longpoll.ResultBus[str]()
        first = bus.publish("a")
        second = bus.publish("b")
        bus.publish("c")

        cursor, results = bus.take(second)
        self.assertEqual(3, cursor)
        self.assertEqual(["c"], results)

        cursor, results = bus.take(0)
        self.assertEqual(3, cursor)
        self.assertEqual(["a", "b", "c"], results)

        # Nothing new: cursor is unchanged and the list is empty.
        cursor, results = bus.take(3)
        self.assertEqual(3, cursor)
        self.assertEqual([], results)
        self.assertEqual(first, 1)

    @gen_test
    async def test_buffer_trimmed_to_max_size(self):
        bus = longpoll.ResultBus[int](max_size=2)
        bus.publish(1)
        bus.publish(2)
        bus.publish(3)
        self.assertEqual(2, bus.qsize())
        cursor, results = bus.take(0)
        # The oldest result was trimmed; the waiter skips straight to it.
        self.assertEqual(3, cursor)
        self.assertEqual([2, 3], results)


class ResultBusWaitTest(AsyncTestCase):
    @gen_test
    async def test_wait_wakes_once_on_publish(self):
        bus = longpoll.ResultBus[str]()
        wakes = []

        async def waiter():
            wakes.append(await bus.wait(0))

        task = asyncio.ensure_future(waiter())
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        bus.publish("first")
        await asyncio.sleep(0)
        self.assertEqual([1], wakes)
        self.assertEqual(0, len(bus._waiters))

        # A later publish does not deliver anything to the served waiter.
        bus.publish("second")
        await asyncio.sleep(0)
        self.assertEqual([1], wakes)
        await task

    @gen_test
    async def test_wait_resolves_to_freshest_cursor(self):
        bus = longpoll.ResultBus[str]()

        async def waiter():
            return await bus.wait(0)

        task = asyncio.ensure_future(waiter())
        await asyncio.sleep(0)
        bus.publish_many(["x", "y", "z"])
        cursor = await task
        self.assertEqual(3, cursor)

    @gen_test
    async def test_wait_already_available_is_async(self):
        bus = longpoll.ResultBus[str]()
        bus.publish("ready")
        # Already-buffered results resolve on a later loop iteration,
        # never synchronously inside wait().
        future = bus.wait(0)
        self.assertFalse(future.done())
        self.assertEqual(1, await future)

    @gen_test
    async def test_cancelled_waiter_is_not_revived(self):
        bus = longpoll.ResultBus[str]()

        async def waiter():
            await bus.wait(0)
            return "revived"

        task = asyncio.ensure_future(waiter())
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0)
        self.assertEqual(0, len(bus._waiters))

        bus.publish("too late")
        await asyncio.sleep(0)
        self.assertTrue(task.cancelled())
        self.assertEqual(0, len(bus._waiters))

    @gen_test
    async def test_cancel_one_of_several_waiters(self):
        bus = longpoll.ResultBus[str]()
        keep = bus.wait(0)
        drop = bus.wait(0)
        self.assertEqual(2, len(bus._waiters))

        drop.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await drop
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        assigned = bus.publish("one")
        cursor = await keep
        self.assertEqual(assigned, cursor)
        self.assertEqual(0, len(bus._waiters))


class ResultBusPollTest(AsyncTestCase):
    @gen_test
    async def test_immediate_results_do_not_block(self):
        bus = longpoll.ResultBus[str]()
        bus.publish("a")
        bus.publish("b")
        future = bus.poll(0)
        self.assertFalse(future.done())  # always deferred by one iteration
        cursor, results = await future
        self.assertEqual(2, cursor)
        self.assertEqual(["a", "b"], results)

    @gen_test
    async def test_poll_parks_then_returns_everything_new(self):
        bus = longpoll.ResultBus[str]()
        future = bus.poll(0)
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        bus.publish_many(["x", "y"])
        cursor, results = await future
        self.assertEqual(2, cursor)
        self.assertEqual(["x", "y"], results)
        self.assertEqual(0, len(bus._waiters))

    @gen_test
    async def test_poll_respects_per_client_cursor(self):
        bus = longpoll.ResultBus[str]()
        first = bus.publish("a")
        bus.publish("b")

        behind = asyncio.ensure_future(bus.poll(first))
        fresh = asyncio.ensure_future(bus.poll(0))
        results = await asyncio.gather(behind, fresh)

        cursor_behind, list_behind = results[0]
        cursor_fresh, list_fresh = results[1]
        self.assertEqual(["b"], list_behind)
        self.assertEqual(2, cursor_behind)
        self.assertEqual(["a", "b"], list_fresh)
        self.assertEqual(2, cursor_fresh)

    @gen_test
    async def test_poll_parks_when_caught_up_then_wakes(self):
        bus = longpoll.ResultBus[str]()
        bus.publish("only")
        # Cursor is already caught up, so poll parks until something new.
        future = bus.poll(1)
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))
        self.assertFalse(future.done())

        bus.publish("next")
        cursor, results = await future
        self.assertEqual(2, cursor)
        self.assertEqual(["next"], results)

    @gen_test
    async def test_cancelled_poll_is_removed_and_not_revived(self):
        bus = longpoll.ResultBus[str]()
        future = bus.poll(0)
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        future.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await future
        # Cancellation propagates outer -> inner across two scheduled
        # done-callback iterations before the waiter is detached.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(0, len(bus._waiters))

        bus.publish("late")
        await asyncio.sleep(0)
        self.assertTrue(future.cancelled())
        self.assertEqual(0, len(bus._waiters))

    @gen_test
    async def test_no_timers_while_idle(self):
        bus = longpoll.ResultBus[str]()
        loop = asyncio.get_event_loop()

        def scheduled_count():
            return (
                sum(1 for handle in loop._scheduled if not handle.cancelled())
                if hasattr(loop, "_scheduled")
                else 0
            )

        before = scheduled_count()

        async def waiter():
            await bus.poll(0)

        task = asyncio.ensure_future(waiter())
        await asyncio.sleep(0)
        # Registering a waiter must not schedule any timeout or polling.
        self.assertEqual(before, scheduled_count())
        self.assertEqual(1, len(bus._waiters))

        # Let real wall-clock time pass with no traffic: a polling design
        # would have queued repeated wake-ups, but an event-driven bus does
        # not schedule anything.
        await gen.sleep(0.05)
        self.assertEqual(before, scheduled_count())
        self.assertEqual(1, len(bus._waiters))

        bus.publish("go")
        await task
        self.assertEqual(0, len(bus._waiters))
        self.assertEqual(before, scheduled_count())

    @gen_test
    async def test_load_drains_without_leaving_waiters(self):
        bus = longpoll.ResultBus[int]()
        received = []

        async def client():
            cursor = 0
            while len(received) < 50:
                cursor, results = await bus.poll(cursor)
                received.extend(results)

        task = asyncio.ensure_future(client())
        # Let the client park before any result exists.
        await asyncio.sleep(0)
        self.assertEqual(1, len(bus._waiters))

        for i in range(1, 51):
            bus.publish(i)
            # Let the client wake, drain, and re-park (or finish).
            await asyncio.sleep(0)
            await asyncio.sleep(0)

        await gen.with_timeout(asyncio.get_event_loop().time() + 5, task)
        self.assertEqual(list(range(1, 51)), received)
        self.assertEqual(0, len(bus._waiters))
