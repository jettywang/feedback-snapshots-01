"""Scheduling behaviour while blocking work shares the loop with probes.

A single uvloop process runs synchronous, CPU-bound decoding in an executor
together with asynchronous timer/network probes.  These tests pin down the
properties that keep probes healthy and prevent a finished workload from
leaving the event loop spinning:

* a bounded batch of decode jobs completes and every result is observable;
* cancelling queued/in-flight jobs settles every waiter (result or
  ``CancelledError``) without leaving work that keeps waking the loop;
* heartbeat timer latency stays well under the budget under load;
* once the load is over, the loop goes back to sleeping (negligible CPU,
  i.e. no persistent zero-timeout wakeups).
"""

import asyncio
import concurrent.futures
import resource
import time

from uvloop import _testbase as tb


# Keep the worker pool small and bounded: decoding concurrency must not
# oversubscribe the GIL, otherwise no event loop can service timers on time.
WORKERS = 8
BATCH = 64

# A few hundred microseconds of pure-Python CPU work per decode call.
DECODE_ITERS = 20000

HEARTBEAT_INTERVAL = 0.05
HEARTBEAT_BUDGET = 0.08
IDLE_WINDOW = 3.0

# A sleeping loop burns essentially no CPU; allow a generous margin for the
# single sleep timer and housekeeping instead of asserting an exact zero.
IDLE_CPU_RATIO = 0.02


def decode(n):
    x = 0
    for _ in range(DECODE_ITERS):
        x = (x * 1103515245 + 12345 + n) & 0x7fffffff
    return x * 2


class TestSchedulingUnderLoad(tb.UVTestCase):

    def setUp(self):
        super().setUp()
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=WORKERS, thread_name_prefix='decode-test')
        self._sem = asyncio.Semaphore(WORKERS)

    def tearDown(self):
        self._executor.shutdown(wait=True)
        super().tearDown()

    async def _decode_job(self, n):
        loop = self.loop
        async with self._sem:
            return await loop.run_in_executor(self._executor, decode, n)

    def _process_cpu_time(self):
        usage = resource.getrusage(resource.RUSAGE_SELF)
        return usage.ru_utime + usage.ru_stime

    def test_completed_batch_returns_results(self):
        async def run():
            results = await asyncio.gather(
                *(self._decode_job(i) for i in range(BATCH)))
            return results

        results = self.loop.run_until_complete(run())
        self.assertEqual(results, [decode(i) for i in range(BATCH)])

    def test_cancelled_batch_settles_every_waiter(self):
        async def run():
            tasks = [
                asyncio.ensure_future(self._decode_job(i))
                for i in range(BATCH)
            ]
            # Let some jobs enter the pool, then cancel the whole batch.
            await asyncio.sleep(0.005)
            for task in tasks:
                task.cancel()
            outcomes = await asyncio.gather(*tasks, return_exceptions=True)
            return outcomes

        outcomes = self.loop.run_until_complete(run())
        self.assertEqual(len(outcomes), BATCH)
        for outcome in outcomes:
            self.assertIsInstance(
                outcome, (asyncio.CancelledError, int))

    def test_heartbeat_latency_under_decode_load(self):
        async def run():
            load = asyncio.gather(
                *(self._decode_job(i) for i in range(BATCH)))

            jitter = []
            loop = self.loop
            deadline = loop.time()
            end = deadline + 2.0
            while deadline < end:
                deadline += HEARTBEAT_INTERVAL
                await asyncio.sleep(max(0.0, deadline - loop.time()))
                jitter.append(loop.time() - deadline)

            await load
            return jitter

        jitter = self.loop.run_until_complete(run())
        ordered = sorted(jitter)
        p99 = ordered[int(0.99 * len(ordered))]
        self.assertLess(p99, HEARTBEAT_BUDGET)
        self.assertLess(ordered[-1], HEARTBEAT_BUDGET)

    def test_idle_loop_sleeps_after_load(self):
        async def run():
            # Normal completion followed by a cancelled batch, mirroring the
            # decode + probe workload winding down.
            await asyncio.gather(
                *(self._decode_job(i) for i in range(BATCH)))

            tasks = [
                asyncio.ensure_future(self._decode_job(i))
                for i in range(BATCH)
            ]
            await asyncio.sleep(0.005)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

            # Give pending callbacks/handles a chance to settle.
            await asyncio.sleep(0.2)

            cpu_before = self._process_cpu_time()
            wall_before = time.monotonic()
            await asyncio.sleep(IDLE_WINDOW)
            wall = time.monotonic() - wall_before
            cpu_burn = self._process_cpu_time() - cpu_before

            return wall, cpu_burn

        wall, cpu_burn = self.loop.run_until_complete(run())
        # A loop kept awake by stale ready callbacks would spin at a ratio
        # close to 1.0; a healthy loop blocks in its poller and stays near 0.
        self.assertLess(cpu_burn / wall, IDLE_CPU_RATIO)
