"""
End-to-end cutover validation against two real Redis instances.

It can run in the batch lab (the LAB_* environment is picked up automatically)
or against any two Redis servers::

    python .feedback/cutover_integration.py \
        --old redis://127.0.0.1:6391 --new redis://127.0.0.1:6392

It verifies:
  * a two-stage pipeline whose second stage only starts on a confirmed parent,
  * a result read on either side during the cutover never steals the terminal,
  * the authority flip with fallback + back-fill on the new side,
  * zero failures and P99 read latency under 80 ms,
  * a 1000-message backlog draining within 2 s.
"""
import argparse
import os
import time

from huey.storage import RedisStorage
from huey.contrib.cutover import DualStorage, CutoverHuey


def url_from_env(prefix_host, prefix_port):
    host = os.environ.get(prefix_host)
    port = os.environ.get(prefix_port)
    if host and port:
        return 'redis://%s:%s' % (host, port)
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--old', default=url_from_env('LAB_OLD_HOST',
                                                       'LAB_OLD_PORT'))
    parser.add_argument('--new', default=url_from_env('LAB_NEW_HOST',
                                                       'LAB_NEW_PORT'))
    parser.add_argument('--backlog', type=int, default=1000)
    args = parser.parse_args()
    if not args.old or not args.new:
        raise SystemExit('provide --old/--new URLs or set LAB_* environment')

    old = RedisStorage('cutover', url=args.old, blocking=False)
    new = RedisStorage('cutover', url=args.new, blocking=False)
    old.flush_all()
    new.flush_all()

    storage = DualStorage(old, new, name='cutover', poll_interval=0.05)
    huey = CutoverHuey(storage=storage, utc=False, gate_retry_delay=0.05)
    assert storage.state == 'active'

    @huey.task()
    def stage1(x):
        return x + 1

    @huey.task()
    def stage2(x):
        return x * 10

    # 1. Pipeline across a mid-flight cutover.
    storage.begin_cutover()
    result = huey.enqueue(stage1.s(1).then(stage2))
    t1 = huey.dequeue()
    huey.execute(t1)
    assert storage.is_confirmed(t1.id), 'parent terminal not confirmed'

    # A UI-style preserve read must not remove the terminal result.
    viewed = result.get(preserve=True)[0]
    assert viewed == 2
    assert storage.pop_data(t1.id) is not None or storage.peek_data(t1.id)

    storage.complete_cutover()
    t2 = huey.dequeue()
    huey.execute(t2)
    assert result.get(preserve=True)[-1] == 20
    print('pipeline across cutover: OK')

    # 2. Fallback + back-fill when a value only exists on the old side.
    old.put_data('stranded', b'kept')
    new.flush_results()
    assert storage.peek_data('stranded') == b'kept'
    assert new.peek_data('stranded') == b'kept'
    print('fallback read back-filled new side: OK')

    # 3. Steady-state latency and zero failures.
    latencies, failures = [], 0
    for i in range(400):
        r = stage1(i)
        task = huey.dequeue()
        try:
            huey.execute(task)
            start = time.perf_counter()
            assert r.get(preserve=True) == i + 1
            latencies.append((time.perf_counter() - start) * 1000.0)
        except Exception:
            failures += 1
    latencies.sort()
    p99 = latencies[int(len(latencies) * 0.99) - 1]
    assert failures == 0, failures
    assert p99 < 80.0, p99
    print('steady state: 0 failures, read P99 %.2f ms' % p99)

    # 4. Backlog recovery.
    for i in range(args.backlog):
        stage1(i)
    start = time.monotonic()
    processed = 0
    idle = 0
    while processed < args.backlog:
        task = huey.dequeue()
        if task is None:
            idle += 1
            if idle > 50:
                break
            time.sleep(0.01)
            continue
        idle = 0
        huey.execute(task)
        processed += 1
    elapsed = time.monotonic() - start
    assert processed == args.backlog
    assert storage.queue_size() == 0
    assert elapsed < 2.0, elapsed
    print('backlog %d drained in %.3f s' % (args.backlog, elapsed))

    storage.mark_drained()
    print('ALL CHECKS PASSED; final status:', storage.status())


if __name__ == '__main__':
    main()
