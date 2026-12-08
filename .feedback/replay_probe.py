"""Drive a dispatcher through an outage, pause, and paced replay."""
import json
import os
import threading
import time

from celery import Celery
from celery.events import EventReceiver
from celery.events.dispatcher import EventDispatcher
from celery.utils.timer2 import Timer

BROKER = os.environ['CELERY_BROKER_URL']
app = Celery('replay-probe', broker=BROKER)


class FlakyProducer:
    """Delegate to a real producer, but simulate an outage on demand."""

    def __init__(self, real):
        self.real = real
        self.fail = True

    def publish(self, event, **kwargs):
        if self.fail:
            raise OSError('broker down')
        return self.real.publish(event, **kwargs)


def main():
    timer = Timer()
    dispatcher = EventDispatcher(
        app.connection_for_write(), app=app,
        replay_batch_size=24, replay_interval=0.1, timer=timer,
    )
    dispatcher.enabled = True
    producer = dispatcher.producer = FlakyProducer(dispatcher.producer)

    for i in range(400):
        dispatcher.send('task-succeeded', uuid=f'task-{i}', runtime=0.01)
    commit_ids = sorted(dispatcher._pending_replay)

    dispatcher.pause()

    events = []
    receiver_box = {}

    def collect():
        # A single long-lived consumer: capture(timeout=...) would cancel
        # the queue between slices and lose replayed batches published in
        # the gap.
        with app.connection_for_read() as conn:
            recv = EventReceiver(conn, handlers={'*': events.append},
                                 node_id='replay-probe')
            receiver_box['receiver'] = recv
            recv.capture(limit=None, timeout=None, wakeup=True)

    # Start the monitor first so its queue exists before the backlog is
    # replayed; otherwise the first batches are published to an exchange
    # with no bound queue and are lost.
    collector = threading.Thread(target=collect, daemon=True)
    collector.start()
    for _ in range(40):
        if receiver_box.get('receiver') is not None:
            break
        time.sleep(0.05)
    time.sleep(1.0)

    start = time.monotonic()
    producer.fail = False
    dispatcher.resume()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if (not dispatcher._pending_replay
                and not dispatcher._outbound_buffer
                and not dispatcher._replay_scheduled):
            break
        time.sleep(0.05)
    time.sleep(1.0)  # let the broker deliver the last frames
    if receiver_box.get('receiver') is not None:
        receiver_box['receiver'].should_stop = True
    collector.join(timeout=3)
    elapsed = time.monotonic() - start

    pending = list(dispatcher._pending_replay)
    seen = [e for e in events if e.get('event_id') in set(commit_ids)]
    ids = {e['event_id'] for e in seen}
    reconciled = set(commit_ids) == ids
    replayed = sum(1 for e in seen if e.get('replayed'))
    duplicates = len(seen) - len(ids)
    report = {
        'committed': len(commit_ids),
        'delivered': len(ids),
        'pending_after': len(pending),
        'replayed_tagged': replayed,
        'duplicates': duplicates,
        'elapsed_seconds': round(elapsed, 2),
        'batches_paced': elapsed > 1.0,
        'reconciled': reconciled,
    }
    print(json.dumps(report, indent=2))
    dispatcher.close()
    timer.stop()
    assert not pending and reconciled
    assert replayed == len(commit_ids)
    assert duplicates == 0
    assert elapsed > 1.0


if __name__ == '__main__':
    main()
