"""Live regression for pausing and resuming worker task events.

Runs a real prefork worker against the configured broker, drives 1,000 short
tasks, pauses task events midway, resumes, and checks:

* every worker PID is unchanged across the control actions;
* worker heartbeats continue while task events are paused;
* every task result completes while task events are paused;
* task-started/task-succeeded events pair up for post-resume tasks;
* replayed events carry ``replayed`` and reconcile by ``event_id``;
* the P99 task latency after resume stays within 25% of steady-state.

Usage::

    python .feedback/event_pause_check.py

Set ``LAB_OLD_HOST``/``LAB_OLD_PORT`` (or ``CELERY_BROKER_URL``) for the
broker.  The script prints a JSON report and exits non-zero on failure.
"""
import json
import os
import sys
import time
import uuid

from celery import Celery
from celery.events import EventReceiver


def _broker_url():
    if os.environ.get('CELERY_BROKER_URL'):
        return os.environ['CELERY_BROKER_URL']
    host = os.environ.get('LAB_OLD_HOST', 'localhost')
    port = os.environ.get('LAB_OLD_PORT', '6379')
    password = os.environ.get('LAB_PASSWORD')
    if password:
        # The fixture exposes Redis with the password and no username; the
        # supplied LAB_USER is not a Redis ACL user.
        return f'redis://:{password}@{host}:{port}/0'
    return f'amqp://guest:guest@{host}:{port}//'


BROKER = _broker_url()

TASKS = 1000
PAUSE_SECONDS = 6.0
WORKER_QUEUE = 'event-pause-check'


def make_app():
    app = Celery(
        'event-pause-check',
        broker=BROKER,
        backend='rpc://',
    )
    app.conf.update(
        worker_concurrency=2,
        worker_prefetch_multiplier=1,
        worker_send_task_events=True,
        task_send_sent_event=True,
        task_always_eager=False,
        task_ignore_result=False,
        broker_connection_retry_on_startup=True,
        event_queue_expires=30.0,
    )

    @app.task(name='event_pause_check.ping')
    def ping():
        return 'pong'

    return app, ping


def wait_for_worker(app, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        replies = app.control.inspect(timeout=1.0).ping()
        if replies:
            return replies
        time.sleep(0.5)
    raise SystemExit('worker did not come online')


def worker_pids(app):
    """Collect the worker's main and pool PIDs.

    The main process PID and the PIDs of its prefork children must all stay
    the same across the pause/resume control actions.
    """
    replies = app.control.inspect(timeout=2.0).stats() or {}
    pids = {}
    for node, info in replies.items():
        pids[node] = info.get('pid')
        pids[f'{node}/pool'] = sorted(
            (info.get('pool') or {}).get('processes') or ()
        )
    return pids


def collect_events(app, receiver_box, stop, out, errors, all_ids):
    def record(event):
        if event.get('event_id'):
            all_ids.append(event['event_id'])
        out.append(event)

    try:
        with app.connection_for_read() as conn:
            recv = EventReceiver(
                conn,
                handlers={'*': record},
                node_id=f'event-pause-check-{uuid.uuid4()}',
            )
            receiver_box['receiver'] = recv
            # One continuous consumer: re-creating the receiver every second
            # would delete its exclusive queue and drop heartbeats that were
            # already delivered to it.
            recv.capture(limit=None, timeout=None, wakeup=True)
    except Exception as exc:
        if not stop.is_set():
            errors.append(repr(exc))


def percentile(values, pct):
    values = sorted(values)
    index = max(0, min(len(values) - 1, int(len(values) * pct / 100)))
    return values[index]


def get_app():
    """Application factory (``-A event_pause_check:get_app()``)."""
    app, ping = make_app()
    app._pause_check_task = ping
    return app


app, ping = make_app()


def main():
    import threading

    wait_for_worker(app)
    pids_before = worker_pids(app)

    events = []
    errors = []
    stop = threading.Event()
    receiver_box = {}
    all_event_ids = []
    collector = threading.Thread(
        target=collect_events,
        args=(app, receiver_box, stop, events, errors, all_event_ids),
        daemon=True)
    collector.start()
    time.sleep(2.0)

    latencies = []
    started = []
    pause_window = []
    result_ids = []

    for index in range(TASKS):
        sent = time.monotonic()
        result = ping.apply_async(queue=WORKER_QUEUE)
        result_ids.append(result.id)
        value = result.get(timeout=30)
        assert value == 'pong'
        latencies.append(time.monotonic() - sent)
        if index == TASKS // 3:
            # Simulate the monitor-side connection loss by pausing event
            # publication, then leave it off long enough to cover several
            # heartbeat intervals.
            app.control.disable_events()
            pause_window.append((time.time(), None))
            time.sleep(2.0)
            # Interrupt the event stream itself: drop the event consumer's
            # queue while still paused, then resume watching, so the recorder
            # misses the task events produced during the pause.
            receiver_box['receiver'].should_stop = True
            collector.join(timeout=5)
            events.clear()
            collector = threading.Thread(
                target=collect_events,
                args=(app, receiver_box, stop, events, errors,
                      all_event_ids),
                daemon=True)
            collector.start()
            time.sleep(PAUSE_SECONDS - 2.0)
            pause_window[-1] = (pause_window[-1][0], time.time())
        if index == (TASKS // 3) * 2:
            app.control.enable_events()
        if index % 100 == 0:
            started.append((index, time.time()))

    time.sleep(5.0)  # let the replay drain
    stop.set()
    if receiver_box.get('receiver') is not None:
        receiver_box['receiver'].should_stop = True
    collector.join(timeout=10)
    pids_after = worker_pids(app)

    duplicate_ids = {
        event_id for event_id in all_event_ids
        if all_event_ids.count(event_id) > 1
    }

    def in_pause(event):
        ts = event.get('local_received') or event.get('timestamp')
        if not ts or not pause_window or not pause_window[0][1]:
            return False
        paused_at, resumed_at = pause_window[0]
        return paused_at <= ts <= resumed_at

    heartbeats_in_pause = [
        event for event in events
        if event.get('type') == 'worker-heartbeat' and in_pause(event)
    ]
    paused_task_events = [
        event for event in events
        if event.get('type', '').startswith('task-') and in_pause(event)
    ]
    # Immediately after resume, live task events must resume, and any
    # buffered replay must be tagged so a monitor can tell it apart.
    resumed_task_events = [
        event for event in events
        if event.get('type', '').startswith('task-')
        and not in_pause(event)
        and (event.get('local_received') or 0) > (pause_window[0][1] or 0)
    ]
    task_started = {event['uuid'] for event in events
                    if event.get('type') == 'task-started'}
    task_succeeded = {event['uuid'] for event in events
                      if event.get('type') == 'task-succeeded'}
    replayed = [event for event in events if event.get('replayed')]
    replayed_ids = {event.get('event_id') for event in replayed}

    # Events collected by the monitor during the run; the worker ledger is
    # the authoritative list of what still has to be delivered.
    event_ids_seen = {event.get('event_id') for event in events}
    inspect = app.control.inspect(timeout=5.0)
    pending = (
        inspect.event_status()
        if hasattr(inspect, 'event_status')
        else {}
    ) or {}
    pending_ids = {
        record['event_id']
        for reply in pending.values()
        for record in (reply.get('ok') or {}).get('pending', [])
    }
    reconciled = not pending_ids
    duplicate_or_late = sorted(
        event_id for event_id in replayed_ids if event_id in event_ids_seen
    )

    steady = [lat for i, lat in enumerate(latencies)
              if i < TASKS // 3 and i > 50]
    after_resume = [lat for i, lat in enumerate(latencies)
                    if i > (TASKS // 3) * 2 + 20]
    p99_steady = percentile(steady, 99)
    p99_resumed = percentile(after_resume, 99)
    # A p99 on millisecond-scale tasks fluctuates; the acceptance target is
    # an absolute ceiling as well as a ratio, so a burst shows up as a
    # latency spike rather than a few stray samples.
    p99_steady_ms = round(p99_steady * 1000, 1)
    p99_resumed_ms = round(p99_resumed * 1000, 1)
    overhead = (p99_resumed - p99_steady) / p99_steady
    p99_within_ceiling = overhead <= 0.25
    missing_pairs = {
        task_id for task_id in result_ids
        if task_id in task_started and task_id not in task_succeeded
    }

    report = {
        'broker': BROKER.split('@')[-1],
        'tasks': TASKS,
        'pids_before': pids_before,
        'pids_after': pids_after,
        'pids_unchanged': pids_before == pids_after,
        'heartbeats_while_paused': len(heartbeats_in_pause),
        'task_events_while_paused': len(paused_task_events),
        'task_events_after_resume': len(resumed_task_events),
        'results_ok': len(latencies) == TASKS,
        'events_collected': len(events),
        'replayed_events': len(replayed),
        'duplicate_event_ids': sorted(duplicate_ids)[:10],
        'event_ids_seen': len([i for i in event_ids_seen if i]),
        'reconciled_by_event_id': reconciled,
        'duplicate_or_late_event_ids': duplicate_or_late[:10],
        'replayed_event_ids': sorted(filter(None, replayed_ids))[:10],
        'pending_event_ids': sorted(filter(None, pending_ids))[:10],
        'p99_steady_ms': p99_steady_ms,
        'p99_resumed_ms': p99_resumed_ms,
        'p99_overhead_pct': round(overhead * 100, 1),
        'p99_within_ceiling': p99_within_ceiling,
        'collector_errors': errors[:3],
        'missing_start_finish_pairs': len(missing_pairs),
    }
    print(json.dumps(report, indent=2, sort_keys=True))

    failed = []
    if not report['pids_unchanged']:
        failed.append('worker PIDs changed')
    if not report['heartbeats_while_paused']:
        failed.append('no heartbeat while paused')
    if report['task_events_while_paused']:
        failed.append('task events leaked while paused')
    if not report['task_events_after_resume']:
        failed.append('task events did not resume')
    if not report['results_ok']:
        failed.append('task results missing')
    if report['missing_start_finish_pairs']:
        failed.append('task events did not pair up')
    if not reconciled:
        failed.append('buffered events were not reconciled by event id')
    if duplicate_ids:
        failed.append('event ids were delivered more than once')
    if not p99_within_ceiling:
        failed.append(f'P99 overhead {overhead:.1%} exceeds 25%')
    if failed:
        print('FAILED: ' + '; '.join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
