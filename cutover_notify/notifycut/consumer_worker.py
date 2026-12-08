"""Independent notification consumer / outbox relay (throughput-tuned).

Two delivery sources converge on one idempotent SQLite ledger:

1. The broker queue (fast path): commit-bound ``on_commit`` hints are appended
   to ``queue.jsonl`` by the broker; this process tails it with a persisted
   line offset and records each notification with commit->delivery latency.
2. The outbox scan (durable safety net): every tick it queries only
   ``notify_state='pending'`` rows (bounded batch) on BOTH the old and new
   PostgreSQL aliases and delivers any committed row missing from the ledger.
   This keeps old-database commits flowing after the write authority moves to
   the new database and recovers lost hints / consumer restarts.

``event_id`` is the ledger primary key, so redelivery from either source records
exactly one notification. Source-DB ``notify_state`` updates are batched into
bulk ``UPDATE``s instead of one round trip per message so the consumer's serial
loop never falls behind a paced workload.
"""
import json
import signal
import time

from django.db import transaction

from .bootstrap import setup_django
from .ledger import NotificationLedger
from .models import EventRecord
from .paths import RunPaths

STOP = False
SCAN_INTERVAL_S = 0.25
QUEUE_POLL_S = 0.01
SCAN_BATCH = 500
MARK_CHUNK = 500
PROGRESS_EVERY = 500


def _handle_signal(signum, frame):  # noqa: ARG001
    global STOP
    STOP = True


class MarkBuffer:
    def __init__(self):
        self.pending = {"old": set(), "new": set()}

    def add(self, alias, event_id):
        if alias in self.pending:
            self.pending[alias].add(str(event_id))

    def flush(self):
        for alias, ids in list(self.pending.items()):
            if not ids:
                continue
            try:
                id_list = list(ids)
                for start in range(0, len(id_list), MARK_CHUNK):
                    chunk = id_list[start:start + MARK_CHUNK]
                    EventRecord.objects.using(alias).filter(
                        event_id__in=chunk
                    ).update(notify_state="sent")
            except Exception as exc:  # noqa: BLE001 - ledger is authority
                print(f"[consumer] batch mark-sent failed {alias}: {exc}",
                      flush=True)
            finally:
                ids.clear()


def deliver(ledger, known, marks, message, source, counters):
    event_id = str(message["event_id"])
    is_new = ledger.add(
        event_id=event_id,
        run_id=message["run_id"],
        credential=message["credential"],
        alias=message["alias"],
        kind=message.get("kind", ""),
        phase=message.get("phase", ""),
        source=source,
        committed_ts=message.get("hook_ts") or message.get("created_ts"),
    )
    if is_new:
        known.add(event_id)
        marks.add(message["alias"], event_id)
        counters["delivered"] += 1
        counters[source] = counters.get(source, 0) + 1
        if counters["delivered"] % PROGRESS_EVERY == 0:
            print(f"[consumer] progress delivered={counters['delivered']} "
                  f"queue={counters.get('queue', 0)} "
                  f"scan={counters.get('outbox_scan', 0)}", flush=True)
    return is_new


def scan_outbox(ledger, known, marks, counters):
    """Recover committed-but-undelivered pending rows on both databases."""
    recovered = 0
    for alias in ("old", "new"):
        try:
            rows = list(
                EventRecord.objects.using(alias)
                .filter(notify_state="pending")
                .order_by("created_ts")[:SCAN_BATCH]
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[consumer] outbox scan on {alias} failed: {exc}", flush=True)
            continue
        for row in rows:
            event_id = str(row.event_id)
            if event_id in known:
                # Queue path already recorded it; just ensure the state is marked.
                marks.add(alias, event_id)
                continue
            message = {
                "event_id": event_id,
                "run_id": row.run_id,
                "credential": row.credential,
                "alias": alias,
                "kind": row.kind,
                "phase": row.phase,
                "created_ts": row.created_ts,
            }
            if deliver(ledger, known, marks, message, "outbox_scan", counters):
                recovered += 1
    return recovered


def _load_offset(paths):
    try:
        return int(paths.consumer_offset.read_text().strip())
    except (FileNotFoundError, ValueError):
        return 0


def _save_offset(paths, offset):
    tmp = paths.consumer_offset.with_suffix(".offset.tmp")
    tmp.write_text(str(offset), encoding="utf-8")
    tmp.replace(paths.consumer_offset)


def tail_queue(paths, ledger, known, marks, offset, counters):
    if not paths.queue.exists():
        return offset, 0
    lines = paths.queue.read_text(encoding="utf-8").splitlines()
    processed = 0
    for line in lines[offset:]:
        line = line.strip()
        if not line:
            offset += 1
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            print(f"[consumer] skipping malformed queue line at offset {offset}",
                  flush=True)
        else:
            if deliver(ledger, known, marks, message, "queue", counters):
                processed += 1
        offset += 1
    _save_offset(paths, offset)
    return offset, processed


def main(run_dir=None):
    import argparse

    parser = argparse.ArgumentParser(description="T14 notification consumer")
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    setup_django()
    paths = RunPaths.from_dir(args.run_dir)
    ledger = NotificationLedger(paths.ledger_db)
    known = ledger.known_event_ids()
    offset = _load_offset(paths)
    marks = MarkBuffer()
    counters = {"delivered": len(known), "queue": 0, "outbox_scan": 0}
    paths.consumer_ready.write_text("ready\n", encoding="utf-8")
    print(f"[consumer] ready ledger={paths.ledger_db} known={len(known)} "
          f"offset={offset}", flush=True)

    last_scan = 0.0
    while not STOP:
        offset, queued = tail_queue(paths, ledger, known, marks, offset, counters)
        now = time.monotonic()
        if now - last_scan >= SCAN_INTERVAL_S:
            scan_recovered = scan_outbox(ledger, known, marks, counters)
            if scan_recovered:
                print(f"[consumer] outbox scan recovered {scan_recovered} "
                      f"committed event(s)", flush=True)
            last_scan = now
        marks.flush()
        if queued == 0:
            time.sleep(QUEUE_POLL_S)

    marks.flush()
    print(f"[consumer] stopping total_ledger={counters['delivered']} "
          f"queue_new={counters.get('queue', 0)} "
          f"scan_new={counters.get('outbox_scan', 0)}", flush=True)
    ledger.close()


if __name__ == "__main__":
    main()
