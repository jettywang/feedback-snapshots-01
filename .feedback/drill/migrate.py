'''Final cutover consolidation into the new broker's takeover queue.

Ingestors are stopped before this runs. The seen-set is seeded from the
confirmed outbox ledger, which already names every message the new takeover
queue holds, so that queue is never consumed and the migration cannot drain the
target it is filling. The old staging and takeover queues and the new staging
queue are then drained; each business id not already seeded is forwarded once,
straight to the takeover queue through the default exchange. A message present
on more than one queue lands once. Staging messages are acknowledged only after
the forward confirms, so a dropped connection leaves them redeliverable.

The returned queues are not consolidated: a return is a distinct business
result and stays on the broker that produced it for the verifier.
'''
from __future__ import annotations

import argparse
import json
import sqlite3

import pika
import pika.exceptions

from seenstore import SeenStore
from topology import DRILL_HEADER, connect, declare_topology, names, queue_depth


def _biz_id(properties: pika.BasicProperties) -> str:
    return (properties.headers or {}).get(DRILL_HEADER) \
        or properties.message_id


def _confirmed_ids(outbox_paths: list[str], role: str | None = None) -> list[str]:
    ids = []
    for path in outbox_paths:
        conn = sqlite3.connect(path)
        if role is None:
            rows = conn.execute(
                "SELECT biz_id FROM publishes WHERE state='confirmed'")
        else:
            rows = conn.execute(
                "SELECT biz_id FROM publishes WHERE state='confirmed' "
                "AND role=?", (role, ))
        ids.extend(row[0] for row in rows)
        conn.close()
    return ids


def _drain_into(role: str, source_queues: list[str], target_channel,
                takeover_queue: str, seen: SeenStore,
                counters: dict) -> None:
    connection = connect(role)
    channel = connection.channel()
    channel.confirm_delivery()
    channel.basic_qos(prefetch_count=200)
    for queue in source_queues:
        while True:
            method, properties, body = channel.basic_get(queue, auto_ack=False)
            if method is None:
                break
            biz_id = _biz_id(properties)
            if not seen.claim(biz_id):
                channel.basic_ack(method.delivery_tag)
                counters['duplicates'] += 1
                continue
            try:
                target_channel.basic_publish('', takeover_queue, body,
                                             properties, mandatory=True)
            except pika.exceptions.UnroutableError:
                seen.release_unforwarded()
                raise
            seen.mark_forwarded(biz_id)
            channel.basic_ack(method.delivery_tag)
            counters['moved'] += 1
    connection.close()


def consolidate(experiment: str, seen_path: str,
                outbox_paths: list[str]) -> dict:
    n = names(experiment)
    new_connection = connect('new')
    new_channel = new_connection.channel()
    new_channel.confirm_delivery()
    declare_topology(new_channel, experiment, bind_unroutable=True)

    seen = SeenStore(seen_path)
    confirmed = _confirmed_ids(outbox_paths)
    # Only messages the new-side sender confirmed are already in the new
    # takeover queue; seed just those so the old-side ids get forwarded.
    new_confirmed = _confirmed_ids(outbox_paths, role='new')
    seeded = seen.seed_forwarded(new_confirmed)

    counters = {'moved': 0, 'duplicates': 0}
    depths_before = {}
    for role in ('old', 'new'):
        probe = connect(role)
        probe_channel = probe.channel()
        depths_before[role] = {
            queue: queue_depth(probe_channel, queue)
            for queue in (n['staging_queue'], n['takeover_queue'])
        }
        probe.close()

    _drain_into('old',
                [n['staging_queue'], n['takeover_queue']], new_channel,
                n['takeover_queue'], seen, counters)
    _drain_into('new', [n['staging_queue']], new_channel,
                n['takeover_queue'], seen, counters)

    depths_after = {}
    for role in ('old', 'new'):
        probe = connect(role)
        probe_channel = probe.channel()
        depths_after[role] = {
            queue: queue_depth(probe_channel, queue)
            for queue in (n['staging_queue'], n['takeover_queue'],
                          n['returned_queue'])
        }
        probe.close()
    new_takeover = queue_depth(new_channel, n['takeover_queue'])
    new_connection.close()
    seen_forwarded = seen.count_forwarded()
    seen.close()
    return {
        'confirmed_ledger': len(confirmed),
        'new_role_confirmed_seeded': len(new_confirmed),
        'seeded_from_ledger': seeded,
        'depths_before': depths_before,
        'depths_after': depths_after,
        'moved': counters['moved'],
        'duplicates_dropped': counters['duplicates'],
        'seen_forwarded': seen_forwarded,
        'new_takeover_depth': new_takeover,
        'takeover_matches_ledger': new_takeover == len(set(confirmed)),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--seen-db', required=True)
    parser.add_argument('--outbox', action='append', required=True)
    args = parser.parse_args()
    summary = consolidate(args.experiment, args.seen_db, args.outbox)
    print('MIGRATE ' + json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
