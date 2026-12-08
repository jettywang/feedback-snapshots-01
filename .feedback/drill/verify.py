'''Cross-check every request against takeover and the return streams.

The outbox is the per-request answer ledger. After cutover the new broker owns
every confirmed request: its takeover queue is drained once and compared to the
confirmed ledger for coverage and uniqueness. Each broker's returned queue is
compared to the ever_returned set of the sender attached to that broker, which
proves a return is reported as its own result instead of being swallowed by the
batch ACK, and stays visible after the confirming replay.
'''
from __future__ import annotations

import argparse
import json
import sqlite3

from outbox import STATE_CONFIRMED, STATE_NACKED, TERMINAL
from topology import DRILL_HEADER, connect, names


def _load_ledger(paths: list[str]) -> list[sqlite3.Row]:
    rows = []
    for path in paths:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        rows.extend(conn.execute(
            'SELECT * FROM publishes ORDER BY sender, batch_no').fetchall())
        conn.close()
    return rows


def _drain(channel, queue: str) -> list[str]:
    ids = []
    channel.basic_qos(prefetch_count=500)
    while True:
        method, properties, _body = channel.basic_get(queue, auto_ack=True)
        if method is None:
            break
        headers = properties.headers or {}
        ids.append(headers.get(DRILL_HEADER) or properties.message_id)
    return ids


def _duplicates(values: list[str]) -> list[str]:
    seen = set()
    return sorted({value for value in values if value in seen
                   or seen.add(value)})


def verify(experiment: str, outbox_paths: list[str], role: str) -> dict:
    n = names(experiment)
    ledger = _load_ledger(outbox_paths)
    confirmed = sorted(r['biz_id'] for r in ledger
                       if r['state'] == STATE_CONFIRMED)
    ever_returned = sorted(r['biz_id'] for r in ledger
                           if r['ever_returned'])
    non_terminal = sorted(r['biz_id'] for r in ledger
                          if r['state'] not in TERMINAL)
    nacked = sorted(r['biz_id'] for r in ledger
                    if r['state'] == STATE_NACKED)
    role_returns = sorted(r['biz_id'] for r in ledger
                          if r['ever_returned'] and r['role'] == role)

    connection = connect(role)
    channel = connection.channel()
    takeover_ids = _drain(channel, n['takeover_queue'])
    returned_ids = _drain(channel, n['returned_queue'])
    staging_ids = _drain(channel, n['staging_queue'])
    connection.close()

    checks = {
        'no_non_terminal_requests': not non_terminal,
        'no_broker_nacks': not nacked,
        'every_role_return_captured':
            not (set(role_returns) - set(returned_ids)),
        'returned_queue_matches_ledger':
            not (set(returned_ids) - set(role_returns)),
        'return_stream_unique': not _duplicates(returned_ids),
    }
    evidence = {
        'non_terminal': non_terminal[:10],
        'nacked': nacked[:10],
        'returns_missing':
            sorted(set(role_returns) - set(returned_ids))[:10],
        'returns_unexpected':
            sorted(set(returned_ids) - set(role_returns))[:10],
        'return_duplicates': _duplicates(returned_ids)[:10],
    }

    if role == 'new':
        takeover_set = set(takeover_ids)
        duplicate_delivery = _duplicates(takeover_ids)
        checks.update({
            'confirmed_count_matches_takeover_queue':
                len(confirmed) == len(takeover_ids),
            'every_confirmed_in_takeover_queue':
                not (set(confirmed) - takeover_set),
            'no_unconfirmed_id_in_takeover_queue':
                not (takeover_set - set(confirmed)),
            'takeover_queue_unique_delivery': not duplicate_delivery,
            'staging_drained': not staging_ids,
        })
        evidence.update({
            'missing_in_queue': sorted(set(confirmed) - takeover_set)[:10],
            'unexpected_in_queue':
                sorted(takeover_set - set(confirmed))[:10],
            'duplicate_delivery': duplicate_delivery[:10],
            'staging_residual': staging_ids[:10],
        })
    else:
        checks.update({
            'old_takeover_queue_drained': not takeover_ids,
            'old_staging_drained': not staging_ids,
        })
        evidence.update({
            'old_takeover_residual': takeover_ids[:10],
            'old_staging_residual': staging_ids[:10],
        })

    return {
        'role_verified': role,
        'ledger_total': len(ledger),
        'confirmed_total': len(confirmed),
        'ever_returned_total': len(ever_returned),
        'role_returned_total': len(role_returns),
        'nacked_total': len(nacked),
        'non_terminal_total': len(non_terminal),
        'takeover_drained': len(takeover_ids),
        'takeover_unique': len(set(takeover_ids)),
        'return_stream_drained': len(returned_ids),
        'return_stream_unique': len(set(returned_ids)),
        'checks': checks,
        'all_passed': all(checks.values()),
        'evidence': evidence,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--role', required=True, choices=('old', 'new'))
    parser.add_argument('--outbox', action='append', required=True)
    args = parser.parse_args()
    report = verify(args.experiment, args.outbox, args.role)
    print('VERIFY ' + json.dumps(report, indent=2, sort_keys=True), flush=True)
    return 0 if report['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
