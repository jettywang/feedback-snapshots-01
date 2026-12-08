'''Generate the per-sender request files.

Batch numbers start at 1 on each sender, matching the two senders attached to
the old and new instances. The business id embeds phase, sender and batch, so
requests from different phases never collide while a replay keeps the same id
and exercises the idempotency gate.
'''
from __future__ import annotations

import argparse
import json
import os

from topology import ROUTABLE_KEY, UNROUTABLE_KEY


def generate(workdir: str, phase: str, sender: str, count: int,
             unroutable_every: int) -> list[dict]:
    requests = []
    for batch_no in range(1, count + 1):
        unroutable = (unroutable_every
                      and batch_no % unroutable_every == 0)
        requests.append({
            'biz_id': f'{phase}-{sender}-b{batch_no:06d}',
            'sender': sender,
            'batch_no': batch_no,
            'routing_key': UNROUTABLE_KEY if unroutable else ROUTABLE_KEY,
            'unroutable_expected': unroutable,
        })
    path = os.path.join(workdir, f'requests-{phase}-{sender}.json')
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(requests, handle)
    return requests


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--workdir', required=True)
    parser.add_argument('--phase', required=True)
    parser.add_argument('--sender', required=True)
    parser.add_argument('--count', type=int, required=True)
    parser.add_argument('--unroutable-every', type=int, default=0)
    args = parser.parse_args()
    requests = generate(args.workdir, args.phase, args.sender, args.count,
                        args.unroutable_every)
    expected_unroutable = sum(1 for item in requests
                              if item['unroutable_expected'])
    print(json.dumps({
        'phase': args.phase,
        'sender': args.sender,
        'requests': len(requests),
        'expected_unroutable': expected_unroutable,
        'path': os.path.join(
            args.workdir, f'requests-{args.phase}-{args.sender}.json'),
    }))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
