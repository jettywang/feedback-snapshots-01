"""Additional lab peer: continuous healthy submissions to both Redis sides."""

from __future__ import annotations

import os
import time

from rq import Queue

from cutover_drill.scenario import QUEUE_NAME, make_client
from cutover_drill.tasks import healthy_job


def run_load_peer(peer: int, seconds: float | None = None) -> int:
    seconds = seconds or float(os.environ.get('DRILL_PEER_SECONDS', '20'))
    old = make_client('old')
    new = make_client('new')
    old_q = Queue(QUEUE_NAME, connection=old)
    new_q = Queue(QUEUE_NAME, connection=new)
    started = time.monotonic()
    index = 0
    sent = 0
    while time.monotonic() - started < seconds:
        side = 'old' if index % 2 == 0 else 'new'
        queue = old_q if side == 'old' else new_q
        queue.enqueue(healthy_job, f'peer{peer}-{index}', job_id=f'peer{peer}-{side}-{index:05d}')
        sent += 1
        index += 1
        time.sleep(0.1)
    print(f'LOADPEER {peer}: sent {sent} healthy jobs over {seconds:.0f}s', flush=True)
    print('LOADPEER_OK', flush=True)
    return 0
