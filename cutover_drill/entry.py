"""Lab container entry with optional multi-peer dispatch.

* ``python -m cutover_drill.entry smoke`` -- connectivity/shape probe.
* ``python -m cutover_drill.entry full`` (default) -- self-contained drill;
  peer 0 runs the orchestrator (which spawns its own workers), other peers
  run continuous healthy load generators.
"""

from __future__ import annotations

import os
import sys
import time


def smoke() -> int:
    from cutover_drill.scenario import make_client
    for side in ('old', 'new'):
        client = make_client(side, retries=10, delay=0.2)
        info = client.info('server')
        print(f"SMOKE {side} ping=True redis={info['redis_version']} "
              f"run_id={info['run_id'][:8]} host={os.environ.get('LAB_' + side.upper() + '_HOST')}",
              flush=True)
    print('CUTOVER_DRILL_SMOKE_OK', flush=True)
    return 0


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else 'full'
    if mode == 'smoke':
        return smoke()
    peer = int(os.environ.get('LAB_PEER', '0') or '0')
    if peer == 0:
        from cutover_drill.scenario import run
        return run()
    from cutover_drill.loadpeer import run_load_peer
    return run_load_peer(peer)


if __name__ == '__main__':
    raise SystemExit(main())
