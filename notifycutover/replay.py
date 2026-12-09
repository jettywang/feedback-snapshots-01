"""Recompute the verdict for a saved run from its raw artifacts.

Usage::

    python -m notifycutover.replay --run-id sim-quick

This reads ``notifycutover-out/<run>/notify/`` (plan, sends, revocations,
broker snapshots) and re-runs the pure reconciliation, then compares the
result with the stored ``verdict.json``. It is the offline evidence replay used
by the independent checks.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .model import SendRecord, reconcile
from .paths import RunPaths, read_json, read_jsonl


def replay_run(run_id: str, out_root: Optional[str] = None) -> int:
    if out_root:
        import os
        os.environ['NOTIFY_OUT'] = out_root
    paths = RunPaths(run_id)
    plan_data = json.loads(paths.plan_path.read_text(encoding='utf-8'))
    from .model import Notification
    plan = [Notification.from_dict(row) for row in plan_data]

    sends: List[SendRecord] = []
    for row in read_jsonl(paths.send_log):
        fields = {key: value for key, value in row.items()
                  if key not in ('kind', 'ts_wall', 'ts_mono')}
        try:
            sends.append(SendRecord(**fields))
        except TypeError:
            continue

    revoked_ids = set()
    revocation_path = paths.revocation_log
    if revocation_path.is_file():
        for line in revocation_path.read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if line:
                revoked_ids.add(json.loads(line)['nid'])

    snapshots = read_json(paths.snapshots_path) or {}
    activity = {side: snapshots.get(side, {}) for side in ('old', 'new')}
    stored = read_json(paths.verdict_path) or {}

    verdict = reconcile(plan, sends, revoked_ids,
                        publish_failures=int(stored.get('counts', {}).get(
                            'publish_failures', 0)),
                        broker_activity=activity)
    print(f'[replay] run={run_id} recomputed passed={verdict.passed} '
          f'counts={verdict.counts} timing={verdict.timing}')
    for check in verdict.checks:
        print(f"  [{'PASS' if check.passed else 'FAIL'}] {check.id}: {check.detail}")

    stored_checks = {c['id']: c['passed'] for c in stored.get('checks', [])}
    mismatches = [c.id for c in verdict.checks
                  if c.id in stored_checks and stored_checks[c.id] != c.passed]
    if mismatches:
        print(f'[replay] mismatch with stored verdict: {mismatches}', file=sys.stderr)
        return 2
    if not verdict.passed:
        return 1
    print('[replay] OK: raw artifacts reproduce the stored passing verdict')
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Replay a notifycutover run artifacts')
    parser.add_argument('--run-id', default='sim-quick')
    parser.add_argument('--out-root', default=None)
    args = parser.parse_args(argv)
    return replay_run(args.run_id, args.out_root)


if __name__ == '__main__':
    raise SystemExit(main())
