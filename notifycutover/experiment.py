"""Entry point for the T20 delayed-notification cutover experiment.

The same command runs in every lab peer container; ``LAB_PEER`` selects the
role (0 = service + scenario, 1 = independent pressure vessel).

Reproduction from the repository root::

    python3 .feedback/lab.py --peers 2 --seconds 120 -- \\
        python -m notifycutover.experiment --quick

The same timeline can be exercised offline against the in-memory TTL+DLX
simulation (real threads and real timing) with::

    python -m notifycutover.experiment --quick --sim --run-id sim-quick
"""
from __future__ import annotations

import argparse
import json
import os
from typing import List, Optional

from .paths import RunPaths
from .runner import ScenarioRunner, TimelineSpec, quick_spec


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='T20 fixed-time delayed cutover experiment')
    parser.add_argument('--role', choices=('auto', 'service', 'pressure', 'selftest'),
                        default='auto')
    parser.add_argument('--quick', action='store_true',
                        help='compressed timeline (~25 s) for the lab command timeout')
    parser.add_argument('--full', action='store_true', help='larger counts and longer run')
    parser.add_argument('--sim', action='store_true',
                        help='use the in-memory TTL+DLX broker instead of real RabbitMQ')
    parser.add_argument('--rate', type=float, default=15.0, help='pressure rate msg/s')
    parser.add_argument('--run-id', default=None, help='override LAB_EXPERIMENT run id')
    return parser


def resolve_role(role_arg: str) -> str:
    if role_arg != 'auto':
        return role_arg
    return 'pressure' if os.environ.get('LAB_PEER') == '1' else 'service'


def _spec_for(args: argparse.Namespace) -> TimelineSpec:
    spec = quick_spec()
    if args.full:
        spec = TimelineSpec(
            scale=1.0, cutover_at=3.0, rollback_at=10.0, recut_at=16.0, end_at=26.0,
            old_due_count=20, old_late_count=12, old_near_count=24, old_long_count=12,
            new_burst_count=36, rollback_burst_count=18, recut_burst_count=18,
            internal_rate=12.0, internal_until=22.0, pressure_seconds=28.0,
            wait_pressure_timeout=60)
    return spec


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.run_id:
        os.environ['NOTIFY_RUN_ID'] = args.run_id
    paths = RunPaths()
    role = resolve_role(args.role)
    print(f'[experiment] role={role} run_id={paths.run_id} workdir={os.getcwd()} '
          f'lab_peer={os.environ.get("LAB_PEER")!r} lab_peers={os.environ.get("LAB_PEERS")!r}',
          flush=True)

    if role == 'selftest':
        from .selftest import run_selftest
        return run_selftest()
    if role == 'pressure':
        from .pressure import run_pressure
        spec = _spec_for(args)
        return run_pressure(paths, rate=args.rate, duration=spec.pressure_seconds)

    spec = _spec_for(args)
    if args.sim:
        from .sim import SimBroker
        broker = SimBroker()
    else:
        from .pika_broker import PikaBroker, endpoints_from_env
        broker = PikaBroker(endpoints_from_env())
    runner = ScenarioRunner(broker, paths, spec=spec)
    try:
        verdict = runner.run()
    finally:
        broker.close()
    summary = {
        'run_id': paths.run_id, 'passed': verdict.passed,
        'exit_code': 0 if verdict.passed else 1,
        'counts': verdict.counts, 'timing': verdict.timing,
        'checks_failed': [c.id for c in verdict.checks if not c.passed],
        'report': str(paths.report_path), 'verdict': str(paths.verdict_path),
    }
    print('NOTIFYCUTOVER_RESULT ' + json.dumps(summary, ensure_ascii=False), flush=True)
    return 0 if verdict.passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
