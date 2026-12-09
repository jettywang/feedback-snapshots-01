"""Picklable job functions for the T36 cutover drill.

RQ unpickles jobs by reference, so every worker process (including spawned
worker subprocesses and the reviewer's independent probes) imports this module
from the shared /work checkout.

Execution reports are written to the job's own Redis connection so the drill
and the reconciliation table can cross-check "worker reports" against the
registries on each side.
"""

from __future__ import annotations

import os
import time

from rq import get_current_job


def _experiment_tag() -> str:
    return os.environ.get('LAB_EXPERIMENT') or os.environ.get('CUTOVER_EXPERIMENT') or 'local'


def report_counter(name: str, increment: int = 1) -> int:
    """Increment a drill observability counter on the current job's Redis."""
    job = get_current_job()
    if job is None:  # pragma: no cover - direct calls outside a worker
        return 0
    key = f'cutover-drill:{_experiment_tag()}:{name}'
    return int(job.connection.incr(key, increment))


def healthy_job(tag: str = 'ok') -> str:
    """Always succeeds; the acceptance requires healthy work to have zero failures."""
    report_counter('healthy-executions')
    report_counter(f'healthy:{tag}')
    return f'healthy:{tag}'


def attempt_aware_flaky(business_id: str, fail_below_attempt: int = 2, delay: float = 0.0) -> str:
    """Fail only while the job's persisted attempt ordinal is below threshold.

    The worker stamps ``job.attempt`` from the monotonic attempt fence before
    execution, so after a cutover the migrated retry runs as attempt 2 even on
    the new Redis.  This reproduces "the new side already ran the second try".
    """
    job = get_current_job()
    attempt = int(getattr(job, 'attempt', 0) or 0) if job is not None else 0
    side = os.environ.get('LAB_PEER', '0')
    report_counter(f'attempt-runs:{business_id}:peer{side}')
    if delay:
        time.sleep(delay)
    if attempt < fail_below_attempt:
        report_counter(f'injected-failures:{business_id}')
        raise RuntimeError(f'flaky {business_id}: failure on attempt {attempt} (old round)')
    report_counter(f'recoveries:{business_id}')
    return f'recovered:{business_id}:attempt{attempt}'


def always_fail_job(business_id: str) -> None:
    """Always raises; drives a job through its full retry budget to terminal."""
    job = get_current_job()
    attempt = int(getattr(job, 'attempt', 0) or 0) if job is not None else 0
    report_counter(f'exhaust-runs:{business_id}')
    raise RuntimeError(f'always-fail {business_id}: attempt {attempt}')
