"""Job functions used by the heartbeat-interval acceptance drill.

Kept in its own importable module so forked/spawned RQ work horses can resolve
them as ``drill_jobs.<name>`` with ``/work/.feedback`` on ``PYTHONPATH``.
"""
import time


def short_job(sleep_seconds: float = 0.01) -> str:
    """A very short task used for P99 latency measurement."""
    time.sleep(sleep_seconds)
    return 'short-ok'


def long_crossing_job(duration: float = 24.0, tick: float = 0.25) -> str:
    """A long task that is still running across the online interval adjustment."""
    end = time.monotonic() + duration
    while time.monotonic() < end:
        time.sleep(tick)
    return 'crossing-ok'


def victim_job(duration: float = 30.0, tick: float = 0.25) -> str:
    """A task on the disposable victim worker; its process is killed mid-run."""
    end = time.monotonic() + duration
    while time.monotonic() < end:
        time.sleep(tick)
    return 'victim-ok'
