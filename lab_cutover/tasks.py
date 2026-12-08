"""Job functions used by the two-Redis cutover scenario.

These must stay importable as ``lab_cutover.tasks`` inside every worker
process because RQ unpickles jobs by reference.
"""
import time


def fast_ok(value='ok'):
    return value


def slow_ok(sleep_seconds, value='ok'):
    time.sleep(sleep_seconds)
    return value


def slow_fail(sleep_seconds, message='old side failure'):
    time.sleep(sleep_seconds)
    raise RuntimeError(message)
