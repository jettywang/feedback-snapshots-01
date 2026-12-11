""" In-memory worker metrics for service containers.

Tracks per-entrypoint worker counts (active / started / completed), queue
delay and duration samples, and emits a receipt for every completed worker
so operators can reconcile counts against actual worker lifecycles.

All state is process-local and updated from greenlets running in a single
OS thread, so no locking is required.
"""
from __future__ import absolute_import, division

import time
from collections import deque
from logging import getLogger


_log = getLogger(__name__)

DEFAULT_RECEIPT_LOG_SIZE = 1024
DEFAULT_SAMPLE_SIZE = 1024

OUTCOME_COMPLETED = 'completed'
OUTCOME_ERROR = 'error'
OUTCOME_KILLED = 'killed'


def percentile(values, pct):
    """ Compute the `pct` percentile of `values` using linear interpolation.

    Returns ``None`` for an empty sample set.
    """
    values = sorted(values)
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    rank = (len(values) - 1) * (pct / 100.0)
    lower = int(rank)
    upper = min(lower + 1, len(values) - 1)
    weight = rank - lower
    return values[lower] * (1 - weight) + values[upper] * weight


def summarize(samples):
    """ Summarize a collection of second-based samples, in milliseconds. """
    samples = list(samples)
    if not samples:
        return None
    return {
        'samples': len(samples),
        'p50_ms': percentile(samples, 50) * 1000,
        'p99_ms': percentile(samples, 99) * 1000,
        'max_ms': max(samples) * 1000,
    }


class EntrypointMetrics(object):
    """ Counters, samples and receipts for a single entrypoint. """

    def __init__(self, receipt_log_size, sample_size):
        self.active = 0
        self.started = 0
        self.completed = 0
        self.receipts = deque(maxlen=receipt_log_size)
        self.queue_delays = deque(maxlen=sample_size)
        self.durations = deque(maxlen=sample_size)


class WorkerMetrics(object):
    """ Per-entrypoint worker metrics for a :class:`ServiceContainer`.

    A receipt is recorded for every worker that exits, whatever the outcome,
    so completed work always leaves an acknowledgement behind.
    """

    def __init__(
        self,
        receipt_log_size=DEFAULT_RECEIPT_LOG_SIZE,
        sample_size=DEFAULT_SAMPLE_SIZE,
    ):
        self.receipt_log_size = receipt_log_size
        self.sample_size = sample_size
        self._entrypoints = {}

    @staticmethod
    def entrypoint_key(entrypoint):
        return '{}.{}'.format(
            type(entrypoint).__name__, entrypoint.method_name)

    def _metrics_for(self, entrypoint):
        key = self.entrypoint_key(entrypoint)
        try:
            return self._entrypoints[key]
        except KeyError:
            metrics = self._entrypoints[key] = EntrypointMetrics(
                self.receipt_log_size, self.sample_size)
            return metrics

    def worker_queued(self, worker_ctx, pool_key):
        """ Record a worker being spawned (possibly queued behind a full
        pool). From this point the worker counts as active.
        """
        worker_ctx.queued_at = time.time()
        worker_ctx.pool_key = pool_key
        metrics = self._metrics_for(worker_ctx.entrypoint)
        metrics.active += 1
        metrics.started += 1

    def worker_started(self, worker_ctx):
        """ Record a queued worker actually starting to run. """
        worker_ctx.started_at = time.time()
        if worker_ctx.queued_at is not None:
            delay = worker_ctx.started_at - worker_ctx.queued_at
            self._metrics_for(worker_ctx.entrypoint).queue_delays.append(
                delay)

    def worker_exited(self, worker_ctx, outcome, exc_type=None):
        """ Record a worker exiting and emit its completion receipt. """
        worker_ctx.finished_at = time.time()
        metrics = self._metrics_for(worker_ctx.entrypoint)
        metrics.active -= 1
        metrics.completed += 1

        duration = None
        if worker_ctx.started_at is not None:
            duration = worker_ctx.finished_at - worker_ctx.started_at
            metrics.durations.append(duration)

        receipt = {
            'call_id': worker_ctx.call_id,
            'entrypoint': self.entrypoint_key(worker_ctx.entrypoint),
            'pool': worker_ctx.pool_key,
            'outcome': outcome,
            'queued_at': worker_ctx.queued_at,
            'started_at': worker_ctx.started_at,
            'finished_at': worker_ctx.finished_at,
            'duration': duration,
        }
        if exc_type is not None:
            receipt['exc_type'] = exc_type
        metrics.receipts.append(receipt)
        _log.debug('worker receipt: %s', receipt)
        return receipt

    def snapshot(self, receipt_limit=10):
        """ Return a JSON-serializable snapshot of all entrypoint metrics,
        including the most recent completion receipts.
        """
        snapshot = {}
        for key, metrics in self._entrypoints.items():
            receipts = list(metrics.receipts)
            snapshot[key] = {
                'active': metrics.active,
                'started': metrics.started,
                'completed': metrics.completed,
                'queue_delay': summarize(metrics.queue_delays),
                'duration': summarize(metrics.durations),
                'receipts': receipts[-receipt_limit:],
            }
        return snapshot
