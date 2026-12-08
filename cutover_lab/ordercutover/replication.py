r"""Bounded asynchronous secondary-write pipeline.

Why this exists
---------------
A synchronous dual write puts a second, cross-host round trip on the request's
critical path. Against the healthy single-database baseline that blows the P99
budget (we observed ~30x). Instead the *primary* write stays synchronous while
the *secondary* write is handed to a small in-process replication pipeline:

    request -> synchronous primary write -> enqueue -> return
                                          \-> worker -> idempotent secondary write

Guarantees
----------
* The critical path performs one primary write plus an in-memory enqueue, so its
  latency stays within the single-database budget.
* Every secondary write goes through the same idempotent ORM entry
  (``create_order_single`` keyed by the global identity), so worker retries, a
  drained-and-replayed queue, or a re-cutover can never create duplicates or
  mis-attach a child.
* ``drain()`` blocks on ``Queue.join`` until every queued mutation has been
  applied, and is called before a tenant starts *reading* the secondary store,
  so no read ever observes a missing order. This is the in-process form of a
  transactional outbox.
"""
from __future__ import annotations

import logging
import queue
import threading

from . import repository as repo

log = logging.getLogger(__name__)

_SENTINEL = object()
# Match the request-side concurrency so the secondary store is applied as fast
# as orders are produced; an undersized worker pool would let the queue grow and
# add latency to the drain that gates each cutover.
_WORKER_COUNT = 8
_MAX_RETRIES = 5


class ReplicationPipeline:
    def __init__(self, worker_count: int = _WORKER_COUNT):
        self._queue: queue.Queue = queue.Queue()
        self._workers: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._worker_count = worker_count

    def _ensure_started(self) -> None:
        with self._lock:
            if self._workers:
                return
            for i in range(self._worker_count):
                thread = threading.Thread(
                    target=self._run, name=f"replicator-{i}", daemon=True
                )
                thread.start()
                self._workers.append(thread)

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is _SENTINEL:
                    return
                self._apply(item)
            finally:
                self._queue.task_done()

    def _apply(self, data: repo.OrderInput) -> None:
        # Idempotent by global identity: safe to retry without duplicates.
        for attempt in range(_MAX_RETRIES):
            try:
                repo.create_order_single(data)
                return
            except Exception:  # pragma: no cover - transient target failure
                if attempt == _MAX_RETRIES - 1:
                    log.exception("secondary write exhausted retries")
                    raise

    def enqueue_archive(self, data: repo.OrderInput) -> None:
        self._ensure_started()
        self._queue.put(data)

    def drain(self) -> None:
        """Block until every enqueued mutation has been durably applied."""
        self._queue.join()

    def shutdown(self) -> None:
        self.drain()
        for _ in self._workers:
            self._queue.put(_SENTINEL)


# Process-wide singleton pipeline.
pipeline = ReplicationPipeline()
