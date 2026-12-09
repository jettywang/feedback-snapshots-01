"""Deadline-bounded isolation for custom collectors that can block.

A custom collector whose ``collect()`` waits on a local device (a device
read, an ``ioctl`` or a lock) can stall a whole scrape.
``CollectorRegistry.collect`` walks its collectors in registration order and
``generate_latest`` renders the complete exposition payload before the HTTP
response is sent, so one stuck collector holds up every scrape that reaches
it.  The threaded HTTP server keeps accepting TCP connections while that
happens: probes still connect, but the other collectors' counters never
reach the scraper.

This module provides :class:`GuardedCollectorGroup` and the single-item
:class:`GuardedCollector`.  The isolation model is a supervised snapshot
cache rather than a fresh timeout thread per scrape:

* Every guarded device item has exactly one long-lived supervisor thread
  that runs the wrapped collector.  A blocked device call therefore occupies
  at most that one thread per item; repeated hang/recover cycles reuse the
  same thread and never accumulate collection threads.
* Scrape threads never wait on the device.  They read the latest
  successfully collected snapshot, so the healthy scrape path only renders
  cached samples and stays well below the latency budget under concurrent
  scrapes.
* An item whose last successful collection is older than ``timeout``, or
  whose current attempt has run past the deadline, is reported as
  unavailable through an independent ``*_up`` status family.  Its last-good
  samples are still exported verbatim, so cumulative counters stay
  monotonic and a recovery can never merge two generations of the same
  metric family into a single output (which would produce duplicate sample
  lines).
* When the device becomes responsive again the supervisor publishes a fresh
  snapshot and the status returns to available.  This happens in process, so
  the exporter PID and listening port stay unchanged.

Python has no safe way to kill a thread blocked inside a kernel call.  The
supervisor model deliberately bounds the number of such threads instead of
spawning a new worker for every timed-out scrape and leaving the old ones
behind.
"""

from __future__ import annotations

import copy
import os
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .metrics_core import Metric
from .registry import Collector

__all__ = (
    'GUARD_STATUS_DOWN',
    'GUARD_STATUS_UP',
    'GuardItemState',
    'GuardedCollector',
    'GuardedCollectorGroup',
)

GUARD_STATUS_UP = 1.0
GUARD_STATUS_DOWN = 0.0

_CLOCK = time.monotonic
_WALL_CLOCK = time.time


def _sanitize_thread_name(name: str) -> str:
    """Make an item name safe to use as a Python/OS thread name suffix."""
    return ''.join(ch if (ch.isalnum() or ch in '._-') else '-' for ch in str(name))[:48]


@dataclass(frozen=True)
class GuardItemState:
    """Point-in-time state of one guarded device item."""

    name: str
    available: bool
    stuck: bool
    timeout_events: int
    error_events: int
    last_error: Optional[str]
    last_success_timestamp: float
    last_success_age: Optional[float]
    attempt_age: Optional[float]
    worker_alive: bool
    thread_name: str
    native_thread_id: Optional[int]
    os_thread_comm: Optional[str]


class _ItemRuntime:
    """Per-item supervisor state. All mutable fields are guarded by ``lock``."""

    def __init__(
        self,
        name: str,
        collector: Collector,
        timeout: float,
        poll_interval: float,
        clock: Any,
    ) -> None:
        self.name = name
        self.collector = collector
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.clock = clock
        self.lock = threading.Lock()
        self.snapshot: Optional[List[Metric]] = None
        self.last_success_mono: float = 0.0
        self.last_success_wall: float = 0.0
        self.attempt_started_mono: Optional[float] = None
        self.attempt_generation = 0
        self.reported_timeout_generation = -1
        self.timeout_events = 0
        self.error_events = 0
        self.last_error: Optional[str] = None
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.thread_name = 'pgdev-' + _sanitize_thread_name(name)

    def start(self) -> None:
        if self.thread is not None and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(
            target=self._worker_loop,
            name=self.thread_name,
            daemon=True,
        )
        self.thread.start()

    def close(self, join_timeout: float) -> None:
        self.stop_event.set()
        thread = self.thread
        if thread is not None:
            thread.join(timeout=join_timeout)

    def _worker_loop(self) -> None:
        while not self.stop_event.is_set():
            with self.lock:
                self.attempt_started_mono = self.clock()
                self.attempt_generation += 1
            try:
                collected = list(self.collector.collect())
                # Deep-copy so concurrent exposition renders never observe a
                # collector mutating/reusing the Metric objects it returned.
                snapshot = copy.deepcopy(collected)
            except Exception as exc:  # noqa: BLE001 - a device failure must isolate this item only
                with self.lock:
                    self.error_events += 1
                    self.last_error = '{}: {}'.format(type(exc).__name__, exc)
                    self.attempt_started_mono = None
            else:
                with self.lock:
                    self.snapshot = snapshot
                    self.last_success_mono = self.clock()
                    self.last_success_wall = _WALL_CLOCK()
                    self.attempt_started_mono = None
                    self.last_error = None
            # Throttle the next attempt; the stop event makes shutdown prompt
            # whenever the worker is not inside a blocking device call.
            self.stop_event.wait(self.poll_interval)

    def current_snapshot(self) -> Optional[List[Metric]]:
        with self.lock:
            return self.snapshot

    def evaluate(self) -> GuardItemState:
        now = self.clock()
        with self.lock:
            generation = self.attempt_generation
            started = self.attempt_started_mono
            if (
                started is not None
                and generation != self.reported_timeout_generation
                and now - started > self.timeout
            ):
                # Count each stuck attempt generation at most once, driven by
                # scrapes observing the deadline crossing.
                self.timeout_events += 1
                self.reported_timeout_generation = generation
            last_success_age = (
                now - self.last_success_mono if self.last_success_mono > 0.0 else None
            )
            attempt_age = now - started if started is not None else None
            stuck = attempt_age is not None and attempt_age > self.timeout
            available = (
                last_success_age is not None
                and last_success_age <= self.timeout
                and not stuck
            )
            thread = self.thread
            alive = thread is not None and thread.is_alive()
            native_id = getattr(thread, 'native_id', None) if thread is not None else None
            comm = self._read_comm(native_id)
            return GuardItemState(
                name=self.name,
                available=available,
                stuck=stuck,
                timeout_events=self.timeout_events,
                error_events=self.error_events,
                last_error=self.last_error,
                last_success_timestamp=self.last_success_wall,
                last_success_age=last_success_age,
                attempt_age=attempt_age,
                worker_alive=alive,
                thread_name=self.thread_name,
                native_thread_id=native_id,
                os_thread_comm=comm,
            )

    @staticmethod
    def _read_comm(native_thread_id: Optional[int]) -> Optional[str]:
        if native_thread_id is None or not os.path.isdir('/proc'):
            return None
        try:
            with open('/proc/self/task/{}/comm'.format(native_thread_id), encoding='utf-8') as handle:
                return handle.read().strip() or None
        except OSError:
            return None


class GuardedCollectorGroup(Collector):
    """Collect several named device items with per-item isolation.

    Register one instance with a :class:`~prometheus_client.registry.CollectorRegistry`
    and put the real device collectors into ``items``.  The group emits the
    shared status families (one sample set per item label) followed by the
    last-good metrics of every item.

    Args:
        items: Mapping of item name to collector, or a sequence of
            ``(name, collector)`` pairs.  Names become the value of the
            ``status_label`` label.
        status_name: Name of the availability gauge family.
        status_label: Label name carrying the item name.
        timeout: Deadline in seconds.  An item is unavailable once its latest
            successful snapshot is older than this or its current attempt has
            run longer than this.
        poll_interval: Minimum spacing between supervised collection attempts
            of one item.
        clock: Monotonic clock callable (used by tests).
        start: Start the supervisor threads immediately.
    """

    def __init__(
        self,
        items: Union[Mapping[str, Collector], Sequence[Tuple[str, Collector]]],
        *,
        status_name: str = 'device_collector_up',
        status_label: str = 'device',
        timeout: float = 1.0,
        poll_interval: float = 0.05,
        clock: Any = _CLOCK,
        start: bool = True,
    ) -> None:
        if isinstance(items, Mapping):
            entries: List[Tuple[str, Collector]] = list(items.items())
        else:
            entries = list(items)
        if not entries:
            raise ValueError('GuardedCollectorGroup requires at least one item')
        names = [name for name, _ in entries]
        if len(set(names)) != len(names):
            raise ValueError('duplicate guarded item names: {}'.format(names))
        if timeout <= 0.0:
            raise ValueError('timeout must be positive')
        if poll_interval < 0.0:
            raise ValueError('poll_interval must be non-negative')

        self._status_name = status_name
        self._status_label = status_label
        self._timeout = float(timeout)
        self._poll_interval = float(poll_interval)
        self._clock = clock
        if status_name.endswith('_up'):
            prefix = status_name[: -len('_up')]
        else:
            prefix = status_name
        self._timestamp_name = prefix + '_last_success_timestamp_seconds'
        self._timeout_base_name = prefix + '_timeouts'
        self._timeout_sample_name = self._timeout_base_name + '_total'

        # Validate metric names up front through the same validator the
        # exposition encoder uses.
        Metric(self._status_name, '', 'gauge')
        Metric(self._timestamp_name, '', 'gauge')
        Metric(self._timeout_base_name, '', 'counter')

        self._items = [
            _ItemRuntime(name, collector, self._timeout, self._poll_interval, self._clock)
            for name, collector in entries
        ]
        self._closed = False
        if start:
            self.start()

    @property
    def status_name(self) -> str:
        return self._status_name

    @property
    def timeout(self) -> float:
        return self._timeout

    def start(self) -> None:
        """Start every item supervisor thread (idempotent)."""
        if self._closed:
            raise RuntimeError('GuardedCollectorGroup is closed')
        for item in self._items:
            item.start()

    def close(self, join_timeout: float = 2.0) -> None:
        """Stop supervisors and wait for healthy workers to exit.

        A worker still blocked inside a device call cannot be joined; it is
        a daemon thread and is bounded to one per item.
        """
        self._closed = True
        for item in self._items:
            item.close(join_timeout)

    def __enter__(self) -> 'GuardedCollectorGroup':
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def describe(self) -> Iterable[Metric]:
        """Describe the status families owned by the guard.

        The wrapped device collectors' own names are intentionally not
        described: calling their ``describe``/``collect`` here could block on
        the device during registry registration.
        """
        yield Metric(
            self._status_name,
            'Availability of each guarded collector item; 1 when collection '
            'is within the deadline, 0 while the item is isolated.',
            'gauge',
        )
        yield Metric(
            self._timestamp_name,
            'Unix timestamp of the last successful collection per guarded item.',
            'gauge',
        )
        yield Metric(
            self._timeout_base_name,
            'Collection attempts observed crossing the isolation deadline per guarded item.',
            'counter',
        )

    def states(self) -> List[GuardItemState]:
        """Return a point-in-time state snapshot for every item."""
        return [item.evaluate() for item in self._items]

    def worker_thread_count(self) -> int:
        """Number of live supervised collection threads (one per item max)."""
        return sum(1 for item in self._items if item.thread is not None and item.thread.is_alive())

    def stuck_thread_count(self) -> int:
        """Number of item workers whose current attempt is past the deadline."""
        return sum(1 for state in self.states() if state.stuck)

    def diagnostics(self) -> Dict[str, Any]:
        """JSON-serializable runtime report used by verification harnesses."""
        states = self.states()
        managed_threads = [
            {
                'name': thread.name,
                'ident': thread.ident,
                'native_id': getattr(thread, 'native_id', None),
                'alive': thread.is_alive(),
            }
            for thread in threading.enumerate()
            if thread.name.startswith('pgdev-')
        ]
        return {
            'pid': os.getpid(),
            'timeout_seconds': self._timeout,
            'poll_interval_seconds': self._poll_interval,
            'guard_collection_threads': self.worker_thread_count(),
            'stuck_threads': sum(1 for state in states if state.stuck),
            'managed_threads': managed_threads,
            'items': [asdict(state) for state in states],
        }

    def collect(self) -> Iterable[Metric]:
        """Yield independent status families and last-good device metrics."""
        states = [item.evaluate() for item in self._items]

        status_metric = Metric(
            self._status_name,
            'Availability of each guarded collector item; 1 when its latest '
            'collection is within the deadline, 0 while the item is isolated '
            'after a stuck or failed collection.',
            'gauge',
        )
        timestamp_metric = Metric(
            self._timestamp_name,
            'Unix timestamp of the last successful collection for each guarded item.',
            'gauge',
        )
        timeout_metric = Metric(
            self._timeout_base_name,
            'Collection attempts observed crossing the isolation deadline per guarded item.',
            'counter',
        )

        for state in states:
            labels = {self._status_label: state.name}
            status_metric.add_sample(
                self._status_name, labels,
                GUARD_STATUS_UP if state.available else GUARD_STATUS_DOWN,
            )
            timestamp_metric.add_sample(
                self._timestamp_name, labels, state.last_success_timestamp,
            )
            timeout_metric.add_sample(
                self._timeout_sample_name, labels, float(state.timeout_events),
            )

        # Independent status first: these families are always produced even
        # when every device item is stuck.
        yield status_metric
        yield timestamp_metric
        yield timeout_metric

        # One complete last-good generation per item; never merge generations.
        for item in self._items:
            snapshot = item.current_snapshot()
            if snapshot:
                for metric in snapshot:
                    yield metric


class GuardedCollector(GuardedCollectorGroup):
    """Guard a single custom collector.

    This is the one-item convenience wrapper around
    :class:`GuardedCollectorGroup`.  It emits ``collector_up{collector=<name>}``
    by default; register at most one :class:`GuardedCollector` per registry
    unless distinct ``status_name`` values are configured, because the
    registry indexes metric family names.  Use
    :class:`GuardedCollectorGroup` to supervise several device items sharing
    one status family with per-item labels.
    """

    def __init__(
        self,
        collector: Collector,
        name: str = 'device',
        *,
        status_name: str = 'collector_up',
        status_label: str = 'collector',
        timeout: float = 1.0,
        poll_interval: float = 0.05,
        clock: Any = _CLOCK,
        start: bool = True,
    ) -> None:
        super().__init__(
            [(name, collector)],
            status_name=status_name,
            status_label=status_label,
            timeout=timeout,
            poll_interval=poll_interval,
            clock=clock,
            start=start,
        )
