"""
Support for migrating a live Huey deployment from one Redis instance to
another without losing task results or prematurely triggering the second stage
of a task pipeline.

The problem this module solves
------------------------------
When the result store is moved from an old Redis to a new Redis there is a
short window in which the two stores hold different slices of state. A task's
result may be *taken* from the old side (a destructive read) while the worker
that just enqueued the second pipeline stage is already talking to the new
side, where the first stage's terminal value is not visible yet. The second
stage then starts without a confirmed value from its corresponding first
stage.

The solution has three pieces:

1. :class:`DualStorage` wraps *two* storage backends (old and new) and keeps
   them consistent through an explicit, observable cutover state machine::

       active -> dual_write -> cutover -> drained

   During the window every write goes to both sides, every read falls back to
   the other side and back-fills it, and destructive reads are suspended so a
   result viewed on either side can never disappear from under the pipeline.
   De-queuing is idempotent across the two queues, so two independent workers
   can never execute the same message twice.

2. :class:`CutoverHuey` records an immutable *terminal confirmation* marker for
   every task that reaches a final state, on both sides. A second pipeline
   stage is gated on its parent's confirmation: it only runs once the parent's
   terminal value is confirmed on a side the worker can read, otherwise it is
   visibly deferred and retried.

3. Every result read, gate decision, retry and side failure is recorded as an
   event and exposed through :meth:`DualStorage.status` so the state of results
   straddling the cutover is always visible.

Both backends may be real :class:`~huey.storage.RedisStorage` instances in
production; the logic itself only relies on the :class:`~huey.storage.BaseStorage`
interface, which means it can be exercised with in-memory backends in tests.
"""
import collections
import datetime
import hashlib
import heapq
import threading
import time

try:
    from redis.exceptions import ConnectionError as RedisConnectionError
    from redis.exceptions import TimeoutError as RedisTimeoutError
    _REDIS_ERRORS = (RedisConnectionError, RedisTimeoutError)
except ImportError:  # pragma: no cover - redis is optional for unit tests.
    _REDIS_ERRORS = ()

from huey.api import Huey
from huey.api import PeriodicTask
from huey.constants import EmptyData
from huey import signals as S
from huey.exceptions import ConfigurationError
from huey.storage import MemoryStorage


# Cutover states.
ACTIVE = 'active'          # Old side authoritative; new side idle/empty.
DUAL_WRITE = 'dual_write'  # Both sides live; all writes duplicated.
CUTOVER = 'cutover'        # New side authoritative; old side drained on read.
DRAINED = 'drained'        # Old side confirmed empty; normal semantics resume.

STATES = (ACTIVE, DUAL_WRITE, CUTOVER, DRAINED)

# Roles for the two backends.
OLD = 'old'
NEW = 'new'
SIDES = (OLD, NEW)

# Key prefixes used inside each backend's data store.
_STATE_KEY = 'cutover:state'
_INFLIGHT_PREFIX = 'cutover:inflight:'
_CONFIRM_PREFIX = 'cutover:confirmed:'
_GATE_PREFIX = 'cutover:gate:'
_RETRY_PREFIX = 'cutover:retry:'


class CutoverError(ConfigurationError):
    pass


def _is_connection_error(exc):
    return _REDIS_ERRORS and isinstance(exc, _REDIS_ERRORS)


class DualStorage(object):
    """
    Storage facade that keeps two backends consistent across a Redis cutover.

    :param old: the backend currently serving traffic at the start.
    :param new: the target backend.
    :param str name: storage name, also used to namespace bookkeeping keys.
    :param float poll_interval: dequeue polling window when both queues are
        empty (blocking dequeue is emulated so both queues stay serviced).
    :param float claim_ttl: seconds before an in-flight de-duplication claim
        may be reclaimed if a worker dies without releasing it.
    :param int max_events: in-process event history cap.
    """
    blocking = False
    priority = True

    def __init__(self, old, new, name='huey', poll_interval=0.25,
                 claim_ttl=300.0, max_events=1000, identity=None,
                 max_inflight=100000):
        if old is new:
            raise ConfigurationError('DualStorage requires two distinct '
                                     'backends, got the same object twice.')
        self.old = old
        self.new = new
        self.sides = (old, new)
        self.name = name
        self.poll_interval = poll_interval
        self.claim_ttl = claim_ttl
        self.max_events = max_events
        # Maps an opaque queue message to its stable identity. The default
        # hashes the payload; CutoverHuey injects the task-id extractor so two
        # different tasks can never collide on their de-dup claim.
        self.identity = identity or (lambda data: hashlib.sha1(data).hexdigest())

        self._lock = threading.RLock()
        # Round-robin cursor so neither queue is starved during the window.
        self._cursor = 0
        # Local in-flight claims keyed by claim key -> monotonic timestamp.
        self._claims = {}
        # Identities currently (or recently) processed in this process. A twin
        # message popped from the other queue while the original is executing
        # is rejected here; retries/deferrals explicitly discard their entry.
        # The set is bounded with FIFO eviction; the durable terminal marker in
        # the backends remains the long-lived safety net after eviction.
        self._inflight_identities = set()
        self._inflight_order = collections.deque()
        self.max_inflight = max_inflight
        # Per-claim locks so the check-and-set below is atomic across threads
        # even on backends whose put_if_empty is not itself synchronized
        # (Redis backends use atomic SETNX/HSETNX regardless).
        self._claim_locks = {}
        # Coarse guard for backends without an atomic conditional write, so
        # the has-check and the write never interleave between threads.
        self._memory_claim_lock = threading.RLock()
        # Per-side guards serialising non-atomic queue mutation on backends
        # without a native remove (the MemoryStorage test backend).
        self._queue_locks = {id(old): threading.RLock(),
                             id(new): threading.RLock()}
        # Event bookkeeping must exist before state loading can record errors.
        self._local_events = []
        self._state = self._load_state()

        self.blocking = getattr(old, 'blocking', False)
        self.priority = getattr(old, 'priority', True)

    # -- state machine -----------------------------------------------------

    def _tolerant_peek(self, side, key):
        # A side that is briefly unreachable must not prevent startup.
        try:
            return side.peek_data(key)
        except Exception as exc:
            self.record('side_error', side=self._side_name(side),
                        error=type(exc).__name__,
                        connection_error=_is_connection_error(exc))
            return EmptyData

    def _load_state(self):
        states = []
        for side in self.sides:
            state = self._tolerant_peek(side, _STATE_KEY)
            if state is not EmptyData:
                states.append(state.decode('utf8')
                              if isinstance(state, bytes) else state)
        if not states:
            return ACTIVE
        # If the two sides disagree, trust the most advanced persisted state.
        return max(states, key=STATES.index)

    def reload_state(self):
        """Re-read the cutover state, useful after a side recovers."""
        with self._lock:
            loaded = self._load_state()
            if STATES.index(loaded) > STATES.index(self._state):
                self._state = loaded
            return self._state

    @property
    def state(self):
        return self._state

    def _persist_state(self, state):
        value = state.encode('utf8')
        for side in self.sides:
            self._safe(side.put_data, _STATE_KEY, value)

    def _set_state(self, state):
        with self._lock:
            previous = self._state
            if state == previous:
                return
            if STATES.index(state) <= STATES.index(previous):
                raise CutoverError('cutover state cannot move backwards: '
                                   '%s -> %s' % (previous, state))
            self._state = state
            self._persist_state(state)
            self.record('state', transition='%s->%s' % (previous, state))

    def begin_cutover(self):
        """Start dual-writing. Both backends now receive every write."""
        self._set_state(DUAL_WRITE)

    def complete_cutover(self):
        """Flip authority to the new side; the old side is drained on read."""
        self._set_state(CUTOVER)

    def mark_drained(self):
        """Mark the old side empty and restore ordinary destructive reads."""
        self._set_state(DRAINED)

    def _dual_writing(self):
        return self._state != ACTIVE

    def _active_index(self):
        return 0 if self._state in (ACTIVE, DUAL_WRITE) else 1

    def _active(self):
        return self.sides[self._active_index()]

    def _standby(self):
        return self.sides[1 - self._active_index()]

    # -- side resilience & observability ----------------------------------

    def _safe(self, fn, *args, **kwargs):
        """Run a backend call, recording failures before re-raising."""
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            # Every backend error is visible; connection errors are flagged so
            # operators can distinguish an unreachable Redis from a bad call.
            self.record('side_error', side=self._side_name(
                getattr(fn, '__self__', None)),
                error=type(exc).__name__,
                connection_error=_is_connection_error(exc))
            raise

    def _side_name(self, side):
        if side is self.old:
            return OLD
        if side is self.new:
            return NEW
        return None

    def record(self, kind, **fields):
        event = {'ts': time.time(), 'kind': kind}
        event.update(fields)
        self._local_events.append(event)
        if len(self._local_events) > self.max_events:
            del self._local_events[:-self.max_events]
        return event

    def events(self):
        """Return in-process event history (state moves, reads, retries...)."""
        return list(self._local_events)

    def _metric(self, side, name):
        # Observability must keep working when one side is unreachable.
        try:
            return getattr(side, name)()
        except Exception as exc:
            self.record('side_error', side=self._side_name(side),
                        error=type(exc).__name__,
                        connection_error=_is_connection_error(exc))
            return None

    def status(self):
        """Snapshot of everything observable about the cutover."""
        with self._lock:
            return {
                'state': self._state,
                'active_side': SIDES[self._active_index()],
                'queue_size': {OLD: self._metric(self.old, 'queue_size'),
                               NEW: self._metric(self.new, 'queue_size')},
                'schedule_size': {OLD: self._metric(self.old, 'schedule_size'),
                                  NEW: self._metric(self.new, 'schedule_size')},
                'result_store_size': {
                    OLD: self._metric(self.old, 'result_store_size'),
                    NEW: self._metric(self.new, 'result_store_size')},
                'in_flight': len(self._claims),
                'inflight_identities': len(self._inflight_identities),
                'events': len(self._local_events),
            }

    # -- queue -------------------------------------------------------------

    def _side_enqueue(self, side, data, priority):
        if getattr(side, 'conn', None) is not None:
            return self._safe(side.enqueue, data, priority)
        with self._queue_locks[id(side)]:
            return self._safe(side.enqueue, data, priority)

    def enqueue(self, data, priority=None):
        if self._state == ACTIVE:
            self._side_enqueue(self.old, data, priority)
        else:
            for side in self.sides:
                self._side_enqueue(side, data, priority)
        self.record('enqueue', state=self._state, priority=priority)

    def _claim_key(self, data):
        # A stable per-message identity makes the same message on both queues
        # de-duplicate, while distinct messages never collide.
        return _INFLIGHT_PREFIX + self.identity(data)

    def _sweep_claims(self):
        if not self.claim_ttl:
            return
        now = time.monotonic()
        stale = [key for key, ts in self._claims.items()
                 if now - ts > self.claim_ttl]
        for key in stale:
            self._claims.pop(key, None)
            for side in self.sides:
                self._safe(side.delete_data, key)
            self.record('claim_swept', key=key)

    def _put_claim(self, side, key, marker):
        ttl = None if isinstance(side, MemoryStorage) else self.claim_ttl
        try:
            return self._safe(side.put_if_empty, key, marker, ttl)
        except NotImplementedError:
            return self._safe(side.put_if_empty, key, marker)

    def _atomic_remote_claim(self, side, key, marker):
        """Atomically claim the key in the backend's own result namespace.

        The conditional write is the cross-process synchronisation point:
        distinct worker processes that share the two Redis instances but hold
        separate local state still serialise on the server. The operation
        matches each backend's key layout (hash field vs. standalone key).
        """
        conn = getattr(side, 'conn', None)
        if conn is None:
            return None  # Non-Redis backend: fall back to the storage method.
        result_key = side.result_key
        if callable(result_key):
            # RedisExpireStorage stores each value under its own key.
            target = result_key(key)
            if self.claim_ttl:
                return bool(self._safe(conn.set, target, marker, nx=True,
                                       ex=int(self.claim_ttl)))
            return bool(self._safe(conn.set, target, marker, nx=True))
        # RedisStorage stores results as fields of one hash.
        return bool(self._safe(conn.hsetnx, result_key, key, marker))

    def _lock_for(self, key):
        # Guard creation so two threads always get the very same lock object
        # for a given key (otherwise the per-key mutual exclusion silently
        # breaks and duplicate execution becomes possible).
        with self._lock:
            lock = self._claim_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._claim_locks[key] = lock
            return lock

    def _try_claim(self, data):
        """Return True if this message is not already being processed.

        Two layers prevent duplicate execution:

        * a per-message threading lock makes the check-and-set atomic between
          threads in one process;
        * each backend claim is written with an atomic conditional SET (Redis
          SETNX/HSETNX) so separate worker processes sharing the two Redis
          instances also serialise on the server.

        A reclaimed backend claim (after a worker death) allows the message to
        be claimed again.
        """
        key = self._claim_key(data)
        identity = self.identity(data)
        with self._lock_for(key):
            self._sweep_claims()
            # Reject a twin whose original execution is still in flight, even
            # if its backend claim was already released between two pops.
            if identity in self._inflight_identities:
                return False
            if key in self._claims:
                if any(self._safe(side.has_data_for_key, key)
                       for side in self.sides):
                    return False
                self._claims.pop(key, None)
            marker = b'%f' % time.time()
            claimed = []
            try:
                for side in self.sides:
                    atomically = self._atomic_remote_claim(side, key, marker)
                    if atomically is None:
                        # Memory/other backend: hold the shared guard across
                        # both the existence check and the conditional write.
                        with self._memory_claim_lock:
                            if self._safe(side.has_data_for_key, key):
                                ok = False
                            else:
                                ok = self._put_claim(side, key, marker)
                    else:
                        ok = atomically
                    if not ok:
                        return False
                    claimed.append(side)
            finally:
                # Roll back a partial claim so a failed attempt never leaves a
                # half-held message.
                if len(claimed) != len(self.sides):
                    for side in claimed:
                        self._safe(side.delete_data, key)
            self._claims[key] = time.monotonic()
            if identity not in self._inflight_identities:
                self._inflight_identities.add(identity)
                self._inflight_order.append(identity)
                while len(self._inflight_order) > self.max_inflight:
                    self._inflight_identities.discard(
                        self._inflight_order.popleft())
            return True

    def _remove_duplicate(self, side, data):
        """Best-effort removal of the same message from the other queue."""
        conn = getattr(side, 'conn', None)
        queue_key = getattr(side, 'queue_key', None)
        if conn is not None and queue_key is not None:
            try:
                if getattr(side, 'priority', False):
                    # Priority queues store a timestamp-prefixed member.
                    for member in self._safe(conn.zrange, queue_key, 0, -1):
                        if member[8:] == data:
                            self._safe(conn.zrem, queue_key, member)
                            return
                else:
                    self._safe(conn.lrem, queue_key, 1, data)
                    return
            except Exception as exc:
                self.record('side_error', side=self._side_name(side),
                            error=type(exc).__name__)
            return
        # Non-Redis backend: mutate the underlying heap atomically under a
        # per-side lock so concurrent removals never re-enqueue copies.
        with self._queue_locks[id(side)]:
            queue = getattr(side, '_queue', None)
            if queue is not None:
                side._queue[:] = [entry for entry in queue
                                  if entry[2] != data]
                heapq.heapify(side._queue)
                return
            items = self._safe(side.enqueued_items)
            if data not in items:
                return
            remaining = [item for item in items if item != data]
            self._safe(side.flush_queue)
            for item in remaining:
                self._side_enqueue(side, item, None)

    def release_claim(self, data):
        """Release the in-flight claim once a task has finished executing.

        The identity stays in :attr:`_inflight_identities`; re-delivery of a
        terminal task is then blocked by its confirmation marker (see
        :meth:`dequeue`), while a retrying task has no marker and may run again
        once :meth:`discard_inflight` is called on its re-queue path.
        """
        key = self._claim_key(data)
        with self._lock:
            self._claims.pop(key, None)
            self._claim_locks.pop(key, None)
            for side in self.sides:
                self._safe(side.delete_data, key)

    def discard_inflight(self, data):
        """Allow a non-terminal task (retry / deferred gate) to run again."""
        identity = self.identity(data)
        with self._lock:
            self._inflight_identities.discard(identity)

    def _side_dequeue(self, side):
        if getattr(side, 'conn', None) is not None:
            return self._safe(side.dequeue)  # Redis pop is atomic.
        with self._queue_locks[id(side)]:
            return self._safe(side.dequeue)

    def _is_terminal(self, data):
        # A message whose task already reached a confirmed terminal state must
        # not be executed again. Terminal markers are only written on final
        # completion/failure, so a task still retrying is never suppressed.
        try:
            task_id = self.identity(data)
        except Exception:
            return False
        return self.has_data_for_key(_CONFIRM_PREFIX + task_id)

    def dequeue(self):
        """
        Pop from either queue, round-robin, de-duplicating messages that exist
        on both sides. Emulates a blocking pop by polling so both queues are
        always serviced.
        """
        deadline = time.monotonic() + self.poll_interval
        while True:
            for offset in range(2):
                index = (self._cursor + offset) % 2
                side = self.sides[index]
                data = self._side_dequeue(side)
                if data is None:
                    continue
                # Drop any lingering copy of a task that already reached a
                # confirmed terminal state rather than executing it twice.
                if self._is_terminal(data):
                    self._remove_duplicate(self.sides[1 - index], data)
                    self.record('dequeue_terminal', side=SIDES[index])
                    continue
                if self._try_claim(data):
                    with self._lock:
                        self._cursor = 1 - index
                    # Drop the twin on the other queue so it is not popped and
                    # discarded on every subsequent poll.
                    self._remove_duplicate(self.sides[1 - index], data)
                    self.record('dequeue', side=SIDES[index])
                    return data
                # Already claimed locally: this is the twin on the other side.
                self._remove_duplicate(side, data)
                self.record('dequeue_dedup', side=SIDES[index])
            if self.blocking and time.monotonic() < deadline:
                time.sleep(min(0.05, self.poll_interval))
                continue
            return None

    def queue_size(self):
        return sum(self._safe(side.queue_size) for side in self.sides)

    def enqueued_items(self, limit=None):
        seen, accum = set(), []
        for side in self.sides:
            for item in self._safe(side.enqueued_items, limit):
                if item not in seen:
                    seen.add(item)
                    accum.append(item)
                    if limit and len(accum) >= limit:
                        return accum
        return accum

    def flush_queue(self):
        for side in self.sides:
            self._safe(side.flush_queue)

    # -- schedule ----------------------------------------------------------

    def add_to_schedule(self, data, ts):
        if self._state == ACTIVE:
            self._safe(self.old.add_to_schedule, data, ts)
        else:
            for side in self.sides:
                self._safe(side.add_to_schedule, data, ts)

    def read_schedule(self, ts):
        seen, accum = set(), []
        for side in self.sides:
            for item in self._safe(side.read_schedule, ts):
                if item not in seen:
                    seen.add(item)
                    accum.append(item)
        return accum

    def schedule_size(self):
        return sum(self._safe(side.schedule_size) for side in self.sides)

    def scheduled_items(self, limit=None):
        seen, accum = set(), []
        for side in self.sides:
            for item in self._safe(side.scheduled_items, limit):
                if item not in seen:
                    seen.add(item)
                    accum.append(item)
        return accum

    def flush_schedule(self):
        for side in self.sides:
            self._safe(side.flush_schedule)

    # -- data / results ----------------------------------------------------

    def _read_fallback(self, method_name, key, backfill=True):
        """Read from the active side, falling back to the standby side.
        Returns ``(value, origin)``; origin is None when neither side holds
        the key. When ``backfill`` is set, a standby-side value is copied to
        the active side so subsequent reads are local."""
        active = self._active()
        standby = self._standby()
        value = self._safe(getattr(active, method_name), key)
        if value is not EmptyData:
            return value, SIDES[self._active_index()]
        value = self._safe(getattr(standby, method_name), key)
        if value is EmptyData:
            return EmptyData, None
        if backfill:
            # Back-fill so the next read is local and the two sides converge.
            self._safe(active.put_data, key, value)
        return value, SIDES[1 - self._active_index()]

    def put_data(self, key, value, is_result=False):
        if self._state == ACTIVE:
            self._safe(self.old.put_data, key, value, is_result)
        else:
            for side in self.sides:
                self._safe(side.put_data, key, value, is_result)

    def peek_data(self, key):
        value, origin = self._read_fallback('peek_data', key)
        if origin is not None:
            self.record('read', key=key, side=origin, destructive=False)
        return value

    def peek_many(self, keys):
        active = self._active()
        standby = self._standby()
        found = self._safe(active.peek_many, keys)
        missing = [key for key in keys if key not in found]
        for key in missing:
            value = self._safe(standby.peek_data, key)
            if value is not EmptyData:
                found[key] = value
                self._safe(active.put_data, key, value)
                self.record('read', key=key,
                            side=SIDES[1 - self._active_index()],
                            destructive=False)
        return found

    def pop_data(self, key):
        # During the cutover window a result must survive a read on either
        # side, so reads are non-destructive until the old side is drained.
        if self._state in (DUAL_WRITE, CUTOVER):
            value, origin = self._read_fallback('peek_data', key)
            if origin is not None:
                self.record('read', key=key, side=origin, destructive=False,
                            preserved=True)
            return value
        # Once drained, a pop must be destructive on *both* sides: read without
        # back-filling, then make sure neither side retains the key.
        value, origin = self._read_fallback('pop_data', key, backfill=False)
        if origin is not None:
            self._safe(self._active().delete_data, key)
            self.record('read', key=key, side=origin, destructive=True)
        return value

    def delete_data(self, key):
        ok = False
        for side in self.sides:
            ok = bool(self._safe(side.delete_data, key)) or ok
        return ok

    def has_data_for_key(self, key):
        return any(self._safe(side.has_data_for_key, key)
                   for side in self.sides)

    def wait_result(self, key, timeout=None, backoff=1.15, max_delay=1.0):
        deadline = None if timeout is None else time.monotonic() + timeout
        delay = 0.05
        while True:
            if self.has_data_for_key(key):
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(min(delay, max_delay))
            delay *= backoff

    def put_if_empty(self, key, value, ttl=None):
        # Only claim empty when neither side holds the key, then write both.
        if self.has_data_for_key(key):
            return False
        if self._state == ACTIVE:
            return self._put_claim(self.old, key, value) if ttl is None else \
                self._safe(self.old.put_if_empty, key, value, ttl)
        results = []
        for side in self.sides:
            try:
                results.append(self._safe(side.put_if_empty, key, value, ttl))
            except NotImplementedError:
                results.append(self._safe(side.put_if_empty, key, value))
        return any(results)

    def incr(self, key, amount=1):
        if self._state == ACTIVE:
            return self._safe(self.old.incr, key, amount)
        # Increment each side independently so both converge on the same total
        # rather than one side blindly overwriting a possibly newer value.
        first = None
        for side in self.sides:
            value = self._safe(side.incr, key, amount)
            if first is None:
                first = value
        return first

    def delete_counter(self, key):
        ok = False
        for side in self.sides:
            ok = bool(self._safe(side.delete_counter, key)) or ok
        return ok

    def result_store_size(self):
        return max(self._safe(side.result_store_size) for side in self.sides)

    def result_items(self):
        merged = {}
        for side in self.sides:
            merged.update(self._safe(side.result_items))
        return merged

    def flush_results(self):
        for side in self.sides:
            self._safe(side.flush_results)

    def flush_counters(self):
        for side in self.sides:
            self._safe(side.flush_counters)

    def flush_all(self):
        for side in self.sides:
            self._safe(side.flush_all)
        with self._lock:
            self._claims.clear()
            self._inflight_identities.clear()
            self._inflight_order.clear()
            self._claim_locks.clear()

    def close(self):
        for side in self.sides:
            close = getattr(side, 'close', None)
            if close is not None:
                close()

    # -- cutover bookkeeping primitives -----------------------------------

    def confirm_terminal(self, task_id, payload=b'1', ttl=None):
        """Write an immutable terminal marker for a task, on both sides."""
        return self.put_if_empty(_CONFIRM_PREFIX + task_id, payload, ttl)

    def is_confirmed(self, task_id):
        return self.has_data_for_key(_CONFIRM_PREFIX + task_id)

    def bind_gate(self, parent_id, child_id):
        """Record that child_id is a pipeline stage after parent_id."""
        self.put_data(_GATE_PREFIX + child_id, parent_id.encode('utf8'))

    def gate_parent(self, child_id):
        value = self.peek_data(_GATE_PREFIX + child_id)
        if value is EmptyData:
            return None
        return value.decode('utf8')

    def record_retry(self, child_id, reason):
        key = _RETRY_PREFIX + child_id
        count = self.incr(key, 1)
        self.record('gate_retry', task=child_id, reason=reason, attempt=count)
        return count


class CutoverHuey(Huey):
    """
    Huey whose second pipeline stage only starts once the corresponding first
    stage has a confirmed terminal value, across a dual-backend cutover.
    """

    def __init__(self, *args, old_storage=None, new_storage=None,
                 storage=None, gate_retry_delay=0.2, gate_max_wait=30.0,
                 **kwargs):
        if storage is None:
            if old_storage is None or new_storage is None:
                raise ConfigurationError(
                    'CutoverHuey requires old_storage and new_storage (or a '
                    'pre-built DualStorage via storage=).')
            # A default identity is enough for construction; it is replaced by
            # the task-id extractor once the serializer exists.
            storage = DualStorage(old_storage, new_storage,
                                  name=kwargs.get('name', 'huey'))
        elif not isinstance(storage, DualStorage):
            raise ConfigurationError('storage must be a DualStorage instance.')
        # The base Huey initializer calls create_storage() before any of our
        # own attributes exist, so the facade must be attached first.
        self.storage = storage
        super(CutoverHuey, self).__init__(*args, **kwargs)
        # Reuse the configured serializer for collision-free de-dup.
        self.storage.identity = lambda data: self._message_identity(
            data, self.serializer)
        self.gate_retry_delay = gate_retry_delay
        self.gate_max_wait = gate_max_wait
        self._signal.connect(self._on_terminal, S.SIGNAL_COMPLETE)
        self._signal.connect(self._on_terminal, S.SIGNAL_ERROR)

    # Storage is injected, so skip the default construction path.
    def create_storage(self):
        return getattr(self, 'storage', None)

    @staticmethod
    def _message_identity(data, serializer=None):
        # The task id is the first field of the serialized Message. Reading it
        # directly gives a collision-free de-dup identity; fall back to a hash
        # if a payload is not a Huey message.
        try:
            if serializer is None:
                from huey.serializer import Serializer
                serializer = Serializer()
            return serializer.deserialize(data).id
        except Exception:
            return hashlib.sha1(data).hexdigest()

    def _on_terminal(self, signal, task, *args, **kwargs):
        if signal == S.SIGNAL_ERROR and task.retries:
            return  # A retried error is not a terminal state.
        if isinstance(task, PeriodicTask):
            return
        self.storage.confirm_terminal(task.id)
        self.storage.record('terminal', task=task.id, signal=signal)

    def enqueue(self, task):
        result = super(CutoverHuey, self).enqueue(task)
        # Bind every pipeline edge so each child can wait on its parent.
        head = task
        while head is not None:
            if head.on_complete is not None:
                self.storage.bind_gate(head.id, head.on_complete.id)
            head = head.on_complete
        return result

    def execute(self, task, timestamp=None):
        parent_id = self.storage.gate_parent(task.id)
        if parent_id is not None and not self.storage.is_confirmed(parent_id):
            attempt = self.storage.record_retry(task.id, 'parent_unconfirmed')
            waited = attempt * self.gate_retry_delay
            if waited >= self.gate_max_wait:
                # Surface a visible, terminal failure instead of looping.
                self.storage.record('gate_exhausted', task=task.id,
                                    parent=parent_id, attempt=attempt)
                self.storage.release_claim(self.serialize_task(task))
                raise ConfigurationError(
                    'stage task %s gave up waiting for confirmed parent %s '
                    'after %s attempts' % (task.id, parent_id, attempt))
            # The task goes back to the schedule rather than being processed,
            # so its in-flight claim must be freed before re-enqueue.
            payload = self.serialize_task(task)
            self.storage.release_claim(payload)
            self.storage.discard_inflight(payload)
            eta = self._get_timestamp() + datetime.timedelta(
                seconds=self.gate_retry_delay)
            self._requeue_with_eta(task, eta)
            return

        try:
            return super(CutoverHuey, self).execute(task, timestamp)
        finally:
            self.storage.release_claim(self.serialize_task(task))

    def _requeue_task(self, task, timestamp, retry_eta=None):
        # A retry is not terminal: let the same task id run again when the
        # re-queued message is dequeued.
        self.storage.discard_inflight(self.serialize_task(task))
        return super(CutoverHuey, self)._requeue_task(
            task, timestamp, retry_eta)

    def _requeue_with_eta(self, task, eta):
        original = task.eta
        task.eta = eta
        try:
            self.add_schedule(task)
        finally:
            task.eta = original
