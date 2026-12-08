# -*- test-case-name: twisted.logger.test.test_threaded -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Log observer that performs potentially blocking work outside the reactor.

L{LogPublisher} forwards every event to every observer inline.  A
L{FileLogObserver} writing to a slow destination therefore blocks the thread
that emitted the event, which for most applications is the reactor thread.  The
observer in this module keeps the destination registered, but turns the actual
write into queued work performed on a dedicated thread.

The queue is lossless by default: an observer can be disconnected or
unavailable for a while without losing events that were already accepted.  The
number of events held in memory is bounded by C{maxPendingBytes}; when that
budget is exhausted, older events are serialized to an anonymous temporary file
and are replayed in order when the destination catches up.
"""

from __future__ import annotations

import pickle
import sys
import tempfile
from collections import deque
from struct import pack, unpack
from threading import Condition, Thread, current_thread
from time import monotonic
from typing import IO, Deque, NamedTuple

from zope.interface import implementer

from twisted.python.failure import Failure
from twisted.python.runtime import platform

from ._interfaces import ILogObserver, LogEvent

_DEFAULT_MAX_PENDING_BYTES = 8 * 1024 * 1024
_DEFAULT_FLUSH_INTERVAL = 0.01
_DEFAULT_ERROR_BACKOFF = 0.1
_RECORD_HEADER = "<Q"

#: The largest single record the overflow file will attempt to serialize.
_MAX_SPOOL_RECORD = 64 * 1024 * 1024


class _QueuedEvent(NamedTuple):
    """
    An event and the sequence number that was assigned when it was accepted.

    Sequence numbers are 1-based and contiguous.  C{receivedSequence} is the
    highest sequence number accepted and C{confirmedSequence} is the highest
    sequence number whose destination call has returned successfully.
    """

    sequence: int
    event: LogEvent
    size: int


def _estimateSize(value: object, depth: int = 0) -> int:
    """
    Estimate the memory consumed by an object, following containers a little.

    This is deliberately approximate.  It only has to be good enough to keep
    the in-memory queue under the configured budget; underestimating merely
    spills a little earlier than strictly necessary.
    """
    size = sys.getsizeof(value)
    if depth >= 3:
        return size
    if isinstance(value, dict):
        for key, item in value.items():
            size += _estimateSize(key, depth + 1)
            size += _estimateSize(item, depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            size += _estimateSize(item, depth + 1)
    return size


def _pickleSafeEvent(event: LogEvent) -> LogEvent:
    """
    Return an event that can be serialized with L{pickle}.

    Some objects that are legal in a log event (loggers, sources, arbitrary
    application objects) cannot be pickled.  The copy made for disk overflow
    drops the mutable logger/source metadata and replaces individual
    unserializable values with their representation so that the event can
    still be replayed.  Formatting keys and the application's own fields,
    which are normally simple values, are preserved.

    @param event: A log event that could not be pickled as-is.

    @return: A picklable event dictionary.
    """
    safe: LogEvent = {}
    for key, value in event.items():
        if key in ("log_logger", "log_source"):
            continue
        try:
            pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL)
        except Exception:
            try:
                safe[key] = repr(value)
            except Exception:
                safe[key] = "<unrepresentable>"
        else:
            safe[key] = value
    return safe


@implementer(ILogObserver)
class ThreadedLogObserver:
    """
    An L{ILogObserver} that forwards events to another observer on a thread.

    Calls to this observer never touch the wrapped observer; they only copy the
    event dictionary and append it to a queue.  A single worker thread consumes
    the queue in first-in, first-out order.  Consequently a destination that
    blocks, fails, or is disconnected can delay only this observer, not the
    thread that emitted the event.

    Events are never silently discarded while consuming.  If a destination
    raises an exception, the event stays at the head of the queue and is retried
    with C{errorBackoff} between attempts.  A permanently failing destination
    therefore retains events (spilling them to disk as needed) until it
    succeeds or the observer is stopped.

    @ivar receivedSequence: The number of events accepted from the publisher.
        Each accepted event has a unique, contiguous, 1-based sequence number.

    @ivar confirmedSequence: The number of events for which the wrapped
        observer has returned successfully.  This is the actual persistence
        boundary for this output: events with a sequence number less than or
        equal to this value have been handed to the destination and their
        writes have completed.

    @ivar pendingBytes: An estimate of the memory currently occupied by events
        waiting in memory.

    @ivar lastFailure: The most recent L{Failure} raised by the wrapped
        observer, if any, or L{None}.
    """

    def __init__(
        self,
        observer: ILogObserver,
        *,
        maxPendingBytes: int = _DEFAULT_MAX_PENDING_BYTES,
        flushInterval: float = _DEFAULT_FLUSH_INTERVAL,
        errorBackoff: float = _DEFAULT_ERROR_BACKOFF,
        spillDirectory: str | None = None,
        threadName: str = "twisted.logger.ThreadedLogObserver",
    ) -> None:
        """
        Create a threaded observer.

        @param observer: The observer to call from the worker thread.

        @param maxPendingBytes: The approximate maximum number of bytes of
            events to keep in memory before spilling old events to disk.  The
            estimate is updated as events are accepted and re-calculated for
            events read back from the overflow file, so a backlog larger than
            this budget can temporarily hold a few events beyond it.  A value
            of C{0} spools every event.

        @param flushInterval: How long the worker may sleep when the queue is
            empty.  This bounds the latency of a newly queued event when the
            destination is otherwise idle.  It does not affect a busy worker.

        @param errorBackoff: How long to wait before retrying an event whose
            destination call raised an exception.

        @param spillDirectory: The directory in which the anonymous overflow
            file is created.  L{None} uses the operating system temporary
            directory.  Use a fast local filesystem when the wrapped
            destination itself lives on slow storage.

        @param threadName: The name of the worker thread.
        """
        if not platform.supportsThreads():
            raise RuntimeError("threads are not available on this platform")
        if maxPendingBytes < 0:
            raise ValueError("maxPendingBytes must not be negative")
        # A non-empty in-memory queue is required to make progress at all; a
        # budget of zero therefore means "spool as much as possible", keeping
        # at most the single event currently being considered.

        if flushInterval < 0:
            raise ValueError("flushInterval must not be negative")
        if errorBackoff < 0:
            raise ValueError("errorBackoff must not be negative")

        self._observer = observer
        self._maxPendingBytes = maxPendingBytes
        self._flushInterval = flushInterval
        self._errorBackoff = errorBackoff
        self._spillDirectory = spillDirectory
        self._threadName = threadName

        self._condition = Condition()
        self._pending: Deque[_QueuedEvent] = deque()
        self._pendingBytes = 0
        self._retry: _QueuedEvent | None = None
        self._skipped = 0
        self._spoolFile: IO[bytes] | None = None
        self._spoolReadOffset = 0
        self._spoolWriteOffset = 0
        self._spoolUnread = 0

        self._receivedSequence = 0
        self._confirmedSequence = 0
        self._lastFailure: Failure | None = None
        self._retryCount = 0

        self._stopping = False
        self._abandon = False
        self._thread: Thread | None = None
        self._threadID: int | None = None

    # -- public state ---------------------------------------------------

    @property
    def receivedSequence(self) -> int:
        """
        The sequence number of the last accepted event (0 before any event).
        """
        with self._condition:
            return self._receivedSequence

    @property
    def confirmedSequence(self) -> int:
        """
        The last sequence number whose destination call completed.
        """
        with self._condition:
            return self._confirmedSequence

    @property
    def pendingSequence(self) -> int:
        """
        The number of accepted events not yet confirmed by the destination.
        """
        with self._condition:
            return self._receivedSequence - self._confirmedSequence

    @property
    def pendingBytes(self) -> int:
        """
        An estimate of the memory occupied by events waiting in memory.
        """
        with self._condition:
            return self._pendingBytes

    @property
    def lastFailure(self) -> Failure | None:
        """
        The most recent failure raised by the destination, if any.
        """
        with self._condition:
            return self._lastFailure

    @property
    def retryCount(self) -> int:
        """
        The number of destination calls that raised and were retried.
        """
        with self._condition:
            return self._retryCount

    @property
    def skippedCount(self) -> int:
        """
        The number of records abandoned by L{stopNow}.
        """
        with self._condition:
            return self._skipped

    @property
    def running(self) -> bool:
        """
        Is the worker thread alive?
        """
        thread = self._thread
        return thread is not None and thread.is_alive()

    # -- receiver side --------------------------------------------------

    def __call__(self, event: LogEvent) -> None:
        """
        Accept an event without performing destination I/O.

        The accepted event is assigned the next sequence number and made
        visible to L{receivedSequence}.  A copy of the event dictionary is
        retained, so later mutations by other observers cannot change what
        this destination eventually writes.
        """
        with self._condition:
            if self._abandon:
                raise RuntimeError("ThreadedLogObserver has been stopped")
            if self._thread is None:
                self._startWorker()
            if not self._thread.is_alive() and not self._stopping:
                raise RuntimeError("ThreadedLogObserver worker is not running")

            sequence = self._receivedSequence + 1
            self._receivedSequence = sequence
            copied = dict(event)
            queued = _QueuedEvent(sequence, copied, _estimateSize(copied))
            self._pending.append(queued)
            self._pendingBytes += queued.size
            self._spillToBudget()
            self._condition.notify_all()

    def _startWorker(self) -> None:
        """
        Create and start the worker thread.  The condition must be held.
        """
        thread = Thread(
            target=self._run,
            name=self._threadName,
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _spillToBudget(self) -> None:
        """
        Move the oldest in-memory events to the overflow file until the
        in-memory budget is respected.  The condition must be held.
        """
        while self._pendingBytes > self._maxPendingBytes and self._pending:
            queued = self._pending.popleft()
            self._pendingBytes -= queued.size
            try:
                self._appendSpool(queued)
            except Exception:
                # If the temporary file cannot be written (for example,
                # because the system temporary directory is full), keep the
                # event in memory rather than losing it.  This can temporarily
                # exceed the byte budget, but correctness (reconciliation) is
                # more important than the memory ceiling.
                self._pending.appendleft(queued)
                self._pendingBytes += queued.size
                self._lastFailure = Failure()
                break

    # -- overflow spool ---------------------------------------------

    def _appendSpool(self, queued: _QueuedEvent) -> None:
        """
        Append an event to the overflow file.  The condition must be held.
        """
        if self._spoolFile is None:
            self._spoolFile = tempfile.TemporaryFile(
                mode="w+b", prefix="twisted-log-spool-", dir=self._spillDirectory
            )
            self._spoolReadOffset = 0
            self._spoolWriteOffset = 0
            self._spoolUnread = 0

        try:
            payload = pickle.dumps(
                (queued.sequence, queued.event), protocol=pickle.HIGHEST_PROTOCOL
            )
        except Exception:
            payload = pickle.dumps(
                (queued.sequence, _pickleSafeEvent(queued.event)),
                protocol=pickle.HIGHEST_PROTOCOL,
            )

        self._spoolFile.seek(self._spoolWriteOffset)
        self._spoolFile.write(pack(_RECORD_HEADER, len(payload)))
        self._spoolFile.write(payload)
        self._spoolFile.flush()
        self._spoolWriteOffset += 8 + len(payload)
        self._spoolUnread += 1

    def _popSpool(self) -> _QueuedEvent:
        """
        Read and remove the oldest overflow event.  The condition must be held.
        """
        assert self._spoolFile is not None
        assert self._spoolUnread > 0

        self._spoolFile.seek(self._spoolReadOffset)
        header = self._spoolFile.read(8)
        if len(header) != 8:
            raise ValueError("truncated overflow record header")
        (length,) = unpack(_RECORD_HEADER, header)
        if length > _MAX_SPOOL_RECORD:
            raise ValueError(f"overflow record too large: {length}")
        payload = self._spoolFile.read(length)
        self._spoolReadOffset += 8 + length
        self._spoolUnread -= 1

        sequence, event = pickle.loads(payload)
        if self._spoolUnread == 0 and self._spoolReadOffset == self._spoolWriteOffset:
            self._spoolFile.seek(0)
            self._spoolFile.truncate(0)
            self._spoolReadOffset = 0
            self._spoolWriteOffset = 0

        return _QueuedEvent(sequence, event, _estimateSize(event))

    # -- worker --------------------------------------------------------

    def _run(self) -> None:
        """
        Consume queue entries in order until asked to stop.
        """
        self._threadID = current_thread().ident
        while True:
            with self._condition:
                while (
                    not self._abandon
                    and not self._stopping
                    and self._retry is None
                    and self._spoolUnread == 0
                    and not self._pending
                ):
                    self._condition.wait(self._flushInterval)

                if self._abandon:
                    self._dropQueue()
                    self._closeSpool()
                    return

                if self._retry is not None:
                    queued = self._retry
                    self._retry = None
                elif self._spoolUnread:
                    queued = self._popSpool()
                elif self._pending:
                    queued = self._pending.popleft()
                    self._pendingBytes -= queued.size
                elif self._stopping:
                    self._closeSpool()
                    return
                else:  # pragma: no cover - defensive
                    continue

            try:
                self._observer(queued.event)
            except BaseException:
                with self._condition:
                    self._retry = queued
                    self._lastFailure = Failure()
                    self._retryCount += 1
                    if not self._abandon:
                        self._condition.wait(self._errorBackoff)
                continue

            with self._condition:
                self._confirmedSequence = queued.sequence
                self._condition.notify_all()

    def _dropQueue(self) -> None:
        """
        Discard all queued work.  The condition must be held.
        """
        self._skipped += self._spoolUnread + len(self._pending)
        self._pending.clear()
        self._pendingBytes = 0
        self._retry = None
        self._spoolUnread = 0
        self._spoolReadOffset = 0
        self._spoolWriteOffset = 0

    def _closeSpool(self) -> None:
        """
        Close the overflow file.  The condition must be held.
        """
        spool = self._spoolFile
        self._spoolFile = None
        self._spoolUnread = 0
        self._spoolReadOffset = 0
        self._spoolWriteOffset = 0
        if spool is not None:
            try:
                spool.close()
            except OSError:
                pass

    # -- lifecycle -----------------------------------------------------

    def stop(self, timeout: float | None = None) -> bool:
        """
        Ask the worker to drain the queue and exit, then wait for it.

        Already accepted events are never discarded by this method.  If the
        destination remains unavailable for longer than C{timeout}, the worker
        stays alive (as a daemon thread) and keeps retrying; call this method
        again later, or use L{stopNow} to abandon unconfirmed events.

        @param timeout: How long to wait.  L{None} waits indefinitely.

        @return: C{True} if the queue was fully confirmed and the worker exited,
            C{False} otherwise.
        """
        with self._condition:
            self._stopping = True
            self._condition.notify_all()
            thread = self._thread

        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def stopNow(self, timeout: float | None = None) -> bool:
        """
        Stop the worker immediately, abandoning any unconfirmed events.

        This is intended for process teardown when the destination is known to
        be permanently unavailable.  Use L{stop} when events must be
        reconciled.

        @param timeout: How long to wait for a destination call that is
            currently blocked.

        @return: C{True} if the worker exited within the timeout.
        """
        with self._condition:
            self._abandon = True
            self._stopping = True
            self._condition.notify_all()
            thread = self._thread

        if thread is None:
            self._closeSpool()
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def waitUntilConfirmed(self, sequence: int, timeout: float | None = None) -> bool:
        """
        Wait until a given sequence number has been confirmed.

        @param sequence: The sequence number to wait for.

        @param timeout: The maximum number of seconds to wait, or L{None} to
            wait indefinitely.

        @return: C{True} if the boundary was reached, C{False} on timeout.
        """
        with self._condition:
            return self._waitFor(sequence, timeout)

    def waitUntilCaughtUp(self, timeout: float | None = None) -> bool:
        """
        Wait until every event accepted at the time of the call is confirmed.

        @param timeout: The maximum number of seconds to wait, or L{None} to
            wait indefinitely.

        @return: C{True} if the boundary was reached, C{False} on timeout.
        """
        with self._condition:
            return self._waitFor(self._receivedSequence, timeout)

    def _waitFor(self, sequence: int, timeout: float | None) -> bool:
        """
        Wait for C{sequence}.  The condition must be held.
        """
        deadline = None if timeout is None else monotonic() + timeout
        while self._confirmedSequence < sequence:
            if deadline is None:
                self._condition.wait()
            else:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)
        return True

    def flush(self, timeout: float | None = None) -> bool:
        """
        Wait for all accepted events to reach their destination.

        This is a synonym for L{waitUntilCaughtUp} and is named to resemble
        the C{flush} method of a file-like object.

        @param timeout: The maximum number of seconds to wait.

        @return: C{True} if the queue drained, C{False} on timeout.
        """
        return self.waitUntilCaughtUp(timeout)


def threadedFileLogObserver(
    outFile: IO[object],
    *,
    maxPendingBytes: int = _DEFAULT_MAX_PENDING_BYTES,
    flushInterval: float = _DEFAULT_FLUSH_INTERVAL,
    errorBackoff: float = _DEFAULT_ERROR_BACKOFF,
    spillDirectory: str | None = None,
    threadName: str = "twisted.logger.ThreadedLogObserver",
) -> ThreadedLogObserver:
    """
    Create a L{ThreadedLogObserver} writing classic text records to C{outFile}.

    This is the asynchronous counterpart to
    L{twisted.logger.textFileLogObserver}; it accepts the same text file objects
    and produces the same records, but the writes happen on a worker thread.

    @param outFile: A text or binary file-like object, as for
        L{twisted.logger.textFileLogObserver}.

    @param maxPendingBytes: See L{ThreadedLogObserver}.

    @param flushInterval: See L{ThreadedLogObserver}.

    @param errorBackoff: See L{ThreadedLogObserver}.

    @param spillDirectory: See L{ThreadedLogObserver}.

    @param threadName: See L{ThreadedLogObserver}.

    @return: A threaded observer wrapping a text file observer.
    """
    from ._file import textFileLogObserver

    return ThreadedLogObserver(
        textFileLogObserver(outFile),  # type: ignore[arg-type]
        maxPendingBytes=maxPendingBytes,
        flushInterval=flushInterval,
        errorBackoff=errorBackoff,
        spillDirectory=spillDirectory,
        threadName=threadName,
    )
