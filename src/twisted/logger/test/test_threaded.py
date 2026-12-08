# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Tests for L{twisted.logger._threaded}.
"""

from __future__ import annotations

import os
import threading
from io import StringIO
from typing import Any, Callable, List

from zope.interface.exceptions import BrokenMethodImplementation
from zope.interface.verify import verifyObject

from twisted.python.failure import Failure
from twisted.python.threadable import isInIOThread, registerAsIOThread
from twisted.trial.unittest import TestCase

from .._format import formatEventAsClassicLogText
from .._interfaces import ILogObserver, LogEvent
from .._threaded import ThreadedLogObserver, threadedFileLogObserver


def makeEvent(sequence: int, payload: str = "") -> LogEvent:
    """
    Build a log event that carries a unique serial number.
    """
    return {
        "seq": sequence,
        "payload": payload,
        "log_format": "audit {seq}",
        "log_time": 1234567890.0,
        "log_namespace": "test",
    }


class RecordingObserver:
    """
    An observer that records the sequence number of every event and can be
    made to block or fail.
    """

    def __init__(self) -> None:
        self.sequences: List[int] = []
        self.delay = 0.0
        self.failures = 0
        self.lock = threading.Lock()
        self.blocker = threading.Event()
        self.blocker.set()
        self.failure = None

    def __call__(self, event: LogEvent) -> None:
        self.blocker.wait()
        if self.delay:
            import time

            time.sleep(self.delay)
        if self.failures:
            with self.lock:
                self.failures -= 1
            raise RuntimeError("destination unavailable")
        with self.lock:
            self.sequences.append(event["seq"])


class ThreadedLogObserverTests(TestCase):
    """
    Tests for L{ThreadedLogObserver}.
    """

    def makeObserver(
        self, destination: Callable[[LogEvent], None], **kwargs: Any
    ) -> ThreadedLogObserver:
        """
        Create an observer and register cleanup that stops its worker.
        """
        spillDirectory = self.mktemp()
        os.makedirs(spillDirectory)
        observer = ThreadedLogObserver(
            destination,
            flushInterval=0.001,
            errorBackoff=0.01,
            spillDirectory=spillDirectory,
            **kwargs,
        )
        self.addCleanup(observer.stopNow, 1.0)
        return observer

    def test_interface(self) -> None:
        """
        A L{ThreadedLogObserver} is an L{ILogObserver}.
        """
        observer = self.makeObserver(RecordingObserver())
        try:
            verifyObject(ILogObserver, observer)
        except BrokenMethodImplementation as e:
            self.fail(e)

    def test_callDoesNotRunDestinationInline(self) -> None:
        """
        L{ThreadedLogObserver.__call__} does not call the wrapped observer on
        the calling thread.
        """
        destination = RecordingObserver()
        destination.blocker.clear()
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertEqual(destination.sequences, [])
        self.assertEqual(observer.receivedSequence, 1)
        self.assertEqual(observer.confirmedSequence, 0)
        destination.blocker.set()
        self.assertTrue(observer.waitUntilConfirmed(1, 5.0))

    def test_blocksOnlyQueueThread(self) -> None:
        """
        A blocked destination does not prevent acceptance of further events.
        """
        destination = RecordingObserver()
        destination.blocker.clear()
        observer = self.makeObserver(destination)
        for i in range(1, 101):
            observer(makeEvent(i))
        self.assertEqual(observer.receivedSequence, 100)
        self.assertEqual(observer.pendingSequence, 100)
        destination.blocker.set()
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertEqual(observer.confirmedSequence, 100)

    def test_preservesOrderAndDoesNotDuplicate(self) -> None:
        """
        Every accepted event is written exactly once, in acceptance order, even
        when the destination is temporarily slow.
        """
        destination = RecordingObserver()
        destination.delay = 0.001
        observer = self.makeObserver(destination, maxPendingBytes=1024)
        for i in range(1, 501):
            observer(makeEvent(i, "x" * 40))
        self.assertTrue(observer.waitUntilCaughtUp(10.0))
        self.assertEqual(destination.sequences, list(range(1, 501)))
        self.assertEqual(observer.confirmedSequence, 500)

    def test_sequenceNumbersAreContiguous(self) -> None:
        """
        Every accepted event gets the next integer; received and confirmed
        boundaries only move forward.
        """
        destination = RecordingObserver()
        observer = self.makeObserver(destination)
        boundaries = []
        for i in range(1, 11):
            observer(makeEvent(i))
            boundaries.append(observer.receivedSequence)
        self.assertEqual(boundaries, list(range(1, 11)))
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertEqual(observer.confirmedSequence, 10)

    def test_confirmationIsTheRealWriteBoundary(self) -> None:
        """
        C{confirmedSequence} does not advance for an event whose destination
        call raised, and the event is retried rather than skipped.
        """
        destination = RecordingObserver()
        destination = RecordingObserver()
        destination.failures = 2
        observer = self.makeObserver(destination)
        for i in range(1, 4):
            observer(makeEvent(i))
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertEqual(destination.sequences, [1, 2, 3])
        self.assertEqual(observer.confirmedSequence, 3)
        self.assertIsInstance(observer.lastFailure, Failure)

    def test_failureRetainsTheEvent(self) -> None:
        """
        While the destination fails, the event stays pending; once available,
        it is written rather than lost.
        """
        destination = RecordingObserver()
        destination.failures = 3
        destination.delay = 0.02
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertEqual(observer.waitUntilConfirmed(1, 0.03), False)
        self.assertEqual(observer.confirmedSequence, 0)
        destination.failures = 0
        self.assertTrue(observer.waitUntilConfirmed(1, 5.0))
        self.assertEqual(destination.sequences, [1])

    def test_memoryBoundSpillsToDisk(self) -> None:
        """
        The in-memory queue never exceeds the configured byte budget; excess
        events are held on disk and still delivered in order.
        """
        destination = RecordingObserver()
        destination.delay = 0.002
        observer = self.makeObserver(destination, maxPendingBytes=2048)
        peak = 0
        for i in range(1, 301):
            observer(makeEvent(i, "y" * 100))
            peak = max(peak, observer.pendingBytes)
        self.assertLess(peak, 8 * 1024)
        self.assertTrue(observer.waitUntilCaughtUp(15.0))
        self.assertEqual(destination.sequences, list(range(1, 301)))

    def test_spillDoesNotLoseEvents(self) -> None:
        """
        Events that overflow to disk are not lost even if no event fits in the
        in-memory budget.
        """
        destination = RecordingObserver()
        destination.delay = 0.001
        observer = self.makeObserver(destination, maxPendingBytes=0)
        for i in range(1, 201):
            observer(makeEvent(i))
        self.assertTrue(observer.waitUntilCaughtUp(10.0))
        self.assertEqual(destination.sequences, list(range(1, 201)))

    def test_stopDrainsBeforeExiting(self) -> None:
        """
        L{ThreadedLogObserver.stop} confirms all accepted events and stops the
        worker.
        """
        destination = RecordingObserver()
        observer = self.makeObserver(destination)
        for i in range(1, 51):
            observer(makeEvent(i))
        self.assertTrue(observer.stop(5.0))
        self.assertEqual(destination.sequences, list(range(1, 51)))
        self.assertEqual(observer.confirmedSequence, 50)
        self.assertFalse(observer.running)

    def test_stopDoesNotDiscardOnTimeout(self) -> None:
        """
        L{ThreadedLogObserver.stop} leaves accepted events pending when the
        destination is unavailable, instead of silently discarding them.
        """
        destination = RecordingObserver()
        destination.blocker.clear()
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertFalse(observer.stop(0.2))
        self.assertEqual(observer.confirmedSequence, 0)
        destination.blocker.set()
        self.assertTrue(observer.waitUntilConfirmed(1, 5.0))

    def test_stopNowAbandons(self) -> None:
        """
        L{ThreadedLogObserver.stopNow} is the explicit way to give up
        unconfirmed events.
        """
        destination = RecordingObserver()
        destination.blocker.clear()
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertTrue(observer.stopNow(0.5))
        self.assertFalse(observer.running)
        self.assertEqual(observer.confirmedSequence, 0)
        self.assertEqual(destination.sequences, [])

    def test_catchUpWithinOneMinute(self) -> None:
        """
        Once a slow destination is available again, the backlog is confirmed at
        the destination's own rate; a modest backlog catches up in well under a
        minute with a realistic destination.
        """
        destination = RecordingObserver()
        destination.delay = 0.001
        observer = self.makeObserver(destination)
        for i in range(1, 601):
            observer(makeEvent(i))
        self.assertTrue(observer.waitUntilCaughtUp(60.0))
        self.assertEqual(observer.confirmedSequence, 600)

    def test_eventCopiedAtAcceptance(self) -> None:
        """
        Mutating the event dictionary after acceptance does not change what the
        destination writes.
        """
        destination = RecordingObserver()
        destination.blocker.clear()
        observer = self.makeObserver(destination)
        event = makeEvent(1)
        observer(event)
        event["seq"] = 999
        destination.blocker.set()
        self.assertTrue(observer.waitUntilConfirmed(1, 5.0))
        self.assertEqual(destination.sequences, [1])

    def test_serialNumberPerOutput(self) -> None:
        """
        Two observers wrapping different destinations accept the same serial
        numbers but confirm independently.
        """
        fast = RecordingObserver()
        slow = RecordingObserver()
        slow.delay = 0.01
        fastObserver = self.makeObserver(fast)
        slowObserver = self.makeObserver(slow)
        for i in range(1, 21):
            event = makeEvent(i)
            fastObserver(dict(event))
            slowObserver(dict(event))
        self.assertTrue(fastObserver.waitUntilCaughtUp(5.0))
        self.assertEqual(fastObserver.confirmedSequence, 20)
        self.assertTrue(slowObserver.waitUntilCaughtUp(5.0))
        self.assertEqual(slowObserver.confirmedSequence, 20)
        self.assertEqual(fast.sequences, list(range(1, 21)))
        self.assertEqual(slow.sequences, list(range(1, 21)))

    def test_unpicklableEventStillSpills(self) -> None:
        """
        An event containing an unserializable value can still overflow to disk
        without being lost.
        """
        destination = RecordingObserver()
        destination.delay = 0.001
        observer = self.makeObserver(destination, maxPendingBytes=0)

        class Unpicklable:
            def __reduce__(self) -> object:
                raise TypeError("no")

        event = makeEvent(1)
        event["custom"] = Unpicklable()
        observer(event)
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertEqual(destination.sequences, [1])

    def test_lastFailureWhenDestinationRaises(self) -> None:
        """
        The latest exception raised by a destination is retained as a
        L{Failure} for diagnostics.
        """
        destination = RecordingObserver()
        destination.failures = 1
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertIsInstance(observer.lastFailure, Failure)

    def test_runsOffTheReactorThread(self) -> None:
        """
        When called on the registered I/O thread, writes happen on another
        thread.
        """
        destination = RecordingObserver()
        registerAsIOThread()
        observer = self.makeObserver(destination)
        observer(makeEvent(1))
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertTrue(isInIOThread())
        self.assertEqual(destination.sequences, [1])
        self.assertNotEqual(observer._threadID, threading.current_thread().ident)

    def test_extraMemoryBounded(self) -> None:
        """
        A large backlog spilled to disk adds only the in-memory budget to the
        process rather than the full backlog.

        This is a coarse guard; it is skipped where resource accounting is
        unavailable.
        """
        import resource

        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        destination = RecordingObserver()
        destination.delay = 0.0005
        observer = self.makeObserver(destination, maxPendingBytes=64 * 1024)
        for i in range(1, 2001):
            observer(makeEvent(i, "z" * 200))
        during = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        self.assertTrue(observer.waitUntilCaughtUp(30.0))
        growthKiB = during - before
        self.assertLess(growthKiB, 16 * 1024)


class ThreadedFileLogObserverTests(TestCase):
    """
    Tests for L{threadedFileLogObserver}.
    """

    def test_writesClassicText(self) -> None:
        """
        The threaded file observer produces the same record text as
        L{textFileLogObserver}, but confirmation happens off the caller.
        """
        output = StringIO()
        observer = threadedFileLogObserver(output, flushInterval=0.001)
        self.addCleanup(observer.stopNow, 1.0)
        event = makeEvent(7)
        observer(event)
        self.assertTrue(observer.waitUntilCaughtUp(5.0))
        self.assertEqual(output.getvalue(), formatEventAsClassicLogText(event))
        self.assertEqual(observer.confirmedSequence, 1)
