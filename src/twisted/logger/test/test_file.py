# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Test cases for L{twisted.logger._file}.
"""

from __future__ import annotations

from io import BytesIO, StringIO
from types import TracebackType
from typing import IO, Any, AnyStr, cast

from zope.interface.exceptions import BrokenMethodImplementation
from zope.interface.verify import verifyObject

from twisted.python.failure import Failure
from twisted.trial.unittest import TestCase
from .._file import FileLogObserver, textFileLogObserver
from .._interfaces import ILogObserver


class FileLogObserverTests(TestCase):
    """
    Tests for L{FileLogObserver}.
    """

    def test_interface(self) -> None:
        """
        L{FileLogObserver} is an L{ILogObserver}.
        """
        with StringIO() as fileHandle:
            observer = FileLogObserver(fileHandle, lambda e: str(e))
            try:
                verifyObject(ILogObserver, observer)
            except BrokenMethodImplementation as e:
                self.fail(e)

    def test_observeWritesBytes(self) -> None:
        """
        L{FileLogObserver} encodes text as UTF-8 when the output file is binary.
        """
        with BytesIO() as fileHandle:
            observer = FileLogObserver(fileHandle, lambda _: "Hello World")
            self.assertEqual(observer._encoding, "utf-8")
            event = dict(x=1)
            observer(event)
            self.assertEqual(fileHandle.getvalue(), b"Hello World")

    def test_observeWrites(self) -> None:
        """
        L{FileLogObserver} writes to the given file when it observes events.
        """
        with StringIO() as fileHandle:
            observer = FileLogObserver(fileHandle, lambda e: str(e))
            event = dict(x=1)
            observer(event)
            self.assertEqual(fileHandle.getvalue(), str(event))

    def _test_observeWrites(self, what: str | None, count: int) -> None:
        """
        Verify that observer performs an expected number of writes when the
        formatter returns a given value.

        @param what: the value for the formatter to return.
        @param count: the expected number of writes.
        """
        with DummyFile() as fileHandle:
            observer = FileLogObserver(cast(IO[Any], fileHandle), lambda e: what)
            event = dict(x=1)
            observer(event)
            self.assertEqual(fileHandle.writes, count)

    def test_observeWritesNone(self) -> None:
        """
        L{FileLogObserver} does not write to the given file when it observes
        events and C{formatEvent} returns L{None}.
        """
        self._test_observeWrites(None, 0)

    def test_observeWritesEmpty(self) -> None:
        """
        L{FileLogObserver} does not write to the given file when it observes
        events and C{formatEvent} returns C{""}.
        """
        self._test_observeWrites("", 0)

    def test_observeFlushes(self) -> None:
        """
        L{FileLogObserver} calles C{flush()} on the output file when it
        observes an event.
        """
        with DummyFile() as fileHandle:
            observer = FileLogObserver(cast(IO[Any], fileHandle), lambda e: str(e))
            event = dict(x=1)
            observer(event)
            self.assertEqual(fileHandle.flushes, 1)


class TextFileLogObserverTests(TestCase):
    """
    Tests for L{textFileLogObserver}.
    """

    def test_returnsFileLogObserver(self) -> None:
        """
        L{textFileLogObserver} returns a L{FileLogObserver}.
        """
        with StringIO() as fileHandle:
            observer = textFileLogObserver(fileHandle)
            self.assertIsInstance(observer, FileLogObserver)

    def test_outFile(self) -> None:
        """
        Returned L{FileLogObserver} has the correct outFile.
        """
        with StringIO() as fileHandle:
            observer = textFileLogObserver(fileHandle)
            self.assertIs(observer._outFile, fileHandle)

    def test_timeFormat(self) -> None:
        """
        Returned L{FileLogObserver} has the correct outFile.
        """
        with StringIO() as fileHandle:
            observer = textFileLogObserver(fileHandle, timeFormat="%f")
            observer(dict(log_format="XYZZY", log_time=112345.6))
            self.assertEqual(fileHandle.getvalue(), "600000 [-#-] XYZZY\n")

    def test_observeFailure(self) -> None:
        """
        If the C{"log_failure"} key exists in an event, the observer appends
        the failure's traceback to the output.
        """
        with StringIO() as fileHandle:
            observer = textFileLogObserver(fileHandle)

            try:
                1 / 0
            except ZeroDivisionError:
                failure = Failure()

            event = dict(log_failure=failure)
            observer(event)
            output = fileHandle.getvalue()
            self.assertTrue(
                output.split("\n")[1].startswith("\tTraceback "), msg=repr(output)
            )

    def test_observeFailureThatRaisesInGetTraceback(self) -> None:
        """
        If the C{"log_failure"} key exists in an event, and contains an object
        that raises when you call its C{getTraceback()}, then the observer
        appends a message noting the problem, instead of raising.
        """
        with StringIO() as fileHandle:
            observer = textFileLogObserver(fileHandle)
            event = dict(log_failure=object())  # object has no getTraceback()
            observer(event)
            output = fileHandle.getvalue()
            expected = "(UNABLE TO OBTAIN TRACEBACK FROM EVENT)"
            self.assertIn(expected, output)


class DummyFile:
    """
    File that counts writes and flushes.
    """

    def __init__(self) -> None:
        self.writes = 0
        self.flushes = 0

    def write(self, data: AnyStr) -> None:
        """
        Write data.

        @param data: data
        """
        self.writes += 1

    def flush(self) -> None:
        """
        Flush buffers.
        """
        self.flushes += 1

    def __enter__(self) -> DummyFile:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool | None:
        pass


def writeHandles(test: TestCase) -> tuple[IO[str], str]:
    """
    Create a real file for C{test} and return a writable handle and its path.
    """
    path = test.mktemp()
    handle = open(path, "w")
    test.addCleanup(handle.close)
    return handle, path


class RealFileQueueTests(TestCase):
    """
    Tests for the queued writer used when L{FileLogObserver} writes a real
    file.
    """

    def test_realFileIsQueued(self) -> None:
        """
        A text file backed by a real descriptor is written through a queue, so
        the call does not perform the write inline.
        """
        handle, path = writeHandles(self)
        observer = textFileLogObserver(handle)
        self.assertIsNotNone(observer._queue)
        observer({"log_format": "record", "log_time": 0.0})
        self.assertEqual(observer.receivedSequence, 1)
        self.assertTrue(observer.flush(10.0))
        self.assertEqual(observer.confirmedSequence, 1)
        self.assertIn("record", open(path).read())

    def test_inMemoryStreamIsSynchronous(self) -> None:
        """
        In-memory streams keep their synchronous, immediately visible
        behaviour.
        """
        fileHandle = StringIO()
        observer = textFileLogObserver(fileHandle)
        self.assertIsNone(observer._queue)
        observer({"log_format": "record"})
        self.assertEqual(fileHandle.getvalue(), "- [-#-] record\n")

    def test_noDuplicateRecords(self) -> None:
        """
        Every accepted record appears exactly once in the file.
        """
        handle, path = writeHandles(self)
        observer = textFileLogObserver(handle)
        for i in range(1000):
            observer({"log_format": "record {n}", "log_time": 0.0, "n": i})
        self.assertTrue(observer.flush(15.0))
        handle.flush()
        lines = [line for line in open(path) if "record" in line]
        self.assertEqual(len(lines), 1000)
        numbers = [int(line.rsplit(" ", 1)[1]) for line in lines]
        self.assertEqual(numbers, list(range(1000)))


    def test_flushReportsFailureInsteadOfBlockingForever(self) -> None:
        """
        If the destination never becomes available, C{flush} reports failure
        after its timeout while keeping the records queued.
        """
        handle, path = writeHandles(self)
        observer = textFileLogObserver(handle)

        def neverWrite(data: str) -> None:
            import time

            time.sleep(60.0)

        handle.write = neverWrite  # type: ignore[method-assign]
        observer({"log_format": "record", "log_time": 0.0})
        self.assertEqual(observer.flush(0.1), False)
        self.assertEqual(observer.confirmedSequence, 0)
        self.assertEqual(observer.pendingSequence, 1)
        observer.stopNow(0.1)


class ArchiveRecoveryTests(TestCase):
    """
    Behavioural tests for a stalled archive output alongside a healthy one.
    """

    def test_fastOutputUnaffectedByStalledArchive(self) -> None:
        """
        While an archive's destination is stalled, records for a healthy
        output are still accepted immediately and confirmed, and the archive
        catches up once it becomes available.
        """
        archiveHandle, archivePath = writeHandles(self)
        fastHandle, fastPath = writeHandles(self)

        archive = textFileLogObserver(archiveHandle)
        fast = textFileLogObserver(fastHandle)

        # Stall the archive by making its destination block.
        import threading

        gate = threading.Event()
        gate.clear()
        realWrite = archiveHandle.write

        def stalledWrite(data: str) -> None:
            gate.wait(10.0)
            realWrite(data)

        archiveHandle.write = stalledWrite  # type: ignore[method-assign]

        for i in range(1, 101):
            event = {"log_format": "order {n}", "log_time": 0.0, "n": i}
            fast(event)
            archive(event)

        self.assertTrue(fast.flush(2.0))
        self.assertEqual(fast.confirmedSequence, 100)
        self.assertLess(archive.confirmedSequence, 100)

        gate.set()
        self.assertTrue(archive.flush(30.0))
        self.assertEqual(archive.confirmedSequence, 100)

        fastHandle.flush()
        archiveHandle.flush()
        fastNumbers = [
            int(line.rsplit(" ", 1)[1]) for line in open(fastPath) if "order" in line
        ]
        archiveNumbers = [
            int(line.rsplit(" ", 1)[1])
            for line in open(archivePath)
            if "order" in line
        ]
        self.assertEqual(fastNumbers, list(range(1, 101)))
        self.assertEqual(archiveNumbers, list(range(1, 101)))
