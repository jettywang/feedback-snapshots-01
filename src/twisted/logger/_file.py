# -*- test-case-name: twisted.logger.test.test_file -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
File log observer.
"""

from __future__ import annotations

import errno
import os
from collections.abc import Callable
from typing import IO, Any

from zope.interface import implementer

from twisted.python.compat import ioType
from twisted.python.failure import Failure
from twisted.python.runtime import platform

from ._format import formatEventAsClassicLogText, formatTime, timeFormatRFC3339
from ._interfaces import ILogObserver, LogEvent
from ._threaded import (
    _DEFAULT_MAX_PENDING_BYTES as _DEFAULT_QUEUE_BYTES,
    _DEFAULT_FLUSH_INTERVAL as _DEFAULT_QUEUE_FLUSH,
    _DEFAULT_ERROR_BACKOFF as _DEFAULT_QUEUE_BACKOFF,
    ThreadedLogObserver,
)


def _isRealFile(outFile: object) -> bool:
    """
    Is C{outFile} backed by an operating system file descriptor?

    In-memory and fake streams (C{StringIO}, C{BytesIO}, test doubles) can be
    written synchronously: they never block.  Real files, rotating log files
    and special files can, so they are candidates for a queued writer.

    @param outFile: A file-like object.

    @return: C{True} if the object exposes a valid file descriptor.
    """
    fileno = getattr(outFile, "fileno", None)
    if fileno is None:
        return False
    try:
        descriptor = fileno()
    except (AttributeError, OSError, ValueError):
        return False
    if not isinstance(descriptor, int) or descriptor < 0:
        return False
    try:
        os.fstat(descriptor)
    except OSError as e:
        return e.errno != errno.EBADF
    return True


@implementer(ILogObserver)
class QueuedFileLogObserver:
    """
    A L{FileLogObserver} whose writes happen on a worker thread.

    Events are formatted on the emitting thread and appended to a
    L{ThreadedLogObserver} queue.  A dedicated thread writes them to
    C{outFile} in order.  Consequently a slow or stalled file (for example an
    archive volume that is being repaired) delays neither the reactor nor any
    other observer.

    The queue is lossless: accepted events are retained until the underlying
    writes have returned successfully.  Memory use is bounded by
    C{maxPendingBytes}; overflow is held in an anonymous temporary file and
    replayed when the destination catches up.

    @ivar receivedSequence: The number of records accepted for this file.

    @ivar confirmedSequence: The number of records known to have been written
        and flushed.

    @ivar pendingSequence: The number of records accepted but not yet
        confirmed.
    """

    def __init__(
        self,
        outFile: IO[Any],
        formatEvent: Callable[[LogEvent], str | None],
        *,
        maxPendingBytes: int = _DEFAULT_QUEUE_BYTES,
        flushInterval: float = _DEFAULT_QUEUE_FLUSH,
        errorBackoff: float = _DEFAULT_QUEUE_BACKOFF,
        spillDirectory: str | None = None,
        threadName: str = "twisted.logger.FileLogObserver",
    ) -> None:
        self._outFile = outFile
        self._formatEvent = formatEvent
        if ioType(outFile) is not str:
            self._encoding: str | None = "utf-8"
        else:
            self._encoding = None

        self._queue = ThreadedLogObserver(
            self._write,
            maxPendingBytes=maxPendingBytes,
            flushInterval=flushInterval,
            errorBackoff=errorBackoff,
            spillDirectory=spillDirectory,
            threadName=threadName,
        )

    def __call__(self, event: LogEvent) -> None:
        text = self._formatEvent(event)
        if not text:
            return
        payload: Any
        if self._encoding is not None:
            payload = text.encode(self._encoding)
        else:
            payload = text
        self._queue({"log_text": payload})

    def _write(self, event: LogEvent) -> None:
        """
        Write one queued record.  This runs on the queue's worker thread.
        """
        self._outFile.write(event["log_text"])
        self._outFile.flush()

    @property
    def receivedSequence(self) -> int:
        return self._queue.receivedSequence

    @property
    def confirmedSequence(self) -> int:
        return self._queue.confirmedSequence

    @property
    def pendingSequence(self) -> int:
        return self._queue.pendingSequence

    @property
    def pendingBytes(self) -> int:
        return self._queue.pendingBytes

    @property
    def lastFailure(self) -> Failure | None:
        return self._queue.lastFailure

    def flush(self, timeout: float | None = None) -> bool:
        """
        Wait until every accepted record has been written to the file.

        @param timeout: The maximum number of seconds to wait.

        @return: C{True} if the backlog drained, C{False} on timeout.
        """
        return self._queue.waitUntilCaughtUp(timeout)

    def stop(self, timeout: float | None = None) -> bool:
        """
        Drain and stop the writer.  Accepted records are not discarded.
        """
        return self._queue.stop(timeout)

    close = stop

    def stopNow(self, timeout: float | None = None) -> bool:
        """
        Abandon unconfirmed records and stop the writer.
        """
        return self._queue.stopNow(timeout)


@implementer(ILogObserver)
class FileLogObserver:
    """
    Log observer that writes to a file-like object.

    Outputs with a real file descriptor are written through a
    L{QueuedFileLogObserver}; their interface is exposed on this object via
    C{receivedSequence}, C{confirmedSequence}, L{flush} and L{stop}.  In-memory
    streams (C{StringIO}, C{BytesIO} and test doubles) are written inline, as
    before, so they remain deterministic and immediately observable.
    """

    def __init__(
        self,
        outFile: IO[Any],
        formatEvent: Callable[[LogEvent], str | None],
        *,
        queueWrites: bool | None = None,
        maxPendingBytes: int | None = None,
        spillDirectory: str | None = None,
    ) -> None:
        """
        @param outFile: A file-like object.  Ideally one should be passed which
            accepts text data.  Otherwise, UTF-8 L{bytes} will be used.
        @param formatEvent: A callable that formats an event.
        @param queueWrites: Force queued writes on (L{True}) or off
            (L{False}).  L{None} queues only when the output is backed by a
            real file descriptor.
        @param maxPendingBytes: The in-memory budget for queued records.  The
            remainder is spilled to a temporary file.  Ignored when writes are
            synchronous.

        @param spillDirectory: Where the overflow file is created.  L{None}
            uses the system temporary directory.  Ignored when writes are
            synchronous.
        """
        if ioType(outFile) is not str:
            self._encoding: str | None = "utf-8"
        else:
            self._encoding = None

        self._outFile = outFile
        self.formatEvent = formatEvent

        if queueWrites is None:
            queueWrites = platform.supportsThreads() and _isRealFile(outFile)
        self._queue: QueuedFileLogObserver | None = None
        if queueWrites:
            if maxPendingBytes is None:
                maxPendingBytes = _DEFAULT_QUEUE_BYTES
            if spillDirectory is None:
                spillDirectory = self.queueSpillDirectory
            self._queue = QueuedFileLogObserver(
                outFile,
                formatEvent,
                maxPendingBytes=maxPendingBytes,
                spillDirectory=spillDirectory,
            )

    queueSpillDirectory: str | None = None

    def __call__(self, event: LogEvent) -> None:
        """
        Write event to file.

        @param event: An event.
        """
        if self._queue is not None:
            self._queue(event)
            return

        text = self.formatEvent(event)

        if text:
            if self._encoding is None:
                self._outFile.write(text)
            else:
                self._outFile.write(text.encode(self._encoding))
            self._outFile.flush()

    @property
    def receivedSequence(self) -> int:
        """
        The number of records accepted by the queued writer, or 0 when writes
        are synchronous.
        """
        return 0 if self._queue is None else self._queue.receivedSequence

    @property
    def confirmedSequence(self) -> int:
        """
        The number of records confirmed written, or 0 when writes are
        synchronous.
        """
        return 0 if self._queue is None else self._queue.confirmedSequence

    @property
    def pendingSequence(self) -> int:
        """
        The number of accepted records not yet confirmed.
        """
        return 0 if self._queue is None else self._queue.pendingSequence

    @property
    def pendingBytes(self) -> int:
        """
        An estimate of the memory held by unconfirmed records.
        """
        return 0 if self._queue is None else self._queue.pendingBytes

    @property
    def lastFailure(self) -> Failure | None:
        """
        The most recent destination failure, if any.
        """
        return None if self._queue is None else self._queue.lastFailure

    def flush(self, timeout: float | None = None) -> bool:
        """
        Wait for all accepted records to be written.

        @param timeout: The maximum number of seconds to wait.

        @return: C{True} if all records were written, C{False} on timeout (or
            when writes are synchronous).
        """
        return True if self._queue is None else self._queue.flush(timeout)

    def stop(self, timeout: float | None = None) -> bool:
        """
        Drain and stop the queued writer.

        @param timeout: The maximum number of seconds to wait.

        @return: C{True} if the writer drained and stopped.
        """
        return True if self._queue is None else self._queue.stop(timeout)

    close = stop

    def stopNow(self, timeout: float | None = None) -> bool:
        """
        Abandon unconfirmed records and stop the queued writer.

        Use this only when the destination is known to be permanently gone;
        records already accepted will not be written.

        @param timeout: The maximum number of seconds to wait.

        @return: C{True} if the writer exited.
        """
        return True if self._queue is None else self._queue.stopNow(timeout)


def textFileLogObserver(
    outFile: IO[Any], timeFormat: str | None = timeFormatRFC3339
) -> FileLogObserver:
    """
    Create a L{FileLogObserver} that emits text to a specified (writable)
    file-like object.

    @param outFile: A file-like object.  Ideally one should be passed which
        accepts text data.  Otherwise, UTF-8 L{bytes} will be used.
    @param timeFormat: The format to use when adding timestamp prefixes to
        logged events.  If L{None}, or for events with no C{"log_timestamp"}
        key, the default timestamp prefix of C{"-"} is used.

    @return: A file log observer.
    """

    def formatEvent(event: LogEvent) -> str | None:
        return formatEventAsClassicLogText(
            event, formatTime=lambda e: formatTime(e, timeFormat)
        )

    return FileLogObserver(outFile, formatEvent)
