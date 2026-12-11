# Copyright 2026 The Tornado Authors
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""In-process, event-driven support for long-polling handlers.

This module solves the classic long-polling problem without a periodic
wake-up timer. A naive handler re-checks a shared buffer on a fixed
schedule (say every 10 or 100 ms): a long schedule adds latency to every
response, while a short one wakes the event loop hundreds of times per
second for work that does not exist and keeps the process busy long
after traffic stops.

`ResultBus` instead keeps one `~asyncio.Future` per waiting request and
resolves each future exactly once, at the moment a result the request
has not seen becomes available. There are no background timers, so an
idle bus costs nothing and the event loop goes back to sleep immediately
when the load stops.

Each request carries its own opaque cursor, so results are matched to
the request that asked for them rather than broadcast to every waiter.
Cancelling a request (for example from
`.RequestHandler.on_connection_close`) removes its waiter before any
late notification can revive it.
"""

from __future__ import annotations

import collections
from collections.abc import Awaitable, Iterable
from typing import Generic, TypeVar

from tornado import ioloop
from tornado.concurrent import Future, future_set_result_unless_cancelled

_T = TypeVar("_T")

__all__ = ["ResultBus"]


class ResultBus(Generic[_T]):
    """Buffer published results and wake long-polling waiters on demand.

    Results are published with `publish` and retained in insertion order
    up to ``max_size``. Each result gets a strictly increasing sequence
    number (its cursor), starting at 1.

    A request supplies the cursor of the last result it already received
    (0 for a brand-new client). `poll` returns immediately if newer
    results are buffered, otherwise it parks the request until `publish`
    makes one available and then returns every result it has not yet
    seen.

    The bus never starts a timer. Notifications happen inside `publish`,
    and each waiter's future is resolved at most once; cancelling the
    future detaches the waiter so a later `publish` cannot bring it back.
    """

    def __init__(self, max_size: int = 1000) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self.max_size = max_size
        # Monotonic sequence number of the most recently published result.
        self._cursor = 0
        self._results: collections.deque[tuple[int, _T]] = collections.deque()
        # One future per parked request, mapped to the cursor it asked
        # about. Futures identify waiters by object identity, so two
        # requests sharing a cursor still get separate entries.
        self._waiters: dict[Future[int], int] = {}

    def qsize(self) -> int:
        """Return the number of results currently buffered."""
        return len(self._results)

    def take(self, cursor: int) -> tuple[int, list[_T]]:
        """Return every buffered result newer than ``cursor``.

        The pair is ``(new_cursor, results)`` where ``new_cursor`` is the
        sequence number of the last returned result (equal to ``cursor``
        when there is nothing new) and ``results`` is in publication
        order. Unlike `wait`, this never blocks; it is the synchronous
        counterpart used to drain already-available results.
        """
        results: list[_T] = []
        new_cursor = cursor
        for entry_cursor, result in self._results:
            if entry_cursor > cursor:
                results.append(result)
                new_cursor = entry_cursor
        return new_cursor, results

    def _result_after(self, cursor: int) -> tuple[int, _T] | None:
        for entry in self._results:
            if entry[0] > cursor:
                return entry
        return None

    def _wake_ready_waiters(self) -> None:
        if not self._waiters:
            return
        for waiter, cursor in list(self._waiters.items()):
            if waiter.done():
                # Cancelled while waiting; its done-callback drops it.
                self._waiters.pop(waiter, None)
                continue
            if self._result_after(cursor) is None:
                continue
            # Resolve with the freshest cursor available. The awaiting
            # handler re-drains from its original cursor via take(), so
            # the result that triggered the wake is never skipped.
            self._waiters.pop(waiter, None)
            future_set_result_unless_cancelled(waiter, self._cursor)

    def wait(self, cursor: int) -> Awaitable[int]:
        """Wait until a result newer than ``cursor`` exists.

        Resolves to the freshest sequence number currently published
        (always greater than ``cursor``). This is a low-level wake-up
        signal; most callers should use `poll`, which also collects the
        pending results. If a suitable result is already buffered the
        awaitable resolves on the next iteration of the `.IOLoop` (never
        synchronously); otherwise the waiter parks until `publish` makes
        one available.

        Cancelling the returned future unregisters the waiter. A
        cancelled request therefore stays cancelled even if a result
        arrives afterwards.
        """
        waiter: Future[int] = Future()
        if self._result_after(cursor) is None:
            self._waiters[waiter] = cursor

            def _on_cancel(future: Future[int]) -> None:
                if future.cancelled():
                    self._waiters.pop(future, None)

            waiter.add_done_callback(_on_cancel)
            # Publish may have raced us between the check above and
            # registration; wake now if it did.
            self._wake_ready_waiters()
        else:
            ioloop.IOLoop.current().add_callback(
                future_set_result_unless_cancelled, waiter, self._cursor
            )
        return waiter

    def poll(self, cursor: int) -> Awaitable[tuple[int, list[_T]]]:
        """Return results newer than ``cursor``, waiting only if needed.

        This is the one-call long-poll primitive: if buffered results
        already exist past ``cursor`` they are returned immediately (the
        awaitable resolves on the next loop iteration); otherwise the
        caller parks until at least one is published, at which point all
        results through the freshest are returned. The resolved
        ``new_cursor`` is the cursor to pass to the next `poll`.

        Cancelling the returned awaitable unregisters the waiter, so a
        disconnected client is never revived by a late publish.
        """
        new_cursor, results = self.take(cursor)
        if results:
            ready: Future[tuple[int, list[_T]]] = Future()
            ioloop.IOLoop.current().add_callback(
                future_set_result_unless_cancelled, ready, (new_cursor, results)
            )
            return ready

        outer: Future[tuple[int, list[_T]]] = Future()
        inner = self.wait(cursor)

        def _on_inner(future: Future[int]) -> None:
            if future.cancelled():
                outer.cancel()
                return
            # Re-drain from the original cursor; the wake only signalled
            # that something new exists, while take collects all of it.
            outer.set_result(self.take(cursor))

        inner.add_done_callback(_on_inner)
        outer.add_done_callback(
            lambda future: inner.cancel() if future.cancelled() else None
        )
        return outer

    def publish(self, result: _T) -> int:
        """Publish ``result`` and wake every waiter it unblocks.

        Returns the cursor assigned to the result. Each waiter is woken
        once, and only when the new result is past its own cursor.
        """
        self._cursor += 1
        cursor = self._cursor
        self._results.append((cursor, result))
        while len(self._results) > self.max_size:
            self._results.popleft()
        self._wake_ready_waiters()
        return cursor

    def publish_many(self, results: Iterable[_T]) -> None:
        """Publish several results, waking waiters only after all are in."""
        added = False
        for result in results:
            self._cursor += 1
            self._results.append((self._cursor, result))
            added = True
        while len(self._results) > self.max_size:
            self._results.popleft()
        if added:
            self._wake_ready_waiters()
