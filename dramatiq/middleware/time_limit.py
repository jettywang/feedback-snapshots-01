# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import threading
import warnings
from threading import Thread
from time import monotonic, sleep
from typing import TYPE_CHECKING, Optional, Union

from ..logging import get_logger
from .middleware import Middleware
from .threading import (
    Interrupt,
    clear_thread_exception,
    current_platform,
    is_gevent_active,
    raise_thread_exception,
    supported_platforms,
)

if TYPE_CHECKING:
    import gevent


class TimeLimitExceeded(Interrupt):
    """Exception used to interrupt worker threads when actors exceed
    their time limits.
    """


_MISSING = object()


class TimeLimit(Middleware):
    """Middleware that cancels actors that run for too long.
    Currently, this is only available on CPython.

    Note:
      This works by setting an async exception in the worker thread
      that runs the actor.  This means that the exception will only get
      called the next time that thread acquires the GIL.  Concretely,
      this means that this middleware can't cancel system calls.

    The deadline for a message is bound to that message's execution,
    not just to the thread that happens to run it.  A deadline that
    expires after the message has finished (or after its limit was
    extended) is discarded and won't be attributed to the next message
    that reuses the thread.

    Parameters:
      time_limit(float): The maximum number of milliseconds actors may
        run for. Use `float("inf")` to avoid setting a timeout for the
        actor.
        Defaults to 10 minutes (600,000 milliseconds).  This may be
        changed at runtime; active messages whose deadline was derived
        from this default are extended accordingly.
      interval(int): The interval (in milliseconds) with which to
        check for actors that have exceeded the limit. This does not take
        effect when using gevent because the timers are managed by gevent.
        Defaults to 1 second (1,000 milliseconds).
    """

    def __init__(self, *, time_limit: float = 600000, interval: int = 1000) -> None:
        self.logger = get_logger(__name__, type(self))
        self._time_limit = time_limit
        self._local = threading.local()

        self.manager: Union[_GeventTimeoutManager, _CtypesTimeoutManager]
        if is_gevent_active():
            self.manager = _GeventTimeoutManager(logger=self.logger)
        else:
            self.manager = _CtypesTimeoutManager(interval, logger=self.logger)

    @property
    def time_limit(self) -> float:
        return self._time_limit

    @time_limit.setter
    def time_limit(self, value: float) -> None:
        old = getattr(self, "_time_limit", None)
        self._time_limit = value
        manager = getattr(self, "manager", None)
        if manager is not None:
            manager.update_time_limit(old, value)

    def extend_time_limit(self, time_limit: float) -> None:
        """Change the default time limit at runtime.

        Active messages that used the default limit get their deadline
        recalculated from their start time so that a lengthened limit
        takes effect immediately instead of only for new messages.
        """
        self.time_limit = time_limit

    @property
    def actor_options(self):
        return {"time_limit"}

    def after_process_boot(self, broker):
        if is_gevent_active() or current_platform in supported_platforms:
            self.manager.start()

        else:  # pragma: no cover
            msg = "TimeLimit cannot kill threads on your current platform (%r)."
            warnings.warn(msg % current_platform, category=RuntimeWarning, stacklevel=2)

    def before_process_message(self, broker, message):
        actor = broker.get_actor(message.actor_name)
        message_limit = message.options.get("time_limit")
        actor_limit = actor.options.get("time_limit")
        limit = message_limit or actor_limit or self._time_limit
        # Only deadlines derived from the mutable middleware default are
        # extended when the default changes.  Per-message and per-actor
        # limits are explicit and stay fixed for the message's lifetime.
        elastic = not message_limit and not actor_limit
        token = object()
        self._local.token = token
        self.manager.add_timeout(threading.get_ident(), limit, token=token, elastic=elastic)

    def after_process_message(self, broker, message, *, result=None, exception=None):
        token = getattr(self._local, "token", None)
        try:
            if token is None:
                self.manager.remove_timeout(threading.get_ident())
            else:
                self.manager.remove_timeout(threading.get_ident(), token)
        finally:
            self._local.token = None

    after_skip_message = after_process_message


class _CtypesTimeoutManager(Thread):
    def __init__(self, interval, logger=None):
        super().__init__(daemon=True)
        self.deadlines = {}
        self.tokens = {}
        self.starts = {}
        self.limits = {}
        self.elastic = {}
        self.raised = {}
        self.interval = interval / 1000
        self.logger = logger or get_logger(__name__, type(self))
        self.mu = threading.RLock()

    def _handle_deadlines(self):
        current_time = monotonic()
        with self.mu:
            for thread_id, deadline in list(self.deadlines.items()):
                if not deadline or current_time < deadline:
                    continue

                token = self.tokens.get(thread_id)
                if token is None and thread_id in self.tokens:
                    # This thread slot currently holds no invocation.
                    # A deadline left over for it must not fire.
                    self.deadlines.pop(thread_id, None)
                    continue

                if token is not None and self.raised.get(thread_id, _MISSING) is token:
                    # This invocation has already been interrupted once.
                    continue

                if token is not None and self.deadlines.get(thread_id) is None:
                    # The deadline was invalidated (removed or revived)
                    # without scheduling an interrupt; stale entry.
                    continue

                # Invalidate the deadline before scheduling the interrupt
                # so an expired deadline can never be applied twice.
                self.deadlines[thread_id] = None
                if token is not None:
                    self.raised[thread_id] = token

                self.logger.warning(
                    "Time limit exceeded. Raising exception in worker thread %r.",
                    thread_id,
                )
                raise_thread_exception(thread_id, TimeLimitExceeded)

    def run(self):
        while True:
            try:
                self._handle_deadlines()
            except Exception:  # pragma: no cover
                self.logger.exception("Unhandled error while running the time limit handler.")

            sleep(self._next_wait())

    def _next_wait(self):
        """Sleep no longer than the nearest pending deadline so short
        limits are enforced promptly instead of at the next interval
        tick.
        """
        with self.mu:
            deadlines = [deadline for deadline in self.deadlines.values() if deadline]
            if not deadlines:
                return self.interval
            until_next = min(deadlines) - monotonic()
            return max(0.001, min(self.interval, until_next))

    def add_timeout(self, thread_id, ttl, token=None, elastic=True):
        now = monotonic()
        with self.mu:
            self.deadlines[thread_id] = None if ttl == float("inf") else now + ttl / 1000
            self.tokens[thread_id] = token
            self.starts[thread_id] = now
            self.limits[thread_id] = ttl
            self.elastic[thread_id] = elastic

    def remove_timeout(self, thread_id, token=_MISSING):
        with self.mu:
            if token is not _MISSING and self.tokens.get(thread_id) is not token:
                # The callback belongs to an older invocation that has
                # already been replaced on this thread.
                return False

            self.deadlines[thread_id] = None
            self.tokens[thread_id] = None
            self.starts.pop(thread_id, None)
            self.limits.pop(thread_id, None)
            self.elastic.pop(thread_id, None)

            if thread_id not in self.raised:
                # No interrupt was scheduled for this invocation, so
                # there is no stale interrupt that could arrive later.
                # Keep a None token marker so a deadline left behind
                # for this thread slot is still recognized as stale.
                self.deadlines.pop(thread_id, None)
            return True

    def clear_pending_interrupt(self, thread_id):
        """Discard a TimeLimitExceeded interrupt scheduled for this
        thread that hasn't been delivered yet.

        Worker threads call this before starting a new message so a
        late interrupt from a previous message cannot be raised in the
        new one.
        """
        with self.mu:
            raised = self.raised.pop(thread_id, _MISSING)
            if raised is not _MISSING:
                clear_thread_exception(thread_id)

    def forget_thread(self, thread_id):
        """Drop all bookkeeping for a thread that has exited."""
        with self.mu:
            self.deadlines.pop(thread_id, None)
            self.tokens.pop(thread_id, None)
            self.starts.pop(thread_id, None)
            self.limits.pop(thread_id, None)
            self.elastic.pop(thread_id, None)
            self.raised.pop(thread_id, None)

    def update_time_limit(self, old=None, new=None):
        """Recalculate deadlines for active messages that used the
        default, mutable time limit.

        May be called as ``update_time_limit(old, new)`` or with just
        the new limit.
        """
        if new is None:
            new = old
        if new is None:
            return

        with self.mu:
            for thread_id, elastic in list(self.elastic.items()):
                if not elastic:
                    continue

                token = self.tokens.get(thread_id)
                start = self.starts.get(thread_id)
                if token is None or start is None:
                    continue

                self.limits[thread_id] = new
                self.deadlines[thread_id] = None if new == float("inf") else start + new / 1000

                if self.raised.get(thread_id, _MISSING) is token:
                    # The old deadline already fired but the interrupt
                    # may still be pending.  Drop it so the extended
                    # deadline decides the outcome instead.
                    clear_thread_exception(thread_id)
                    self.raised.pop(thread_id, None)


class _GeventTimeoutManager:
    def __init__(self, logger=None):
        self.timers = {}
        self.tokens = {}
        self.deadlines = {}
        self.starts = {}
        self.limits = {}
        self.elastic = {}
        self.interval = 1
        self.logger = logger or get_logger(__name__, type(self))
        self.mu = threading.RLock()

    def start(self):
        pass

    def add_timeout(self, thread_id, ttl, token=None, elastic=True):
        with self.mu:
            timer = self.timers.pop(thread_id, None)
            if timer is not None:
                timer.close()

            self.tokens[thread_id] = token
            self.starts[thread_id] = monotonic()
            self.limits[thread_id] = ttl
            self.elastic[thread_id] = elastic
            self.deadlines[thread_id] = None if ttl == float("inf") else self.starts[thread_id] + ttl / 1000
            self.timers[thread_id] = _GeventTimeout(
                logger=self.logger,
                thread_id=thread_id,
                after_expiration=lambda tid=thread_id: self.timers.pop(tid, None),
                seconds=None if ttl == float("inf") else ttl / 1000,
                exception=TimeLimitExceeded,
            )
            self.timers[thread_id].start()

    def remove_timeout(self, thread_id, token=_MISSING):
        with self.mu:
            if token is not _MISSING and self.tokens.get(thread_id) is not token:
                return False

            timer = self.timers.pop(thread_id, None)
            if timer is not None:
                timer.close()

            self.tokens[thread_id] = None
            self.starts.pop(thread_id, None)
            self.limits.pop(thread_id, None)
            self.elastic.pop(thread_id, None)
            self.deadlines.pop(thread_id, None)
            return True

    def clear_pending_interrupt(self, thread_id):
        # gevent timeouts are cooperative and cannot be left pending
        # after their timer is closed.
        return None

    def forget_thread(self, thread_id):
        timer = self.timers.pop(thread_id, None)
        if timer is not None:
            timer.close()
        self.tokens.pop(thread_id, None)
        self.deadlines.pop(thread_id, None)
        self.starts.pop(thread_id, None)
        self.limits.pop(thread_id, None)
        self.elastic.pop(thread_id, None)

    def update_time_limit(self, old=None, new=None):
        if new is None:
            new = old
        if new is None:
            return

        with self.mu:
            for thread_id, elastic in list(self.elastic.items()):
                if not elastic:
                    continue

                token = self.tokens.get(thread_id)
                start = self.starts.get(thread_id)
                if token is None or start is None:
                    continue

                timer = self.timers.pop(thread_id, None)
                if timer is not None:
                    timer.close()

                self.limits[thread_id] = new
                self.deadlines[thread_id] = None if new == float("inf") else start + new / 1000
                self.timers[thread_id] = _GeventTimeout(
                    logger=self.logger,
                    thread_id=thread_id,
                    after_expiration=lambda tid=thread_id: self.timers.pop(tid, None),
                    seconds=None if new == float("inf") else new / 1000,
                    exception=TimeLimitExceeded,
                )
                self.timers[thread_id].start()


_GeventTimeout: Optional[gevent.Timeout] = None
if is_gevent_active():
    from gevent import Timeout

    class __GeventTimeout(Timeout):
        """Cooperative timeout class for gevent with logging on timeouts."""

        def __init__(self, *args, logger=None, thread_id=None, after_expiration=None, **kwargs):
            super().__init__(*args, **kwargs)
            self.logger = logger or get_logger(__name__, type(self))
            self.thread_id = thread_id
            self.after_expiration = after_expiration

        def _on_expiration(self, prev_greenlet, ex):
            self.logger.warning(
                "Time limit exceeded. Raising exception in worker thread %r.",
                self.thread_id,
            )
            res = super()._on_expiration(prev_greenlet, ex)
            if self.after_expiration is not None:
                self.after_expiration()
            return res

    _GeventTimeout = __GeventTimeout
