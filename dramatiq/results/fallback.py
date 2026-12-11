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
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License
# for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import threading
import time
from typing import Optional

from ..logging import get_logger
from .backend import DEFAULT_TIMEOUT, Missing, ResultBackend
from .errors import ResultCancelled, ResultMissing, ResultTimeout
from .result import unwrap_result

#: How often, in milliseconds, a blocking wait polls the wrapped
#: backends.  This bounds how long a cancelled wait may remain blocked.
DEFAULT_POLL_INTERVAL = 100


class ResultSubscription:
    """A handle to a blocking wait on a :class:`FallbackBackend`.

    Subscriptions are scoped to a single business item (a message) and
    are completely independent of one another: cancelling one never
    affects the result, or any other wait, for a different message.

    Parameters:
      backend(FallbackBackend): The backend the subscription belongs to.
      message(Message): The message whose result is being awaited.
      cancel_event(threading.Event): An event that, when set, cancels
        the wait.
    """

    def __init__(self, backend, message, cancel_event):
        self.backend = backend
        self.message = message
        self._cancel_event = cancel_event

    @property
    def cancelled(self) -> bool:
        """Whether or not this subscription has been withdrawn."""
        return self._cancel_event.is_set()

    def wait(self, *, block: bool = True, timeout: Optional[int] = None):
        """Wait for the subscribed result.

        Parameters:
          block(bool): Whether or not to block until a result is set.
          timeout(int): The maximum amount of time, in ms, to wait when
            block is True.  Defaults to 10 seconds.

        Raises:
          ResultMissing: When block is False and no backend holds the
            result.
          ResultTimeout: When a blocking wait times out.
          ResultCancelled: When the subscription is cancelled while
            waiting.

        Returns:
          object: The result.
        """
        return self.backend.get_result(
            self.message,
            block=block,
            timeout=timeout,
            cancel_event=self._cancel_event,
        )

    def cancel(self) -> None:
        """Withdraw the subscription.

        A blocked :meth:`wait` returns with :class:`ResultCancelled`
        promptly and the subscription is removed from the backend.
        Cancelling an already-cancelled subscription is a no-op.
        """
        if self._cancel_event.is_set():
            return
        self._cancel_event.set()
        self.backend.unsubscribe(self.message)


class FallbackBackend(ResultBackend):
    """A result backend that fans reads out over several backends.

    This backend writes every new result to its primary backend, but
    reads from each backend in turn.  It is intended for situations
    where results have to be temporarily routed to a different archive
    (for example when switching the ``use_namespace_prefix_keys``
    option, or moving to a new Redis instance) while results produced
    before the switch still have to be resolvable.

    Because every lookup is keyed by the original message, a result can
    only ever resolve to the business item that produced it.  A late
    callback therefore never changes the terminal state of a different
    job, and a result that exists in more than one archive is only
    returned once.

    Example:

      >>> from dramatiq.results.backends import RedisBackend
      >>> old_archive = RedisBackend(use_namespace_prefix_keys=False)
      >>> new_archive = RedisBackend(use_namespace_prefix_keys=True)
      >>> backend = FallbackBackend([new_archive, old_archive])

      >>> Results(backend=backend)  # new results are written to new_archive

    Parameters:
      backends(list[ResultBackend]): The backends to read from, in
        priority order.  The first one is treated as the primary
        backend and receives all new writes.
      poll_interval(int): The maximum number of milliseconds a blocking
        wait sleeps between polling rounds.  This is also the upper
        bound on how long a cancelled wait remains blocked.
    """

    def __init__(self, backends, *, poll_interval: int = DEFAULT_POLL_INTERVAL):
        if not backends:
            raise ValueError("FallbackBackend requires at least one wrapped backend.")

        primary = backends[0]
        super().__init__(namespace=primary.namespace, encoder=primary.encoder)
        self.logger = get_logger(__name__, type(self))
        self.backends = list(backends)
        self.primary_backend = primary
        self.poll_interval = poll_interval

        # Message identity -> cancellation event for active subscriptions.
        self._subscriptions: dict[object, threading.Event] = {}
        self._subscriptions_lock = threading.Lock()

    @staticmethod
    def _identity(message) -> object:
        """Return a stable identity for a business item (message)."""
        return (message.queue_name, message.actor_name, message.message_id)

    def build_message_key(self, message) -> str:
        return self.primary_backend.build_message_key(message)

    def store_result(self, message, result, ttl: int) -> None:
        self.primary_backend.store_result(message, result, ttl)

    def store_exception(self, message, exception: Exception, ttl: int) -> None:
        self.primary_backend.store_exception(message, exception, ttl)

    def _read_backends(self, message):
        """Read every wrapped backend once, in priority order.

        Returns the first available, decoded result or ``Missing`` when
        none of the backends hold one yet.
        """
        for backend in self.backends:
            try:
                result = backend.peek_result(message)
            except Exception:  # pragma: no cover - defensive: one dead archive must not break reads
                self.logger.warning("Result backend %r could not be read; falling through.", backend, exc_info=True)
                continue
            if result is not Missing:
                return result
        return Missing

    def get_result(
        self,
        message,
        *,
        block: bool = False,
        timeout: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
    ):
        """Get a result, reading from every wrapped backend.

        Parameters:
          message(Message)
          block(bool): Whether or not to block until a result is set.
          timeout(int): The maximum amount of time, in ms, to wait when
            block is True.  Defaults to 10 seconds.
          cancel_event(threading.Event): An optional event whose
            signalling cancels a blocking wait.

        Raises:
          ResultMissing: When block is False and no backend holds the
            result.
          ResultTimeout: When a blocking wait times out.
          ResultCancelled: When ``cancel_event`` is signalled while
            waiting.

        Returns:
          object: The result.
        """
        result = self._read_backends(message)
        if result is not Missing or not block:
            if result is Missing:
                raise ResultMissing(message)
            return unwrap_result(result)

        if timeout is None:
            timeout = DEFAULT_TIMEOUT

        end_time = time.monotonic() + timeout / 1000
        interval = max(self.poll_interval, 0) / 1000
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise ResultCancelled(message)

            result = self._read_backends(message)
            if result is not Missing:
                return unwrap_result(result)

            now = time.monotonic()
            if now >= end_time:
                raise ResultTimeout(message)

            time.sleep(min(interval, end_time - now))

    def subscribe(self, message) -> ResultSubscription:
        """Subscribe to the result of a single message.

        Subscribing again with the same message switches that
        subscription onto a fresh cancellation event and returns a new
        handle; any previously returned handle is withdrawn first.

        Parameters:
          message(Message): The message whose result to wait for.

        Returns:
          ResultSubscription: A handle used to wait for, or cancel, the
          subscription.
        """
        identity = self._identity(message)
        event = threading.Event()
        with self._subscriptions_lock:
            previous = self._subscriptions.get(identity)
            if previous is not None:
                previous.set()
            self._subscriptions[identity] = event
        return ResultSubscription(self, message, event)

    def unsubscribe(self, message) -> None:
        """Withdraw the subscription for a message, if one exists.

        Withdrawing a subscription signals its cancellation event so any
        blocked wait exits promptly.  It never touches the stored result
        and never affects subscriptions for other messages.
        """
        identity = self._identity(message)
        with self._subscriptions_lock:
            event = self._subscriptions.pop(identity, None)
        if event is not None:
            event.set()
