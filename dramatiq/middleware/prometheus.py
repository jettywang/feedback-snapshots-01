# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018,2019 CLEARTYPE SRL <bogdan@cleartype.io>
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

import os
import tempfile
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Lock
from typing import Optional

from ..common import current_millis, q_name
from ..logging import get_logger
from .middleware import Middleware

#: The default path to store the prometheus database files.  This path
#: is cleared before every run.  The middleware reads ``DB_PATH`` through
#: this module attribute so deployments (and tests) can redirect it.
DB_PATH = os.getenv("dramatiq_prom_db", "%s/dramatiq-prometheus" % tempfile.gettempdir())

# Ensure the DB_PATH exists.
os.makedirs(DB_PATH, exist_ok=True)

#: The HTTP host the exposition server should bind to.
HTTP_HOST = os.getenv("dramatiq_prom_host", "0.0.0.0")

#: The HTTP port the exposition server should listen on.
HTTP_PORT = int(os.getenv("dramatiq_prom_port", "9191"))

#: Whether per-message-id detail sampling is enabled on startup.  This
#: can be toggled at runtime from the worker process.
DETAIL_ENABLED = os.getenv("dramatiq_prom_detail", "").lower() in {"1", "true", "yes", "on"}

#: The maximum number of message ids tracked by detail sampling.
DETAIL_LIMIT = int(os.getenv("dramatiq_prom_detail_limit", "1000"))

#: The number of milliseconds a detail entry may stay idle.
DETAIL_TTL = int(os.getenv("dramatiq_prom_detail_ttl", str(15 * 60 * 1_000)))


class Prometheus(Middleware):
    """A middleware that exports stats via Prometheus_.

    Parameters:
      detail_limit(int): The maximum number of distinct message ids
        that may be tracked while detail sampling is enabled.  When
        the limit is reached, the oldest entry is evicted so that a
        sustained high-cardinality stream cannot grow the process
        without bound.  Defaults to 1,000.
      detail_ttl(int): The number of milliseconds a tracked message id
        may stay idle before it is eligible for eviction, even when
        the process is not at ``detail_limit``.  Defaults to 15
        minutes.
      detail_enabled(bool): Whether detail sampling starts enabled.
        Defaults to ``dramatiq_prom_detail`` (off unless set).

    .. _Prometheus: https://prometheus.io
    """

    def __init__(
        self,
        *,
        detail_limit: Optional[int] = None,
        detail_ttl: Optional[int] = None,
        detail_enabled: Optional[bool] = None,
    ) -> None:
        detail_limit = DETAIL_LIMIT if detail_limit is None else detail_limit
        detail_ttl = DETAIL_TTL if detail_ttl is None else detail_ttl
        if detail_limit < 1:
            raise ValueError("detail_limit must be positive")

        self.logger = get_logger(__name__, type(self))
        self.detail_limit = detail_limit
        self.detail_ttl = detail_ttl

        # Guards all of the bookkeeping below.  Detail sampling can be
        # toggled from any thread while worker threads are recording
        # timings, so every access takes this lock.
        self._state_lock = Lock()
        self._detail_enabled = DETAIL_ENABLED if detail_enabled is None else detail_enabled

        # Per-message state that is required to account for work that
        # is actually in flight.  These entries are bounded by the
        # number of worker threads, never by the number of message ids
        # that a process has ever seen.
        self.message_start_times: dict[str, int] = {}
        self._message_labels: dict[str, tuple[str, str]] = {}

        # Aggregate delayed counts keyed by the canonical queue and
        # actor labels.  This is enough to keep the delayed gauge
        # accurate and is bounded by the number of distinct labels,
        # not by message ids.
        self._delayed_counts: dict[tuple[str, str], int] = {}

        # Optional per-message-id detail for messages sitting in the
        # in-memory delay queue, plus recently completed durations.
        # The gauges and counters above only need the aggregate state;
        # this detail exists so operators can attribute a backlog to
        # individual business ids.  Both maps are bounded by
        # ``detail_limit``/``detail_ttl`` and are dropped as soon as
        # detail sampling is withdrawn.
        self._delayed_detail: OrderedDict[str, tuple[tuple[str, str], int]] = OrderedDict()
        # id -> (labels, duration, completed_at)
        self._detail_samples: OrderedDict[str, tuple[tuple[str, str], int, int]] = OrderedDict()
        self.detail_evicted = 0

    @property
    def forks(self):
        return [_run_exposition_server]

    def after_process_boot(self, broker):
        os.environ["PROMETHEUS_MULTIPROC_DIR"] = DB_PATH
        os.environ["prometheus_multiproc_dir"] = DB_PATH

        # This import MUST happen at runtime, after process boot and
        # after the env variable has been set up.
        import prometheus_client as prom

        self.logger.debug("Setting up metrics...")
        registry = prom.CollectorRegistry()
        self.total_messages = prom.Counter(
            "dramatiq_messages_total",
            "The total number of messages processed.",
            ["queue_name", "actor_name"],
            registry=registry,
        )
        self.total_errored_messages = prom.Counter(
            "dramatiq_message_errors_total",
            "The total number of errored messages.",
            ["queue_name", "actor_name"],
            registry=registry,
        )
        self.total_retried_messages = prom.Counter(
            "dramatiq_message_retries_total",
            "The total number of retried messages.",
            ["queue_name", "actor_name"],
            registry=registry,
        )
        self.total_rejected_messages = prom.Counter(
            "dramatiq_message_rejects_total",
            "The total number of dead-lettered messages.",
            ["queue_name", "actor_name"],
            registry=registry,
        )
        self.inprogress_messages = prom.Gauge(
            "dramatiq_messages_inprogress",
            "The number of messages in progress.",
            ["queue_name", "actor_name"],
            registry=registry,
            multiprocess_mode="livesum",
        )
        self.inprogress_delayed_messages = prom.Gauge(
            "dramatiq_delayed_messages_inprogress",
            "The number of delayed messages in memory.",
            ["queue_name", "actor_name"],
            registry=registry,
            multiprocess_mode="livesum",
        )
        self.message_durations = prom.Histogram(
            "dramatiq_message_duration_milliseconds",
            "The time spent processing messages.",
            ["queue_name", "actor_name"],
            buckets=(
                5,
                10,
                25,
                50,
                75,
                100,
                250,
                500,
                750,
                1000,
                2500,
                5000,
                7500,
                10000,
                30000,
                60000,
                600000,
                900000,
                float("inf"),
            ),
            registry=registry,
        )

    def after_worker_shutdown(self, broker, worker):
        from prometheus_client import multiprocess

        self.logger.debug("Marking process dead...")
        multiprocess.mark_process_dead(os.getpid(), DB_PATH)

    def after_nack(self, broker, message):
        labels = (message.queue_name, message.actor_name)
        self.total_rejected_messages.labels(*labels).inc()

    def after_enqueue(self, broker, message, delay):
        if "retries" in message.options:
            labels = (message.queue_name, message.actor_name)
            self.total_retried_messages.labels(*labels).inc()

    def before_delay_message(self, broker, message):
        # The delay-queue consumer sees this message on its ``.DQ``
        # queue, but it is only delayed while it sits in the consumer's
        # in-memory delay queue.  Track it against the canonical queue
        # from the start; the matching decrement happens from
        # ``after_delay_message`` using the same labels.  The aggregate
        # count is what keeps the gauge accurate for withdrawals and
        # requeues; the per-id entry is only optional detail.
        labels = self._delay_labels(message)
        with self._state_lock:
            count = self._delayed_counts.get(labels, 0) + 1
            self._delayed_counts[labels] = count
            if self._detail_enabled and message.message_id not in self._delayed_detail:
                self._remember_delayed_detail(message.message_id, labels)
        self.inprogress_delayed_messages.labels(*labels).inc()

    def after_delay_message(self, broker, message):
        # The message has left the in-memory delay queue (it was either
        # re-enqueued onto its canonical queue or requeued because the
        # consumer is shutting down).  Balance exactly one increment.
        labels = self._delay_labels(message)
        with self._state_lock:
            count = self._delayed_counts.get(labels, 0)
            if count == 0:
                # This process never counted the message (for example
                # the middleware was added after it entered the delay
                # queue).  Don't create a negative series.
                return
            if count == 1:
                self._delayed_counts.pop(labels, None)
            else:
                self._delayed_counts[labels] = count - 1

            self._forget_delayed_detail(message.message_id)
        self.inprogress_delayed_messages.labels(*labels).dec()

    def before_process_message(self, broker, message):
        labels = (message.queue_name, message.actor_name)
        with self._state_lock:
            self.message_start_times[message.message_id] = current_millis()
            self._message_labels[message.message_id] = labels
        self.inprogress_messages.labels(*labels).inc()

    def after_process_message(self, broker, message, *, result=None, exception=None):
        with self._state_lock:
            # ``before_process_message`` always runs before this hook,
            # including on the exception path, so this entry is what
            # decides whether the message actually started.  Never fall
            # back to the current time here: an unbalanced terminal
            # event must not decrement a gauge it never incremented.
            labels = self._message_labels.pop(message.message_id, None)
            start_time = self.message_start_times.pop(message.message_id, None)
            if labels is None or start_time is None:
                return

            duration = current_millis() - start_time
            self._record_detail_sample(message.message_id, labels, duration)

        self.message_durations.labels(*labels).observe(duration)
        self.inprogress_messages.labels(*labels).dec()
        self.total_messages.labels(*labels).inc()
        if exception is not None:
            self.total_errored_messages.labels(*labels).inc()

    def after_skip_message(self, broker, message):
        # A skipped message never ran, so it must not be counted as a
        # completed message nor contribute a duration sample.  If the
        # skip was raised by a middleware that runs after this one, the
        # in-progress gauge was already incremented and has to be
        # balanced here.
        with self._state_lock:
            labels = self._message_labels.pop(message.message_id, None)
            self.message_start_times.pop(message.message_id, None)

        if labels is not None:
            self.inprogress_messages.labels(*labels).dec()

    @property
    def delayed_messages(self) -> set[str]:
        """The message ids currently tracked in the delay queue.

        This is a snapshot; the live state is bounded by
        ``detail_limit`` and is empty while detail sampling is off.
        """
        with self._state_lock:
            return set(self._delayed_detail)

    @property
    def detail_enabled(self) -> bool:
        """Whether per-message-id detail sampling is currently on."""
        with self._state_lock:
            return self._detail_enabled

    def enable_detail(self) -> None:
        """Start tracking per-message-id detail in the current process.

        Enabling detail is idempotent.  Turning it on does not reset
        anything that is already tracked, so an in-flight message can
        be withdrawn from detail without losing the right to finish.
        """
        with self._state_lock:
            self._detail_enabled = True

    def disable_detail(self) -> Optional[int]:
        """Stop tracking per-message-id detail in the current process.

        Returns:
          int: The number of tracked message ids that were dropped, or
          ``None`` when detail sampling was already off.
        """
        with self._state_lock:
            if not self._detail_enabled:
                return None

            self._detail_enabled = False
            dropped = len(self._delayed_detail) + len(self._detail_samples)
            self._delayed_detail.clear()
            self._detail_samples.clear()
            return dropped

    def clear_detail(self) -> int:
        """Drop every tracked per-message-id detail entry in place.

        Unlike :meth:`disable_detail`, clearing does not change whether
        detail sampling is enabled.  Messages that are still being
        processed keep their in-flight timings and will still be
        counted once when they reach a terminal state.

        Returns:
          int: The number of tracked message ids that were dropped.
        """
        with self._state_lock:
            dropped = len(self._delayed_detail) + len(self._detail_samples)
            self._delayed_detail.clear()
            self._detail_samples.clear()
            return dropped

    def detail_snapshot(self) -> dict:
        """Return a consistent snapshot of the detail sampling state."""
        now = current_millis()
        with self._state_lock:
            self._prune(self._delayed_detail, now, index=1)
            self._prune(self._detail_samples, now, index=2)
            return {
                "enabled": self._detail_enabled,
                "limit": self.detail_limit,
                "ttl": self.detail_ttl,
                "delayed_messages": {message_id: labels for message_id, (labels, _) in self._delayed_detail.items()},
                "completed_messages": {
                    message_id: {"labels": labels, "duration": duration}
                    for message_id, (labels, duration, _) in self._detail_samples.items()
                },
                "delayed_counts": dict(self._delayed_counts),
                "in_progress": dict(self._message_labels),
                "evicted": self.detail_evicted,
            }

    def _remember_delayed_detail(self, message_id: str, labels: tuple[str, str]) -> None:
        now = current_millis()
        self._delayed_detail[message_id] = (labels, now)
        self._delayed_detail.move_to_end(message_id)
        self._prune(self._delayed_detail, now, index=1)

    def _forget_delayed_detail(self, message_id: str) -> None:
        # The entry may already be gone if detail was withdrawn while
        # the message sat in the delay queue.
        self._delayed_detail.pop(message_id, None)

    def _delay_labels(self, message) -> tuple[str, str]:
        # Delay-queue consumers receive the message on its ``.DQ``
        # queue.  All delayed-message accounting uses the canonical
        # queue so increments and decrements always match.
        return (q_name(message.queue_name), message.actor_name)

    def _record_detail_sample(self, message_id: str, labels: tuple[str, str], duration: int) -> None:
        if not self._detail_enabled:
            return
        now = current_millis()
        self._detail_samples[message_id] = (labels, duration, now)
        self._detail_samples.move_to_end(message_id)
        self._prune(self._detail_samples, now, index=2)

    def _prune(self, detail: OrderedDict, now: int, *, index: int) -> None:
        """Evict the oldest entries past the budget or TTL."""
        while detail:
            entry = next(iter(detail.values()))
            if len(detail) <= self.detail_limit and now - entry[index] < self.detail_ttl:
                break
            detail.popitem(last=False)
            self.detail_evicted += 1


class _metrics_handler(BaseHTTPRequestHandler):
    def do_GET(self):
        os.environ["PROMETHEUS_MULTIPROC_DIR"] = DB_PATH
        os.environ["prometheus_multiproc_dir"] = DB_PATH

        # These imports must happen at runtime.  See above.
        import prometheus_client as prom
        from prometheus_client import multiprocess as prom_mp

        registry = prom.CollectorRegistry()
        prom_mp.MultiProcessCollector(registry)
        output = prom.generate_latest(registry)
        self.send_response(200)
        self.send_header("content-type", prom.CONTENT_TYPE_LATEST)
        self.end_headers()
        self.wfile.write(output)

    def log_message(self, fmt, *args):
        logger = get_logger(__name__, type(self))
        logger.debug(fmt, *args)


def _run_exposition_server():
    logger = get_logger(__name__, "_run_exposition_server")
    logger.debug("Starting exposition server...")

    try:
        address = (HTTP_HOST, HTTP_PORT)
        httpd = HTTPServer(address, _metrics_handler)
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.debug("Stopping exposition server...")
        httpd.shutdown()

    return 0
