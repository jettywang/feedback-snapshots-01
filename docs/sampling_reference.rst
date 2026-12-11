.. currentmodule:: aiohttp

.. _aiohttp-client-sampling-reference:

Outbound Request Sampling Reference
====================================

.. versionadded:: 4.0

A reference for the runtime-switchable outbound request sampling API.

.. seealso::

   :ref:`aiohttp-client-tracing-reference` for the lower level tracing
   signals the sampler is built on.

Overview
--------

The sampling API captures observability events for outbound client requests
without coupling the request path to the speed of the export sink.  It is
split into two parts:

* :class:`RequestSampler` owns the sampling decision, per-request correlation
  state and a bounded in-memory queue.  Every call made from a request signal
  is synchronous and non-blocking: when the queue is full the oldest queued
  event is evicted instead of applying backpressure to the request or holding
  a pooled connection.
* A background worker drains the queue and hands batches to a
  :class:`SampleExporter`.  Exporter exceptions are contained and counted;
  they never propagate into the traced request.

The sampling level can be switched at any time with
:meth:`RequestSampler.set_level`.  In-flight requests keep the level they
started with; new requests are admitted at the new level.  Toggling the level
or the sample rate never changes a response and never touches a connection.

.. code-block:: python

    from aiohttp import (
        ClientSession,
        InMemorySampleExporter,
        RequestSampler,
        SAMPLE_FULL,
        SamplingTraceConfig,
    )

    exporter = InMemorySampleExporter()
    sampler = RequestSampler(exporter, level=SAMPLE_FULL)

    async with ClientSession(
        trace_configs=[SamplingTraceConfig(sampler)]
    ) as session:
        async with session.get("http://example.com") as resp:
            print(await resp.read())

        # Switch or roll back at runtime; responses are unaffected.
        sampler.set_level(SAMPLE_OFF)
        sampler.set_level(SAMPLE_FULL)

    await sampler.aclose()

Sampling levels
---------------

.. data:: SAMPLE_OFF

   No request is sampled.  Signal hooks reduce to an attribute check and
   enqueue nothing.

.. data:: SAMPLE_PARTIAL

   Each request is sampled with the configured probability
   (``sample_rate``).  Connection and request lifecycle events are recorded;
   per-chunk events are skipped.

.. data:: SAMPLE_FULL

   Every request is sampled, including per-chunk send/receive events.

Correlation guarantees
----------------------

Each sampled request receives a unique, monotonically increasing trace id.
Exactly one terminal event (``request_end`` or ``request_exception``) is ever
exported per trace id:

* a second terminal for the same trace id is counted as
  :attr:`SampleStats.duplicate_terminals` and dropped;
* a terminal that cannot be matched to a sampled request is counted as
  :attr:`SampleStats.unattributable_terminals` and dropped;
* non-terminal events that cannot be correlated are counted as
  :attr:`SampleStats.unattributable_events` and dropped.

Because :class:`ClientSession` emits ``request_end`` when the response
headers arrive, while body chunk events may still be delivered afterwards,
finalized requests are retained in a bounded ring so those late events stay
attributable.  The ring is capped with the ``max_records`` constructor
argument and never evicts a request that is still in flight.

Reference
---------

.. class:: RequestSampler(exporter, *, level=SAMPLE_PARTIAL, sample_rate=1.0, queue_capacity=1024, max_batch_size=64, max_records=4096, close_timeout=5.0)

   Coordinates sampling decisions and the bounded export queue.

   :param SampleExporter exporter: sink that receives drained event batches.
   :param int level: initial sampling level, one of :data:`SAMPLE_OFF`,
      :data:`SAMPLE_PARTIAL` or :data:`SAMPLE_FULL`.
   :param float sample_rate: admission probability for
      :data:`SAMPLE_PARTIAL`, between ``0.0`` and ``1.0``.
   :param int queue_capacity: maximum number of queued events.  When reached,
      the oldest event is evicted and counted in
      :attr:`SampleStats.dropped_queue_full`.
   :param int max_batch_size: maximum events handed to the exporter per call.
   :param int max_records: maximum number of finalized requests retained for
      late event correlation.
   :param float close_timeout: maximum time :meth:`aclose` waits for the
      worker to flush before cancelling it.

   .. method:: set_level(level)

      Change the sampling level.  Only affects requests started afterwards.

   .. method:: set_sample_rate(sample_rate)

      Change the admission probability used by :data:`SAMPLE_PARTIAL`.

   .. attribute:: level

      The current sampling level.

   .. attribute:: sample_rate

      The current partial sampling probability.

   .. method:: stats()

      Return a :class:`SampleStats` snapshot of the sampler counters.

   .. method:: trace_config()

      Return a new :class:`SamplingTraceConfig` bound to this sampler.

   .. coroutinemethod:: aclose()

      Flush queued events and stop the background worker.  Idempotent; a
      stalled exporter is abandoned after ``close_timeout`` seconds.

   .. coroutinemethod:: wait_until_drained(timeout=5.0)

      Wait until the queue has been fully handed to the exporter.  Intended
      for tests and orderly shutdown checks, never the request path.

.. class:: SamplingTraceConfig(sampler)

   A :class:`TraceConfig` subclass backed by a :class:`RequestSampler`.
   Pass instances to :class:`ClientSession` through ``trace_configs``.

   Every signal handler performs only synchronous sampler calls; it never
   awaits the exporter and never touches the response connection.

   .. attribute:: sampler

      The bound :class:`RequestSampler`.

.. class:: SampleEvent

   An immutable sampled event.  Only cheap scalars are retained, so queued
   events cannot keep response objects or connections alive.

   .. attribute:: seq

      Monotonically increasing event sequence number.

   .. attribute:: trace_id

      Sampler assigned id shared by every event of one request.

   .. attribute:: kind

      Event kind label (for example ``request_end``).

   .. attribute:: monotonic_time

      Event loop time when the event was enqueued.

   .. attribute:: method

      Request method.

   .. attribute:: url

      Request URL as a string.

   .. attribute:: size

      Chunk size for chunk events, otherwise ``0``.

   .. attribute:: detail

      Optional scalar detail, such as the host or exception representation.

.. class:: SampleStats

   Immutable counters returned by :meth:`RequestSampler.stats`.

   .. attribute:: level
   .. attribute:: sample_rate
   .. attribute:: queue_depth
   .. attribute:: queue_capacity
   .. attribute:: seen
   .. attribute:: sampled
   .. attribute:: exported
   .. attribute:: dropped_queue_full
   .. attribute:: dropped_unsampled
   .. attribute:: export_failures
   .. attribute:: duplicate_terminals
   .. attribute:: unattributable_terminals
   .. attribute:: unattributable_events
   .. attribute:: in_flight

.. class:: BoundedSampleQueue(capacity)

   Bounded FIFO that always accepts :meth:`~BoundedSampleQueue.put` without
   blocking, evicting the oldest event at capacity and counting it in
   :attr:`~BoundedSampleQueue.dropped_queue_full`.

   .. method:: put(event)
   .. method:: drain_batch(max_batch)
   .. method:: clear()
   .. attribute:: depth
   .. attribute:: capacity
   .. attribute:: dropped_queue_full

.. class:: InMemorySampleExporter

   A :class:`SampleExporter` that appends events to an in-memory
   :attr:`events` list, useful for tests and diagnostics.

   .. attribute:: events

      The list of exported :class:`SampleEvent` objects.

   .. method:: clear()

      Drop all retained events.

.. class:: CallbackSampleExporter(callback)

   Adapt a synchronous or asynchronous ``callback(events)`` callable to the
   :class:`SampleExporter` protocol.  Exceptions raised by the callback are
   contained by the sampler and counted as export failures.

.. class:: SampleExporter

   Structural type (protocol) for export sinks.

   .. coroutinemethod:: export(events)

      Receive a batch of :class:`SampleEvent` objects.
