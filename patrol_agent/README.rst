Inspection agent with two WebSocket upstreams
=============================================

One process maintains two upstream WebSocket connections and reassembles
segmented inspection reports delivered as JSON text frames (see
``protocol.py``):

``{"id": "<business id>", "seq": <n>, "data": "<chunk>", "final": <bool>}``

Failure mode being fixed
------------------------

Two defects appeared after the on-call team changed the active connection:

1. **Cross-spliced reports.** A single shared assembler appended continuation
   segments arriving on the new connection to a report started on the old
   connection, so a half-received report was continued by another
   connection's opening segment.
2. **Duplicate business identifiers.** Both healthy upstreams could emit the
   same completed report, and the agent delivered the same business
   identifier twice.

Design
------

* ``UpstreamReader`` (``agent.py``) owns one WebSocket connection plus one
  private ``ReportAssembler`` (``reassembly.py``). Reassembly state is scoped
  per connection: a report can only be completed on the connection that
  started it. A continuation frame without a local opening segment is
  rejected instead of being spliced onto another connection's report.
* ``PatrolAgent.select_upstream()`` switches the on-duty connection used for
  commands without closing the old one. Half-received reports keep their
  unique unfinished state; if the old connection drops, its assembler is
  reset and the unfinished report is discarded there only.
* Each reader reconnects automatically with capped exponential backoff, so
  the same process keeps serving while a healthy upstream continues to
  deliver data.
* One process-wide ``ReportDeduplicator`` records completed business
  identifiers (LRU-bounded); a report completed on either connection is
  delivered through the single outbox exactly once.
* One process-wide ``BufferBudget`` accounts for every buffered segment and
  deduplication key. The default limit is 8 MiB; overshoots reset the
  offending connection instead of growing memory without bound.

Acceptance criteria mapping
---------------------------

* Same PID keeps serving, old report completes on its original connection or
  keeps a unique unfinished state — per-connection assemblers, automatic
  reconnect without process restart.
* Healthy upstreams keep providing data — independent reader tasks.
* New reports never reference the old connection — assemblers never share
  state; stray continuations are rejected.
* Extra buffering below 8 MiB — ``BufferBudget`` default 8 MiB hard cap.
* Small reports visible within 200 ms after recovery — event-driven asyncio
  delivery, asserted in ``tests/test_agent.py`` (measured ~0.2 ms locally).

Running
-------

Tests (from the repository root)::

    python -m unittest discover -s patrol_agent/tests -t . -p "test_*.py"

End-to-end scenario::

    python -m patrol_agent.demo

Standalone demo upstream::

    python -m patrol_agent.upstream_server --port 8765
