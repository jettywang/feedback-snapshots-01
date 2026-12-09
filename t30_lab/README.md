# T30 push flow-control cutover validation

Supporting evidence and a live two-broker workload for
`FB-20261209-SS-T30`（切流中对齐 push 背压回执与交付端）.

## Root cause fixed in the library

For a push JetStream subscription with `flow_control=True`, the legacy client
answered Flow Control / `Nats-Consumer-Stalled` control frames **inline inside
`Client._process_msg`**, which runs on the single read-loop coroutine:

- the reply was published before the preceding data batch had been processed by
  the async callback (the async path used the raw protocol frame counter as the
  delivery watermark), so flow-control back-pressure was not aligned with the
  delivery endpoint;
- a slow or half-dead old connection could block the inline reply write and
  stall parsing of **every** subscription on that connection, including the
  side-path health stream;
- the scheduled-reply slot was a single overwriteable subject and the
  completion poller existed only for ordered consumers; unsubscribing did not
  always own/cancel the reply path.

The fix (`nats/src/nats/js/client.py`, `nats/src/nats/aio/client.py`,
`nats/src/nats/aio/subscription.py`):

- one bounded per-subscription flow-control pump (`_JSI._flow_control_pump`)
  owns a `deque[(reply_subject, watermark)]`; replies are sent on the owning
  connection only after the preceding data messages are processed
  (`note_data_processed` hooks in the callback loop, `next_msg` and the async
  iterator);
- control frames are enqueued from the read loop and never perform reply I/O
  inline, so the read loop and unrelated subscriptions keep moving;
- each pump is bound to its `_JSI`/connection (i.e. its JetStream instance), is
  cancelled and its pending replies dropped on `unsubscribe()`/`drain()`, and
  old-generation replies are discarded on ordered-consumer reset;
- no large per-reply buffers or extra threads are introduced (memory budget).

## Deterministic regression tests (no broker / no socket)

```sh
.venv/bin/python -m pytest nats/tests/test_js_push_flow_control.py -q
PYTHONPATH=nats/src:nats/tests .venv/bin/python t30_lab/repro_ordering.py
```

The tests drive `Client._process_msg` with wire-shaped `100 FlowControl` /
`Idle Heartbeat` frames and assert ordering, per-instance ownership, read-loop
non-blocking dispatch, send-failure isolation and teardown cancellation.

## Live two-instance scenario

`scenario_t30.py` runs one receiver process against two real JetStream domains
(`old`/`new`), with continuous event + health producers on both sides, a
stall-and-disconnect fault on the old receiver at cutover, an old-receiver
rebuild at rollback, and JSON checks for attribution, completeness,
control-reply isolation, lag recovery (<200 ms p99 within 1 s) and extra RSS
(<16 MiB). It prints `T30_REPORT <json>` and exits non-zero on any failed check.

Via the batch Linux laboratory (`.feedback/lab.py` provides
`LAB_OLD_HOST/PORT/DOMAIN` and `LAB_NEW_*`):

```sh
.venv/bin/python .feedback/lab.py --seconds 180 -- \
  python t30_lab/scenario_t30.py --quick --report t30_lab/reports/lab-quick.json
```

Against two local `nats-server` processes (requires local socket binding, as
the independent review environment has):

```sh
.venv/bin/python t30_lab/local_two_brokers.py \
  .venv/bin/python t30_lab/scenario_t30.py --quick
```

The agent sandbox for this attempt denied all local socket bind/connect and the
shared Lima laboratory guest was out of disk (`nerdctl ... no space left on
device`, affecting all concurrent jobs), so the live run could not be
executed from the agent session; the mock suite above is the deterministic
evidence and the scenario/runner are ready for the independent review run.
