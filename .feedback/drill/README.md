# RabbitMQ cutover drill

A reproducible exercise for a publishing service that keeps running while its
RabbitMQ broker is replaced. It runs against the two independent brokers the
Linux lab provides in `LAB_OLD_HOST` and `LAB_NEW_HOST`, with one publisher
process attached to each.

## Guarantees under test

- Every publish request gets a durable, independently checkable result in a
  SQLite outbox: `confirmed`, `returned`, `nacked`, or replayed after a drop.
- Confirmed business ids are present in the takeover queue after cutover and
  each is delivered exactly once.
- The small unroutable class is reported as a return and written to the
  returned queue; it is not overwritten by the ACKs of the rest of the batch.
- A connection torn down before the confirm arrives causes an inflight replay,
  not a loss or a duplicate takeover delivery.
- Routable messages keep zero business failures and cutover throughput stays
  at or above 85% of the pre-switch baseline.

## Pipeline

```
publisher --mandatory + confirms--> staging --single ingestor--> takeover
        |                                                        ^
        +--Basic.Return--> returned queue        migration -------+
```

The ingestor is the single writer to takeover. A durable seen-set
(`seenstore.py`) makes its forwarding idempotent: the first staging delivery of
a business id wins, replay duplicates are acked and dropped. The broker image
has no message-deduplication plugin, so idempotency lives in the application
where it can be tested. Forwarding goes through the default exchange straight
to the takeover queue, so a forward cannot fan back into staging and loop.

## Modules

- `topology.py` - broker connection, queue and exchange names and declares.
- `outbox.py` - per-sender SQLite ledger and the request result state machine.
- `seenstore.py` - the ingestor's durable idempotency gate.
- `publisher.py` - confirmed mandatory publishing, return capture, drop
  injection and inflight replay.
- `ingestor.py` - the one idempotent staging-to-takeover forwarder per broker.
- `migrate.py` - final cutover consolidation into the new takeover queue.
- `verify.py` - ledger versus queue cross-checks on both brokers.
- `workload.py` - request files with batch numbers starting at 1.
- `run_drill.py` - phase orchestration and the throughput/failure gates.

## Run

```sh
python3 .feedback/lab.py --seconds 240 -- bash -lc '
  cd /work && python3 .feedback/drill/run_drill.py \
    --workdir .feedback/drill/run --experiment "$LAB_EXPERIMENT-drill"
'
```

The full report is written to `<workdir>/drill-report.json`. The process exits
non-zero if any correctness check or the 85% throughput gate fails.
