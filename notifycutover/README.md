# `notifycutover`: fixed-effective-time delayed delivery cutover (T20)

An exercise harness for migrating RabbitMQ delayed notifications between two
**independent** brokers (`old` and `new`) during a live cutover and rollback.
It is application code on top of pika, not a change to the pika library.

The scenario behind the task: a legacy deployment keeps notifications in
RabbitMQ delayed queues. At cutover the old broker still holds messages whose
original effective instant is near, while the new broker receives fresh
notifications. A naive migration copies message bodies and republishes them with
the original full delay, so some notifications wait the whole period again;
mishandled dead-letter redelivery can double the wait or send early. The send
service must stay up throughout.

## The timing contract

Every accepted notification is immutable and carries one fixed promise:

- `accepted_wall_ms` / `accepted_mono_s`: acceptance instant;
- `delay_ms`: the promised waiting period;
- `effective_wall_ms` / `deadline_mono_s`: the fixed instant it must be sent.

The delayed queue is only the scheduling mechanism. Migration never reuses the
original full delay. `remaining_ttl_ms(note, clock)` computes the wait left to
the original deadline and that value is the TTL of the relocated copy. A final
`DeadlineGate` in the delivery path blocks any send until the deadline (minus a
small wake-up slack), so a broker TTL or dead-letter quirk can never produce an
early send. Measured end-to-end deviation in the offline real-thread runs is
about 12 ms against the 150 ms budget.

## Topology (stock RabbitMQ, no delayed-message plugin)

The lab image is `rabbitmq:4-management-alpine`, which does not ship the
delayed-message exchange plugin. Each side therefore uses the TTL + dead
letter pattern:

- `nc.delay.<side>`: durable queue with per-message `expiration` (milliseconds)
  and `x-dead-letter-exchange=nc.dlx`, `x-dead-letter-routing-key=nc.ready.<side>`;
- `nc.dlx`: durable direct exchange;
- `nc.ready.<side>`: durable queue bound to `nc.dlx`; the service consumer uses
  manual acknowledgements and prefetch 32.

Expired delay messages are dead-lettered to the ready queue and consumed by the
service sender. Every application publish goes through a publisher-confirm
channel (`channel.confirm_delivery()` + blocking `basic_publish`), so a missing
commit raises and is retried/counted instead of being treated as success.

## What the runner guarantees

`ScenarioRunner` executes one timeline on both brokers and reconciles a verdict:

1. Old-era cohorts are seeded on `old`: `old-due` (already expiring),
   `old-late` (matures just after the switch and stays on the old path as a
   late old delivery), `old-near` and `old-long` (marked `x-migrate-on-cutover`
   and relocated to `new` with the remaining TTL and `lineage=migrated`).
2. Revocations are issued before and during the timeline. The delivery handler
   checks the `RevocationRegistry` before the deadline gate and again after it;
   revoked messages are acknowledged and never reach the send sink. Revoked
   migration candidates are skipped by the relocation and suppressed when their
   untouched old copy matures.
3. Cutover peeks the marked old delay backlog non-destructively (Management API
   `ack_requeue_true` on real RabbitMQ), relocates each valid notification to
   `new` with the remaining TTL and `lineage=migrated`, and records the id as
   migrated. The untouched old original matures on its original TTL and is
   fenced at delivery (`migrated-old-copy-fenced`); the relocated copy owns the
   send. A failed relocation leaves the id unfenced so the old original remains
   authoritative. Revoked candidates are not relocated; the old delivery gate
   suppresses them.
4. Rollback moves authority `new -> old` and `rollback-burst` is accepted on
   `old` (new epoch); the `new` broker keeps draining its existing commitments.
   Re-cutover moves authority back to `new` and `recut-burst` goes to `new`.
   Authority switches only change routing of new accepts; accepted deadlines
   and attribution never change, which is the cutover/rollback consistency
   property checked by `cutover-rollback-consistent`.
5. The idempotent `DeliveryLedger` keys effects by notification id: RabbitMQ
   redelivery, consumer reconnect or migration overlap presents a notification
   more than once but only the first send is recorded as terminal; later copies
   are counted as suppressed duplicates and acknowledged.
6. A background metric sampler records both brokers' Management API counters;
   the verdict requires positive publish/deliver/ack on **both** brokers.

Business attribution (`origin=old|new`, carried from acceptance) is separate
from the transport path (`path_side=old|new`), so a migrated old commitment
delivered by the new broker is still accounted as an old notification.

## Modules

- `notifycutover/model.py`: `Notification`, `SendRecord`, timing math
  (`remaining_ttl_ms`, `gate_wait_seconds`, deviation helpers) and
  `reconcile()` with the requirement checks.
- `notifycutover/clock.py`: `SystemClock` and controllable `FakeClock`.
- `notifycutover/registry.py`: thread-safe `RevocationRegistry` (JSONL journal)
  and `DeliveryLedger`.
- `notifycutover/paths.py`: run directories and JSONL/JSON helpers shared with
  the second lab peer.
- `notifycutover/sim.py`: in-memory TTL + DLX broker with real timer and
  consumer threads, used by offline checks.
- `notifycutover/pika_broker.py`: real pika transport, confirmed publishers,
  threaded consumers, migration `basic_get` handles and Management snapshots.
- `notifycutover/runner.py`: `TimelineSpec`, `AuthorityState`,
  `ScenarioRunner` (delivery handler, migration, phases, reconciliation,
  report).
- `notifycutover/pressure.py`: independent `LAB_PEER=1` pressure vessel that
  follows `control/authority.json` and logs confirmed accepts.
- `notifycutover/experiment.py`: CLI entrypoint (`--quick`, `--full`, `--sim`).
- `notifycutover/selftest.py`: pure-rule checks plus the compact real-time sim
  timeline.
- `tests/unit/test_notify_cutover.py`: pytest suite (no external services).

## Running

Offline (no broker, uses the workspace `.venv` or any Python 3.10+ with pika
importable from the repo root):

```sh
python -m notifycutover.selftest
python -m notifycutover.experiment --quick --sim --run-id sim-quick
python -m notifycutover.replay --run-id sim-quick
python -m pytest -c /dev/null -q tests/unit/test_notify_cutover.py
```

`replay` recomputes the verdict from `plan.json`, `sends.jsonl`,
`revocations.jsonl` and `broker-snapshots.json` and checks it against the stored
`verdict.json`.

Live two-broker run in the batch Linux lab (the lab injects
`LAB_OLD_HOST/PORT`, `LAB_NEW_HOST/PORT`, `LAB_USER/PASSWORD=lab/lab` and
binds this worktree at `/work`; `LAB_PEER` selects the role):

```sh
python3 .feedback/lab.py --peers 2 --seconds 120 -- \
  python -m notifycutover.experiment --quick
```

Peer 0 runs the service and prints `NOTIFYCUTOVER_RESULT {...}`; peer 1 runs
the independent pressure vessel and prints `PRESSURE_DONE {...}`. All evidence
lands in `notifycutover-out/<LAB_EXPERIMENT>/`: `notify/verdict.json`,
`notify/report.md`, `notify/sends.jsonl`, `notify/events.jsonl`,
`notify/migration.jsonl`, `notify/broker-metrics.jsonl`,
`notify/broker-snapshots.json`, `pressure/send-log.jsonl` and
`control/authority.json`.

The same command can be replayed by an independent probe against the package
API, for example constructing `ScenarioRunner(SimBroker(), paths, spec=...)`
with a `FakeClock`, or calling `remaining_ttl_ms` / `reconcile` directly.
