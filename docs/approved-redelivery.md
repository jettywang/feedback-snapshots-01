# Approval-bound manual redelivery (one-time approval)

On-call operators manually re-enqueue archived jobs from the Web UI
(`/retries`, `/morgue`, `/scheduled`). The legacy row locator is
`"<score>-<jid>"` and the action calls `SortedEntry#retry` /
`add_to_queue` directly. A JID identifies one job chain, but the same JID
can have more than one archived record: a newer retry revision, a record
moved between `retry`/`dead`/`schedule`, or a replaced payload. An approval
that only names the JID cannot bind the operator's choice to the exact
archive row that was selected, and the archive removal + queue push are not
a single atomic operation, so an interrupted call can leave the submission
status unknown.

`Sidekiq::ApprovedRedelivery` adds a one-time approval flow that binds the
permission to the selected archived record through three coordinates:

- **Record version** (`record_version`) — `sha256` fingerprint of the exact
  archived member bytes (`JobRecord#record_version`). Any payload revision
  changes the version.
- **Source collection** (`source_collection`) — the sorted-set name the
  record lives in: `retry`, `dead` or `schedule` (`SortedEntry#source_collection`).
- **Job identity** (`job_identity`) — the Sidekiq `jid` carried by the
  payload.

The approval is single-use and the redelivery is an idempotent operation
keyed by the approval. The approval is claimed exactly once; recovery of an
uncertain/interrupted submission reconciles the same operation against the
real queue and never submits a second message or consumes the approval again.

## Components

- `Sidekiq::ApprovedRedelivery::Binding` — the three-coordinate permission
  value object (`==`/`to_h`/`from_h`).
- `Sidekiq::ApprovedRedelivery::Approval` — the issued one-time grant
  (`active`/`consumed`/`revoked`, optional TTL, denial trail).
- `Sidekiq::ApprovedRedelivery::Decision` — permission result with
  `ALLOWED`/`DENIED`, a reason code (`approved`, `record_version_mismatch`,
  `source_mismatch`, `job_identity_mismatch`, `record_not_found`,
  `approval_consumed`, …), the expected vs live binding and per-dimension
  check rows.
- `Sidekiq::ApprovedRedelivery::Operation` — the consumption record with the
  state machine `claimed → submitting → succeeded | uncertain | failed` and
  an append-only event trail plus the queue `Receipt` evidence.
- `Sidekiq::ApprovedRedelivery::Service` — `issue_approval`, `authorize`
  (read-only), `execute` (idempotent), `recover`, `view`.
- `Sidekiq::ApprovedRedelivery::MemoryLedger` — thread-safe in-process ledger
  for tests/demos.
- `Sidekiq::ApprovedRedelivery::RedisLedger` — JSON aggregates in Redis with a
  `SET NX` claim gate for durable deployments.
- `Sidekiq::ApprovedRedelivery::SidekiqArchive` — resolves rows through the
  real `RetrySet`/`DeadSet`/`ScheduledSet` Data API and returns
  `ArchivedRecord` DTOs carrying the native `SortedEntry`.
- `Sidekiq::ApprovedRedelivery::SidekiqQueueTransport` — removes the exact
  member with `ZREM <set> <member>` and pushes through `Sidekiq::Client`,
  returning a receipt with queue-length evidence.
- `Sidekiq::ApprovedRedelivery::QueueInspector` — reconciles an uncertain
  operation by scanning the queue list for the bound JID.
- `Sidekiq::ApprovedRedelivery::Reporter` — renders the per-case permission
  status, action and evidence report (also shown on the Web evidence page).

## Web endpoints

The existing `/retries/:key`, `/morgue/:key` and `/scheduled/:key` actions
are unchanged. The approval-gated flow is added alongside them:

- `POST /approved-redelivery` — parameters `approval_id`, `source`
  (`retry|dead|schedule`), `key` (`<score>-<jid>`), optional `recover`.
  Returns JSON when `Accept: application/json` (status `200` succeeded,
  `202` uncertain, `403` denied, `409` failed) or the HTML evidence page.
- `GET /approved-redelivery/:approval_id` — the approval binding and how
  its single operation was consumed (state, receipt, events).
- `POST /approved-redelivery/:approval_id/recover` — reconcile/resume the
  same operation after an interruption.

The Web app uses `Sidekiq::ApprovedRedelivery.web_service` (default:
`MemoryLedger` + the real Sidekiq adapters). Wire a durable
`RedisLedger` (and your approval-issuing system) by assigning a configured
`Service` before serving requests.

## Semantics

1. The approval is issued from the exact selected record
   (`Binding.for_record(source, record.record_version, record.jid)`).
2. Execution re-resolves the current archive row from the locator and
   requires all three coordinates to equal the binding. A same-JID record
   with a different version is `record_version_mismatch`; a row now in
   another collection is `source_mismatch`; a missing row is
   `record_not_found`. Denials do not claim the approval and perform no
   queue write.
3. On success the ledger atomically claims the approval and creates one
   operation; the transport removes the archive member and pushes the
   message (manual `retry` adjusts `retry_count` exactly like
   `SortedEntry#retry`; `schedule` uses the `add_to_queue` semantics).
4. If the queue submission outcome is unknown after the write, the
   operation is `uncertain` and keeps the partial receipt coordinates.
   `recover`/a repeated `execute` loads the same operation, inspects the
   queue and promotes it to `succeeded` with reconciliation evidence when
   the message is present. It never calls the transport again.
5. A repeated `execute` for a consumed approval replays the same operation
   and result (`replayed: true`); the queue receives exactly one message.

## Offline verification

No Redis server or network is required; the tests use an in-memory
Redis-shaped double and scripted queue transports:

```sh
.feedback/bundle-env exec ruby -Ilib -Itest \
  test/approved_redelivery_acceptance_test.rb --verbose
```

The suite covers the three required cases — successful redelivery through
the real `SortedEntry`/`Sidekiq::Client` path, invalidated records
(same JID/new version, deleted row, cross-collection move, JID mismatch)
and the unknown-submission/interruption recovery across a fresh ledger
instance — plus Rack `MockRequest` coverage of the Web endpoints and an
independent-style boundary probe reusing the doubles.

A standalone demonstration prints the permission status, redelivery action
and evidence for each case:

```sh
.feedback/bundle-env exec ruby -Ilib examples/approved_redelivery_demo.rb
```
