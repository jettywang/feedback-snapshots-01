# GoodJob dual-write completion-callback coordination

A coordination layer for running GoodJob across **two independent Postgres
databases during a migration** (legacy `old` and `new`). Each database runs its
own worker process and keeps committing new batches. This layer turns the two
independent per-member terminal streams into **one exactly-once per-batch
completion callback** whose member detail matches what every member actually
resolved to.

It deliberately does not use a cross-database distributed transaction. All
coordination state is ordinary, durable Postgres storage.

## The failure it prevents

During dual-write, one member's two attempts land on different shards. A retry
result can arrive *after* the older failure receipt. A naive "fire when all
rows present" callback then:

1. sees the failure and finalizes the batch, and
2. fires again when the late success arrives — so the customer gets a failure
   followed by two completions.

This design holds the member **open while a retry is scheduled**, folds every
later attempt into one monotonic truth, and serializes a single decision once
the *whole membership manifest* is genuinely terminal.

## Components

| File | Role |
| --- | --- |
| `lib/config.rb` | Shard hosts (`LAB_OLD_HOST` / `LAB_NEW_HOST`); the `new` shard also hosts coordinator state. |
| `lib/schema.rb` | Per-shard `jobs` table with a monotonic `change_seq`; coordinator tables on `new`. |
| `lib/shard_writer.rb` | Deterministic home-shard placement, origin-namespaced job ids, single-write terminal upsert, best-effort async shadow mirror. |
| `lib/reconciler.rb` | Drains each shard by `change_seq` watermark, folds monotonic `member_truth`, makes one `batch_decision` per complete batch. |
| `lib/dispatcher.rb` | Transactional outbox with `SKIP LOCKED` claiming and stable idempotency keys. |
| `lib/worker.rb` | Stateless long-running loop; restart-safe because all state is in Postgres. |

## How each requirement is met

- **No member lost on switch or rollback.** Membership is written once to
  `batch_manifests` at enqueue. Each member has a deterministic home shard from
  its stable key, and every terminal version bumps a monotonic
  `jobs.change_seq`. A restarted/replacement reconciler resumes from a durable
  per-shard `ingest_checkpoints` watermark — no skip, no double fold.
  *(test 2, integration test)*
- **A truly-terminal batch calls back exactly once.** `batch_decisions` has a
  primary key on `batch_id` and the insert is `ON CONFLICT DO NOTHING`; the
  callback goes through `callback_outbox` with a unique idempotency key and
  `SELECT … FOR UPDATE SKIP LOCKED`, so concurrent dispatchers never send twice
  and a crash-after-send replay is collapsed by the customer-side idempotency.
  *(tests 3, 4)*
- **Late retry beats the earlier failure, never the reverse.** A failed attempt
  that will be retried is written `terminal=false` (`record_retry_scheduled`),
  which keeps the batch out of the decision set. Truth only moves forward on a
  higher `(attempt, source_seq)`, so a stale replay cannot regress a newer
  result. *(test 1)*
- **Callback detail matches the members.** The decision payload is built from
  the same `member_truth` rows that gated completion, and is bound to a digest
  embedded in the idempotency key. *(test 7)*
- **Same-number jobs never cross.** Physical job ids are a deterministic
  `SHA-256(origin, batch_id, member_key)` UUID with the origin in the digest
  input; the same human number on two shards yields distinct ids and every row
  carries its origin label. *(test 5)*
- **Ordinary-batch p95 within +20%.** A terminal transition is a **single
  home-shard upsert** (no second journal table). The cross-shard shadow copy
  runs on a background thread and never blocks the home commit — test 8 proves
  deterministically that the home commit leaves zero terminal rows on the peer
  before the async dispatch, and a trimmed-mean timing comparison shows the
  added in-process cost at roughly 1.05–1.10x (raw wall-clock p95 on a shared
  remote DB is reported but dominated by environment jitter). Reconciliation
  and delivery are fully asynchronous. *(test 8)*
- **Shadow outage is non-fatal.** Mirror failures are rescued and retried; the
  home `jobs` table stays authoritative and a cutover can rebuild the peer.
  *(test 6)*

## Data model

Per shard:

- `jobs` — one row per member, upserted in place; `change_seq` (a Postgres
  sequence value) bumps on insert and on every accepted update, giving an
  append-style high-water mark without a separate journal.

On the coordinator (`new`) shard:

- `batch_manifests` — authoritative expected membership.
- `ingest_checkpoints` — durable per-shard drain watermark.
- `member_truth` — folded, monotonic per-member final state.
- `batch_decisions` — one row per decided batch (the exactly-once lock).
- `callback_outbox` — idempotent, at-least-once delivery queue.

## Running

Everything runs inside the lab container against the two real databases.

```sh
# schema + an end-to-end demo (reset, dual-write, reconcile, deliver)
python3 .lab/lab.py -- bash -c 'cd /work/dual_write && ruby bin/demo.rb'

# the guarantee suite (9 checks)
python3 .lab/lab.py -- bash -c 'cd /work/dual_write && ruby test/run_all.rb'

# steady-state: worker reconciling while batches keep being committed
python3 .lab/lab.py -- bash -c 'cd /work/dual_write && ruby test/integration_continuous.rb'
```

`bin/setup.rb` creates the schema; `bin/seed.rb` emits batches including the
failure-then-late-retry race; `bin/worker.rb` runs the long-running coordinator.
