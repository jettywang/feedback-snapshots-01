# Que dual-write / takeover / rollback coordination

A coordination layer that runs Que-style jobs across **two independent
PostgreSQL instances** with safe dual-write, takeover and rollback, using
**three writer containers** and zero data loss.

It does not replace Que; it isolates the cross-database correctness problem
Que cannot solve on its own (Que assumes a single database whose `bigserial`
ids and session advisory locks are globally authoritative).

## The problem

Two independent Postgres databases each mint job ids from their own sequence,
so the same local id exists on both sides. Que also uses LISTEN/NOTIFY payloads
that carry only the local `id`, and session-scoped advisory locks keyed by it.
During a takeover both sides briefly have processable work; a **late NOTIFY**
from the old side can reference a local id that now points at a different job on
the new side. Commit counts can look right while a business effect is produced
for the wrong job, twice.

## How correctness is achieved

### 1. A global identity, not a bare local id — `dualwrite/identity.rb`

`global_id = (origin_node << 48) | local_sequence`, stored in one signed
`bigint`. The originating node occupies dedicated high bits, so equal local
sequences on the two nodes never collide, and the id is monotonic per origin.
NOTIFY payloads and every internal correlation use the global id plus
`origin_node`; a bare local id is never used to identify a job.

### 2. NOTIFY is only a wakeup — `dualwrite/worker.rb`

A notification unblocks the poll loop; the worker always re-reads the
authoritative row before acting. A late or stale notification — including one
whose local id matches an unrelated job on the other database — therefore
cannot trigger an execution. A 100ms poll timeout also covers lost
notifications, scheduled jobs and lease expiry.

### 3. One owner per job, claimed atomically — `dualwrite/schema.rb`, `worker.rb`

Each row has `owner_node`. A claim is a single conditional
`UPDATE ... FOR UPDATE SKIP LOCKED` that only matches rows this node owns and
that are `ready`, or `leased` with an expired lease. The database serializes
competing claims, so while a lease is alive no second worker can match the row
(no duplicate execution). A heartbeat extends the lease while work is in
flight; if a worker stalls or dies the lease expires and the job is reclaimed
(never lost).

### 4. Fencing across two independent databases — `cluster.rb`, `worker.rb`

There is no shared monotonic counter between two independent Postgres
instances, so the cross-node fence is `owner_node` itself. A takeover runs
`ha_takeover(target)` on **both** databases, atomically re-homing every open
row to the surviving node. A deposed worker's completion write requires
`owner_node = self`; after re-homing it matches nothing and raises
`FencedOut`, so it cannot commit an effect. Each database additionally keeps a
local `ha_cluster_epoch` that advances on every handoff for same-node fencing.

### 5. Terminal state is propagated so work is never re-run — `terminal_sync.rb`

When a job finishes, its success/failure and the business output commit in one
local transaction, and a durable `ha_pending_terminal` marker records that the
peer replica must be moved to the same terminal state. The peer update is
best-effort (it cannot join the local transaction) and reconciled on failure
and before every takeover. This is what makes processing **exactly once**: the
peer's copy stops being an executable `ready` row, so a later takeover cannot
run it again.

### 6. Idempotent business output — `schema.rb`

`ha_outputs` is keyed by `global_id` with a unique constraint. Even under
at-least-once delivery a repeated effect collapses to a no-op, so the output
count is always exactly right.

### 7. Durable dual-write — `producer.rb`

The primary commit and a `ha_pending_replication` marker are one transaction;
the peer copy follows and clears the marker. If the peer is unreachable,
`reconcile_pending!` finishes the copy after the partition heals. Enqueue is
idempotent on `idem_key`, so a retried request returns the same global id.

## Topology

`Cluster` modes: `dual_write` (both nodes process their owned rows),
`old_active`, `new_active`. Takeover and rollback only change ownership and
fencing — rows are never deleted — and workers on a standby node idle and
resume automatically, so a rollback needs no process restart. Every open item
remains queryable through `Status.pending_on` / `Status.job_on` at all times.

## Layout

- `dualwrite/identity.rb` — global id codec
- `dualwrite/schema.rb` — identical DDL installed on both nodes
- `dualwrite/node.rb` — per-database connection pool
- `dualwrite/cluster.rb` — topology, takeover, rollback, fencing
- `dualwrite/producer.rb` — idempotent dual-write enqueue + reconciliation
- `dualwrite/worker.rb` — claim/lease/heartbeat/fence + output write-back
- `dualwrite/terminal_sync.rb` — cross-node terminal-state propagation
- `dualwrite/status.rb` — read-only cross-node status/introspection
- `spec/dualwrite_spec.rb` — acceptance suite (20 tests)
- `demo/smoke.rb`, `demo/end_to_end.rb` — runnable scenarios

## Running in the lab

The lab provides `LAB_OLD_HOST`/`LAB_NEW_HOST` (two independent Postgres) and
credentials. From the repo root:

```bash
python3 .lab/lab.py -- ruby /work/ha/spec/dualwrite_spec.rb
python3 .lab/lab.py -- ruby /work/ha/demo/end_to_end.rb
```

The end-to-end demo enqueues from three concurrent writers, performs
dual-write → takeover → rollback, injects a late NOTIFY with a colliding local
id, and asserts: exact output keys, zero duplicates, zero failures, wait under
500ms, no pending replication, and no leftover open jobs.
