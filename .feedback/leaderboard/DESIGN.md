# Cutover-safe leaderboard: design notes

This package keeps a ranked leaderboard correct and readable while its backing
Redis is migrated from one instance to another, with continuous score writes
and readers holding page tokens issued before the cutover.

## Why a plain ZSET is not enough

A Redis sorted set orders equal scores lexicographically by member name. That
tie order is an artifact of the individual server: rebuilding the set on a new
Redis (different insertion order, re-adding removed members, different encoding
paths) reorders tied rows. Offset pagination (`ZREVRANGE start stop`) then
silently duplicates or skips members as the set mutates underneath a reader,
and a token from the old deployment has no defined meaning on the new one.

## Four guarantees and how each is provided

1. **Deterministic total order on both stores.** Every ZSET member is a
   fixed-width key `rank-score:join-seq:member-id` built by `encoding.py`. The
   score is offset to a non-negative integer and 9's-complemented so a plain
   ascending lexicographic scan is descending numeric order; the join sequence
   is a monotonic, never-reused counter that breaks ties by earliest arrival.
   Because the ordering is fully contained in the key string, two stores that
   apply the same writes produce byte-identical order regardless of server
   internals. Deleting and re-adding a member allocates a fresh sequence, so a
   returning member takes a new position instead of resurrecting a stale one.

2. **Gap/duplicate-free pagination under live writes.** Reads use key-set
   pagination: each cursor stores the encoded boundary row, and the next page is
   `ZRANGEBYLEX (boundary +`. Inserts, score changes and deletes move rows but
   never shift an offset, so a boundary row is never repeated and a deleted
   boundary simply disappears. Rows that cross the cursor while a reader pauses
   are shown at most once on the walk, never twice.

3. **Explicit cursor expiry, never silent re-interpretation.** Cursors are
   opaque, HMAC-signed tokens (`tokens.py`) carrying the dataset generation,
   the boundary row, a TTL, and the *read epoch* (the physical store that served
   them). A forged or malformed token, an elapsed TTL, or a generation/epoch
   whose store has been retired raises `CursorExpired`, which the client maps to
   a clear "restart from page one" status. The service never falls back to
   re-running an old cursor against a different ordering.

4. **Zero-loss, zero-failure writes during the handoff.** Writes commit on the
   primary first, then replicate to the replica (`leaderboard.py`). A replica
   outage never fails the caller: the primary commit is durable and the change
   is also appended to a per-generation WAL stream. The reconciler
   (`manager.py`) replays the WAL idempotently (every mutation carries an
   `op_id`, suppressed by each store's `ops` hash), so retries after a partial
   failure cannot double-apply. Cutover is refused until the WAL backlog is
   zero.

## Atomicity

Each store's read-modify-write runs inside one Lua script (`scripts.py`):
score update, join-sequence binding, deterministic re-encoding, ZSET rewrite,
WAL append and the idempotency check move together. Concurrent increments
therefore cannot compute an encoding from a stale score. The join counter is
`INCR`'d on the primary only when a member is new; that reserved value is passed
to the replica so both stores bind the identical sequence. The one non-atomic
step (check membership, then INCR) only spends a sequence number under a racing
insert; it can never corrupt ordering because the authoritative member-to-
sequence binding is set inside the script.

## Generations vs. read epochs

These are deliberately separate concepts:

- A **generation** (`gN` key suffix) is an immutable dataset epoch. The cutover
  does not create a generation; it swaps which physical store is primary, so the
  data keys and every cursor boundary stay valid across the swap.
- A **read epoch** identifies the physical store that served a cursor. During
  the legacy-read window both epochs are routable; retiring the old store drops
  its epoch, turning pre-cutover cursors into explicit expiries.

## Migration state machine

1. `DUAL_WRITE` — old primary, new replica; reconciler drains WAL gaps.
2. Cutover at zero backlog — roles swap, a new read epoch is added; old epoch
   stays routable for the cursor TTL window.
3. `RETIRED` — old store detached; its cursors now return `CursorExpired`.

## Performance

The read hot path issues one lexicographic range command (the server-side cost
of `ZRANGEBYLEX` matches `ZRANGE`) and decodes rows with fixed-offset slicing
and a translate-table digit complement. `tests/bench_p99.py` compares a fully
decoded page on both paths across many batches; the median per-batch P99 ratio
stays around 1.1, within the 1.25 budget. Microsecond-level P99 on a shared lab
is jitter-dominated, which is why the guard uses the median ratio over batches.

## Layout and verification

- `encoding.py` — deterministic key codec and fast decode.
- `tokens.py` — versioned, signed, TTL-bearing cursors.
- `scripts.py` — atomic Lua for upsert, absolute-set and remove.
- `leaderboard.py` — dual-write writes, key-set reads, epoch routing.
- `manager.py` — WAL reconciliation and the cutover state machine.
- `errors.py` — `StoreUnavailable`, `CursorExpired`, `StaleGeneration`.
- `tests/run_checks.py` — zero-dependency integration runner for the lab Redis.
- `tests/test_concurrency.py`, `e2e_cutover.py`, `bench_p99.py` — concurrency
  invariants, the end-to-end handoff drill, and the P99 guard.
