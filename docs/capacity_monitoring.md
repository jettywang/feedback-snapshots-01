# Connection Pool Capacity Monitoring

How to read a `ConnectionPool`'s capacity correctly, which readings justify
scaling out, and which also require a lifecycle signal. A dashboard that shows
only `available` merges states that on-call must treat differently.

All numbers below are the real, observable behaviour of this gem. They are
reproduced by `examples/capacity_probe.rb` and asserted by
`test/test_capacity_monitoring.rb`.

## The counters

| Reading | Source | Meaning |
| --- | --- | --- |
| `size` | `ConnectionPool#size` | Configured maximum number of objects (`TimedStack#max`). |
| `available` | `ConnectionPool#available` | Free slots *right now*. Computed as `max - created + que.length`. It counts both "not created yet" and "returned and idle". |
| `idle` | `ConnectionPool#idle` | Objects already created that sit unused on the stack (`que.length`). |
| `created` | internal `TimedStack @created` | Objects built so far (read-only). |
| `shutdown` | internal `TimedStack @shutdown_block` | `nil` while live; truthy while a `shutdown`/`reload` is in effect (read-only). |

Key identities that follow from the implementation:

- `available = size - (created - idle)`, so `created - idle` is the number of
  objects currently checked out (in use).
- `available` is a *slot* count, not an object count. A never-used pool and a
  shut-down pool can both report a full `available` while holding zero objects.
- There is no public predicate for "the pool is shut down". The only public
  signal is the `ConnectionPool::PoolShuttingDownError` raised by the next
  `checkout`/`pop`.

## The four states (single pool, `size: 1`)

| State | size | available | idle | created | shutdown | Next real borrow |
| --- | --- | --- | --- | --- | --- | --- |
| never created (lazy) | 1 | 1 | 0 | 0 | false | creates and returns a new object |
| idle (one reusable object) | 1 | 1 | 1 | 1 | false | returns the **same** object (identity preserved) |
| saturated (the object is in use) | 1 | 0 | 0 | 1 | false | fast borrow raises `TimeoutError`; a patient borrower blocks and is woken on return |
| after normal `shutdown` | 1 | 1 | 0 | 0 | true | raises `PoolShuttingDownError`, always |

Identity note: an idle object is handed back by the same object identity on the
next borrow (`assert_same` in the tests). On `shutdown` the object is passed to
the shutdown block and removed; a later `reload` builds a brand-new object, so
identity is intentionally not preserved.

## Transient saturation versus "not taking work"

Both can surface as a failed/blocked borrow, but they have different causes and
require different handling.

- **Temporarily full (live pool).** `available = 0`, `shutdown = false`, and
  `created = size`. Every object is checked out. A borrower that waits blocks on
  the condition variable; when a holder checks in, `TimedStack#push` broadcasts
  and the waiting borrower receives that exact object. Capacity returns without
  any restart. Disposition: wait / apply backpressure / consider raising `size`
  if this is persistent. Do **not** page as an outage.
- **Not taking work (closed pool).** `shutdown` is set and every `pop` raises
  `PoolShuttingDownError` before it even looks for a connection. No event can
  revive it (only a `reload` clears the flag, which also rebuilds objects).
  Disposition: this is a lifecycle event, not a capacity problem. Recreate or
  reload the pool; scaling `size` changes nothing.

The probe demonstrates the contrast with two pools of identical size: the
saturated one reads `available = 0` but recovers the moment the held object is
returned, while the closed one raises `PoolShuttingDownError` no matter what.

## What is enough to scale, and what needs a lifecycle check

- **Sufficient for a capacity decision (counters alone).**
  - `available > 0` and `idle > 0`: spare, warm objects exist; do not scale.
  - `available > 0` and `idle = 0`: headroom exists but the next borrow must
    build an object (cold start). Scale only if object creation is expensive or
    latency-sensitive.
  - `available = 0` with `created = size` and the pool is live: genuinely out of
    headroom. If sustained, raise `size`/add capacity; if momentary, rely on
    wait-and-wake.
- **Requires a lifecycle signal in addition to counters.**
  - Distinguishing **never created** from **shut down**: both read
    `available = size, idle = 0, created = 0`. Only the `shutdown` flag (or a
    probe borrow that raises `PoolShuttingDownError`) separates them.
  - Deciding whether an `available = 0` reading is recoverable: a live saturated
    pool recovers on the next return; a closed pool never does. Check the
    lifecycle state before treating zero capacity as an incident versus normal
    contention.

A practical rule for monitoring code: emit `size`, `available`, `idle`, and
`created` together, and track shutdown/reload as a separate boolean event (for
example, set it around your own `shutdown`/`reload` calls, or alert on
`PoolShuttingDownError`). Do not infer liveness from `available`.

## What an `available`-only panel conflates

1. **`available = size`** is shown for both a *never-created, healthy* pool and a
   *shut-down* pool. The panel looks fully healthy on a pool that rejects every
   borrow with `PoolShuttingDownError`.
2. **`available = 0`** is shown for a *live, temporarily saturated* pool. Without
   the lifecycle flag you cannot tell whether the next borrow will block-and-wake
   (recoverable) or raise `PoolShuttingDownError` (terminal).

In short, one count cannot separate "can still create", "already full", and
"pool is closed".

## Reproducible sampling recipe

The demonstration is deterministic: threads block on `Queue` gates rather than
sleeps, so the same states and outcomes occur on every run.

```sh
ruby -Ilib examples/capacity_probe.rb
```

To sample a pool from application or monitoring code without changing its
behaviour, read the public counters and, only when liveness is in question, use
a non-mutating lifecycle read or a guarded probe:

```ruby
{
  size: pool.size,
  available: pool.available,
  idle: pool.idle,
  # read-only internal views, used here only for observability:
  created: pool.instance_variable_get(:@available).instance_variable_get(:@created),
  shutdown: !pool.instance_variable_get(:@available).instance_variable_get(:@shutdown_block).nil?
}
```

A zero-timeout probe borrow reports the *fate* without waiting, and must be
rescued for both error families because `ConnectionPool::TimeoutError` inherits
from `Timeout::Error`, not from `ConnectionPool::Error`:

```ruby
begin
  pool.checkout(timeout: 0)   # then check it back in if it succeeds
rescue ConnectionPool::PoolShuttingDownError
  :closed      # lifecycle problem, not capacity
rescue ConnectionPool::TimeoutError
  :saturated   # live but no free slot right now
end
```

Run the regression checks with:

```sh
.feedback/bundle-env exec ruby -Ilib -Itest -e 'require_relative "test/test_capacity_monitoring.rb"'
```
