# T40 — Queue-generation isolation across a Sidekiq Redis cutover

Reference harness for `FB-20261209-SS-T40` (*换端时隔离被提前取出的不同队列世代*).

## The failure

Sidekiq queues have very different service times: a saturated `heavy` queue
(long jobs, continuous backlog) and a latency-sensitive `light` queue
(trivial jobs whose **start** latency must stay under 150 ms at P99).

With one capsule configured in strict order

```ruby
config.queues = %w[heavy light]   # all weights 0 => :strict
```

every `BRPOP queue:heavy queue:light` returns from `heavy` whenever it is
non-empty. All processor threads of that single capsule share one pool and
can be inside long `HeavyJob#perform` calls, so when the old end's heavy
queue "comes back" after the Redis switch the light queue is starved again.

Moving queue keys between Redis instances cannot fix this: a job already
`BRPOP`'d lives as an in-memory `Sidekiq::BasicFetch::UnitOfWork` in the
fetcher process, and cross-queue priority is decided by the capsule's fetch
scheduling and thread pool.

## The fix pattern

1. **Isolate queue classes into separate capsules.** Each capsule has its
   own fetcher, processor threads and Redis pool, so heavy saturation cannot
   delay light starts. This is stock Sidekiq capsule support, wired by
   `Sidekiq::Cutover::Topology.configure_isolated`
   (`lib/sidekiq/cutover.rb`):

   ```ruby
   Sidekiq::Cutover::Topology.configure_isolated(
     config,
     heavy_queues: ["heavy"],
     light_queues: ["light"],
     heavy_concurrency: 8,
     light_concurrency: 6
   )
   ```

   The old and new Redis generations are separate operating-system processes
   (`REDIS_URL` per side); within each process the heavy and light capsules
   are independent.

2. **Make the handover linearizable with an epoch.**
   `Sidekiq::Cutover::Epoch` publishes `{active: old|new, switched_at_us}` to
   a shared coordination Redis. The routing producer polls the epoch and sends
   each new light job to the active endpoint.

3. **Keep pre-fetched work on its owning generation.** A job fetched before
   the switch is already held by the old worker's `Processor#job`; it runs to
   completion on the old end. `BasicFetch::UnitOfWork#requeue` (used by
   `Manager#hard_shutdown`) pushes the payload back to the same
   `queue:<name>` key on that capsule's Redis — its deterministic destination.
   The harness never copies in-flight payloads between endpoints, so an
   already-succeeded job is never executed a second time.

4. **Verify with both Redis queue states and execution IDs.** Every job
   reports a per-JID start/done ledger and the `side:pid` that executed it;
   the orchestrator reconciles queue contents on both Redis instances.

`Sidekiq::FairFetch` (`lib/sidekiq/fair_fetch.rb`) is an opt-in fetcher for
deployments that must share one capsule across weighted queues: a
thread-safe weighted round-robin cursor gives every queue a bounded turn at
the front of each `BRPOP` command (no random starvation). The capsule split
remains the structural guarantee for long heavy jobs.

## Run the acceptance harness

On a host with Ruby 3.3 + the locked gems (`.feedback/ruby-env.sh`) and
`redis-server` (Homebrew at `/opt/homebrew/bin/redis-server` is detected
automatically):

```sh
bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb isolated
```

It spawns two throwaway Redis instances on random loopback ports, two Sidekiq
worker processes (old/new, isolated capsules) and five producer processes
(heavy + fixed light on each side plus an epoch-routed light stream), then:

- drives sustained heavy load on both ends;
- pushes a `QGHandoverJob` to the OLD light queue, waits until the old worker
  holds it inside `perform`, proves it left the old Redis queue, switches the
  epoch to `new`, holds for a cross-over interval, releases the gate;
- asserts the handover JID executes exactly once on the old PID and never on
  new;
- measures light enqueue→perform-start microsecond latencies on both sides and
  asserts **P99 < 150 ms**;
- asserts zero producer submit failures and zero worker job errors;
- reconciles the per-JID execution ledger (exactly one start/done and one
  executor per JID) and both Redis queue states (no JID on both ends, queues
  drained);
- prints `QG_LATENCY ...`, `QG_RESULT {...}` and exits non-zero on any
  failed check. `QG_RESULT_FILE=/path.json` additionally writes the summary.

Control runs:

```sh
# Diagnostic before/after contrast: naive strict single-capsule [heavy,light]
# under saturated 200 ms heavy jobs; prints QG_BASELINE with
# starvation_reproduced=true.
bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb baseline

# Isolated acceptance followed by the baseline control.
bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb all
```

In the batch Linux lab the two backing Redis services are injected as
`LAB_OLD_HOST/LAB_OLD_PORT/LAB_NEW_HOST/LAB_NEW_PORT`; the harness uses them
directly and does not spawn Redis:

```sh
python3 .feedback/lab.py --seconds 240 -- \
  bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb all
```

## Tunables

All durations/rates/concurrencies are environment variables documented at the
top of `queue_generation_verify.rb` (`QG_MEASURE_SECONDS`, `QG_HEAVY_RATE`,
`QG_HEAVY_SLEEP_MS`, `QG_LIGHT_RATE`, `QG_HEAVY_CONCURRENCY`,
`QG_LIGHT_CONCURRENCY`, …). Lower them for a fast smoke run.

## Unit tests

```sh
bash .feedback/ruby-env.sh test/queue_generation_test.rb
```

Covers the FairFetch rotation bound/order, capsule topology/pool isolation,
the generation registry, the Redis epoch protocol (with a stub client) and
the P99 ranking used by the acceptance checks.
