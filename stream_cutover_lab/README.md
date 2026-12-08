# Redis Streams cutover lab (old Redis -> independent new Redis)

Live, two-instance exercise for moving consumption of a Redis Streams pipeline
from an old Redis to a separate new Redis **while the producer keeps writing**.
It runs against the two real Redis instances provided by the lab fixture
(`LAB_OLD_HOST/PORT` and `LAB_NEW_HOST/PORT`), using redis-py consumer groups.

## What it proves

- **The original failure, reproduced.** With plain consumers and no shared
  idempotency, dual-write makes both instances execute every item: 40 items
  produce 80 effects and every item runs twice.
- **Exactly one business result per item.** A cross-instance idempotency ledger
  on the surviving (new) Redis is the authority. Both consumers compete for the
  same business key with an atomic `HSETNX` inside a Lua script; only the winner
  runs the effect, the loser records `superseded-by` and just `XACK`s.
- **Lost/slow old items are never lost or duplicated.** The old consumer is
  deliberately slow and then "blacks out", leaving entries in its PEL. After
  cutover a reaper reclaims the old group (`XAUTOCLAIM` for the stale PEL, then
  `XREADGROUP ">"` for unread backlog), applies the same idempotency key, and
  either executes once or confirms another owner already did.
- **The same stream ID is explainable on each instance independently.**
  Dual-write uses an explicit, identical stream ID on both Redis instances.
  Each instance keeps its OWN local ledger key (`cutlab:local:ledger`) mapping
  that ID to what it did (`executed` / `superseded-by:...` /
  `deferred-to-reaper` / `not-replicated`). The global dedup/effect store on the
  new Redis additionally holds the unique authoritative result.
- **Latency budget holds.** A 600-event benchmark compares a plain single-Redis
  consumer against the dual-write + `HSETNX` path. The P99 end-to-end
  (`XADD` -> work -> `XACK`) difference stays well under the +150 ms budget.

Claim (group delivery), business completion, and `XACK` are intentionally
separate steps in `Consumer.process_message`, so a crash between them leaves a
visible pending entry that the reaper later reconciles.

## Layout

- `lab_cutover.py` - self-contained producer, consumers, blackout, cutover,
  reaper, per-item audit and P99 benchmark.
- `run.sh` - entry point run in every peer; branches on `LAB_PEER`.
- `summarize.py` - prints the verdict from `out/cutover_report.json`.
- `out/` - run artifacts (`manifest.json`, `cutover_report.json`); git-ignored.

## Run

From the repository root (the fixture mounts this worktree at `/work`):

```sh
python3 .feedback/lab.py --peers 2 --seconds 230 -- \
  bash /work/stream_cutover_lab/run.sh
python3 stream_cutover_lab/summarize.py   # on the host, after the run
```

Peer 0 is the continuous producer; peer 1 runs both consumers, the blackout,
the cutover flag, the reaper, the final audit and the benchmark. Both peers
share the experiment network and the `/work` mount.

## Timeline

1. **Buggy baseline (no dedup).** 40 dual-written items execute on both sides.
2. **Dual-write steady state.** Producer writes the same explicit ID to both
   instances; old and new consumers race the idempotency key. Checkpoint T+10s.
3. **Old worker blackout (T+14s).** It stops while entries remain delivered but
   un-ACKed in its PEL; lag builds. Checkpoint T+22s.
4. **Cutover.** A flag flips the producer to new-Redis-only writes; the old
   stream/PEL freeze. Checkpoint T+47s.
5. **Reap.** The producer stops; a reaper drains the old group to zero pending
   and zero lag, executing only IDs nobody owns.
6. **Audit + benchmark.** Per-item reconciliation and the P99 comparison.

## Key names

- `cutlab:stream` - the pipeline stream (same name on both instances).
- `cutlab:dedup` (new Redis) - business-key -> winning owner token (`HSETNX`).
- `cutlab:effect` (new Redis) - business-key -> unique JSON result;
  `cutlab:effect:seq` is the monotonic effect sequence.
- `cutlab:local:ledger` (on EACH instance) - stream-ID -> local disposition.
- `cutlab:signal:{start,stop,cutover}` (new Redis) - producer lifecycle flags.
- `cutlab:buggy:*`, `cutlab:bench:*` - isolated keys for the two control tests.
