# T16 — Cluster pipeline redirects and cluster-generation cutover

Scenario `SS-261208-T16` (系统与存储 / 多容器真并发在线切流). A group of
feedback counter keys is migrated from a self-resharding **old** Redis
Cluster to an independent **new** Redis Cluster while three containers keep
sending pipelined writes. The old cluster emits alternating `ASK` (temporary,
per-command) and `MOVED` (permanent slot ownership); a late redirect can name
an old-cluster endpoint after the client has moved to the new cluster, and the
target address has short connection drops. The required outcome is a
continuous, zero-failure cutover whose counters reconcile exactly with
business request numbers, no cross-cluster influence for same-slot keys, no
count regression on hot rollback, and pipeline throughput ≥ 80% of baseline.

## How to run

The laboratory launcher (`.feedback/lab.py`) creates a fresh pair of 3-master
Redis 7 clusters per invocation and runs the command in up to four peer
containers with this worktree mounted at `/work` and `PYTHONPATH=/work`, so the
patched `redis/` package and this package are used directly.

```sh
# Fast mechanics probe (one peer, shortened timeline)
PEERS=1 QUICK=1 bin/cutover_drill

# Full acceptance: three concurrent request containers, full fault timeline
bin/cutover_drill

# Equivalent direct invocation
python3 .feedback/lab.py --peers 3 --seconds 240 -- \
    python3 -m cutover.scenario
```

Each run writes machine-readable evidence under
`.cutover-state/<LAB_EXPERIMENT>/` (git-ignored): `report.json`, `report.md`,
`topology.json`, `proxy.json`, `faults.jsonl`, `samples.jsonl`,
`peer-<n>.json` and `peer-<n>.ids.jsonl`. Peer 0 is controller and exits `0` only
when every criterion in `report.json` passes; `CUTOVER_DRILL_RESULT=PASS` is
printed to stdout.

A preserved passing three-peer run against the final tree is checked into
`cutover/evidence/fs2e0ab329267e4a77/` (215,952 requests, zero failures,
32/32 stale redirects fenced, exact request-id reconciliation, rollback
non-regression, throughput ratio 0.980).

Offline unit tests (no Redis needed):

```sh
.venv/bin/python -m pytest tests/test_cutover_drill.py -q
```

## Design

### Exactly-once counters keyed by business request id (`ledger.py`)

All keys of one experiment share a hash tag, so the whole group lives in one
slot `S` per cluster and every pipeline batch targets one node. For each
feedback `fb` there is a request-id set `cs:{tag}:req:{fb}` and a counter
`cs:{tag}:cnt:{fb}`. Writes are one atomic Lua script:

```lua
redis.call('SADD', KEYS[1], ARGV[1])      -- business request id dedup
local total = redis.call('SCARD', KEYS[1])
redis.call('SET', KEYS[2], tostring(total)) -- counter == distinct requests
return total
```

The script is idempotent: a pipeline replay after a mid-batch connection drop,
an ASK/MOVED resend or an outer re-batch applies the same request id once and
returns the unchanged cardinality. Counters are therefore always derivable
from the request-id set, which makes cross-cluster migration a union merge
(`MERGE_SCRIPT` chunks `SADD` + recompute) rather than an additive `INCR`
that could double-count or regress.

### Generation fence for stale cross-cluster redirects (`fence.py`, `redis/cluster.py`)

`redis.cluster.RedisCluster` / `NodesManager` gained an optional
`redirect_guard(host, port, kind) -> bool` hook. Before a `MOVED` patches the
slot table (`NodesManager.move_slot`) and before an `ASK` target is followed
in `RedisCluster._execute_command`, the remapped redirect address is checked.
`TopologyFence` only accepts endpoints of the client's own discovered topology
(seed + `CLUSTER SLOTS` addresses after `address_remap`). A rejected
cross-generation redirect is logged and the client rebuilds topology from its
own startup seeds and retries routed by slot; the foreign address can never
pollute the new cluster's slot cache. With no guard configured the library
keeps its historical accept-all behavior.

### Pipeline distinguishes answered from unknown writes (`redis/cluster.py`)

`NodeCommands.read()` used to mark **every** command of a node batch with the
connection error when reading the reply stream failed mid-batch, including
commands whose replies had already been parsed; the retry path then resent
those writes. It now preserves the parsed results of earlier commands and marks
only the failed command and the unread tail for retry. Combined with the
idempotent request-id script this gives committed/answered writes and
to-be-resent writes separate treatment.

### Fault coverage (`proxy.py`, `reshard.py`, `scenario.py`)

- **Slot moving under load** — `ClusterResharder` repeatedly runs the real
  `CLUSTER SETSLOT MIGRATING/IMPORTING` + `MIGRATE` + `SETSLOT NODE` cycle
  between the three old-cluster masters while all peers pipeline writes; the
  library's debug handler counts observed `ASK`/`MOVED` replies.
- **Late redirect from an old address** — a RESP-aware proxy fronts the
  new-cluster slot owner (peer-0 container, reached by all peers via
  `address_remap`) and, in bounded windows, replaces matching EVAL replies with
  synthetic `-MOVED <S> <old-owner-addr>` frames. The new-generation fence
  rejects them; injection and rejection counts are asserted.
- **Target address short disconnect** — the same proxy drops active tunnels
  and refuses new connections for sub-second windows on schedule; clients
  retry through the cluster/pipeline retry layers. Connection/timeout error
  counts are asserted.
- **Hot rollback with no regression** — the controller merges old→new before
  the cut and new→old before the rollback (union of request-id sets), samples
  both counters every second, and asserts the sampled timelines are
  non-decreasing and the final old-generation ledger equals the union of all
  peer receipts plus seeded ids.

### Isolation of same-slot keys

Unrelated business keys `iso:{tag}:probe` / `iso:{tag}:hits` share slot `S` in
**both** independent clusters, are seeded with distinct generation sentinels
and are only touched by controller-direct increments. Final assertions check
each cluster's decoy values/counters independently and that the new client's
slot map contains no old-cluster endpoint.

### Throughput gate

Each peer paces itself at `--rate-per-peer` (default 600 req/s, batch 48) with
the identical generator in the healthy `baseline` phase and across the
fault-active cutover phases. The report compares aggregate completed
requests/wall-seconds and fails unless `cutover_rps / baseline_rps >= 0.80`.

## Files

- `redis/cluster.py` — `NodeCommands.read` partial-read preservation;
  `NodesManager.redirect_guard` / guarded `move_slot`; guard-aware MOVED/ASK
  recovery in `RedisCluster._execute_command`; guard-aware pipeline MOVED
  patch loop; `RedisCluster(redirect_guard=...)` wiring.
- `cutover/model.py` — endpoints, hash tags, slot layout selection, ids,
  timing profiles.
- `cutover/ledger.py` — idempotent Lua apply, outer re-batch, union merge,
  ledger reads.
- `cutover/fence.py` — `TopologyFence`.
- `cutover/proxy.py` — RESP frame splitter and fault proxy fleet.
- `cutover/reshard.py` — real slot migration cycles.
- `cutover/board.py` — shared worktree phase/fragment protocol and redirect
  counters.
- `cutover/scenario.py` — three-peer timeline, controller, verification and
  markdown/json report.
- `tests/test_cutover_drill.py` — offline tests for framing, fencing, slot
  naming and the library hardening.
