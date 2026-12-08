# On-call mitigation: bounded compiled-query cache

## Incident shape

The reporting service dynamically assembles SQL with many different
structures. A single tenant issuing distinct statement shapes produces a
new compiled cache key on every request, so the engine pays full compiler
CPU for each one and its `LRUCache` grows toward the pruning threshold,
raising RSS. Healthy tenants reuse a small fixed set of statements that
stay cache-hot, and another tenant may hold a long-lived streaming cursor.

The mitigation is applied **inside the running process**: no restart, no
pool disposal, and no interaction with open DBAPI cursors. SQLAlchemy only
references `Engine._compiled_cache` while compiling or looking up a
statement; an executing cursor already holds its compiled statement and
result set, so swapping the cache pointer cannot change its rows.

## Files

- `runtime_cache_control.py` - importable runtime controls.
  - `cap_compiled_cache(engine, capacity, budgets=...)` replaces the
    engine cache with a bounded `BudgetedCache`, optionally carrying the
    most recently used entries over so hot queries stay warm.
  - `slim_compiled_cache(engine, capacity, budgets=...)` shrinks the
    cache again while the workload (and any cursor) keeps running.
  - `enforce_budgets(engine, {tenant: n})` limits how many new statements
    each tenant may compile; the budget is checked on a cache miss
    **before** the compiler runs, so rejected requests cost no compile
    CPU. Tenants without an entry are unlimited.
- `lab_benchmark.py` - single-process acceptance harness (see below).
- `run_acceptance.sh` - wraps the harness with `perf record -g` on Linux
  and falls back to the built-in stack sampler elsewhere.
- `test_runtime_cache_control.py` - unit tests for bounds, budgets and
  cursor safety.

## Sizing against the 16 MiB hot-cache budget

A compiled entry measures about 23 KiB resident on this workload, and an
`LRUCache(capacity, threshold=0.5)` peaks at `capacity * 1.5` entries
before pruning:

- `capacity=400` -> 600 entries peak -> about 13.5 MiB.
- `capacity=200` -> 300 entries peak -> about 6.6 MiB.

Both stay within 16 MiB; `DEFAULT_CAPACITY=400` is the first adjustment and
200 is the second, tighter adjustment used while the long cursor is open.

## Acceptance scenario

One process runs the whole sequence:

1. Warm the healthy tenant and record its P99 baseline.
2. Open one streaming cursor (4,000 rows) and read only the head.
3. **Incident**: 2,000 structurally distinct short queries against the
   default cache.
4. **Adjustment 1**: `cap_compiled_cache(..., 400)` plus per-tenant
   budgets; rerun the 2,000 queries.
5. **Adjustment 2**: `slim_compiled_cache(..., 200)` with the cursor still
   open; rerun the 2,000 queries, then drain the cursor and checksum it.

Compile time and database wait are separated two ways:

- engine events time the exact DBAPI wait
  (`before/after_cursor_execute`) and the compiler invocation;
- a stack sampler buckets live frames into `compile`, `db_wait` and
  `other`, matching how a `perf record -g` call graph is reviewed.

RSS (`ru_maxrss`) is captured at every phase boundary.

The Python-level sampler sees compiler frames but cannot see inside a
compiled-C DBAPI call, so its `db_wait` bucket stays zero; authoritative
database wait comes from the engine-event timer (`db_wait_seconds`) and, on
Linux, the native `libsqlite3`/`libpq` symbols in the perf report.

Run it:

```sh
.venv/bin/python -m pytest tools/oncall -q
sh tools/oncall/run_acceptance.sh
# or on the Linux lab with perf privileges:
python3 .feedback/lab.py -- sh /work/tools/oncall/run_acceptance.sh
```

Expected assertions: the cursor returns all 4,000 identical rows, the hot
cache peak stays within 16 MiB, healthy-tenant P99 regresses by at most
20% versus baseline, noisy-tenant compile events/time drop sharply, and
over-budget requests are rejected while cached queries keep working.
