# T016 — 活动事务内投递跨连接重载（Que × 双 PostgreSQL 切流）

Reproduction and acceptance harness for `feedback-20261210-system-storage-400-T016`.
It runs inside the isolated Linux lab (two independent Postgres fixtures,
`LAB_OLD_HOST`/`LAB_NEW_HOST`, 1–4 peer clients) with the workspace mounted at
`/work` and `RUBYLIB=/work/lib`, so it exercises the patched Que directly.

## Defect

The application writes a business row and enqueues a `Que::Job` (the archive
job) inside one PostgreSQL transaction. During a cutover to an independent new
database, a crossing transaction starts on the old connection; before its
late `Job.enqueue`, `Que.connection_proc` is hot-reloaded to the new library.
With the pristine pool, the enqueue checks out the replacement target and
inserts `que_jobs` in autocommit on the new database; when the old transaction
rolls back, the archive job survives as an orphan and is later executed.

Numeric `que_jobs.id` sequences are independent on the two libraries and
collide (the same id names different business keys), so correlation must use
the business key carried in `args`, never the numeric id.

## Fix

`lib/que/connection_pool.rb` keeps a thread-local stack of outer checkout
frames. When a nested Que checkout runs through a *different* pool (for
example after `Que.connection_proc=` replaced `Que.pool`) and the innermost
outer frame is still inside a transaction, the nested SQL — including
`Job.enqueue` and the transaction's `COMMIT`/`ROLLBACK` — stays on that
transaction's connection. The original same-pool reentrancy checks and the
cross-thread checkout guards are unchanged.

`lib/que/utils/json_serialization.rb` also accepts the json 3.x gem shipped in
the verification image (the `create_additions` option was removed there); on
older json releases it keeps passing `create_additions: false`.

A regression spec lives at
`spec/que/connection_pool_transaction_affinity_spec.rb`.

## Run

Deterministic before/after case (single peer):

```bash
python3 .lab/lab.py --seconds 150 -- bash -lc '
  ruby t016/repro.rb setup
  T016_OUTCOME=rollback ruby t016/repro.rb single
  T016_OUTCOME=commit   ruby t016/repro.rb single'
```

Focused crossing matrix (used for the baseline mutation check):

```bash
python3 .lab/lab.py --seconds 150 -- bash -lc 'ruby t016/cross_check.rb'
```

Pool semantics regression:

```bash
python3 .lab/lab.py --seconds 120 -- bash -lc 'ruby t016/pool_check.rb'
```

Full three-client continuous cutover acceptance (3 peers, ~20 s write window;
peer 0 reconciles by business key, drains jobs through `_run`, writes
`t016/state/verdict.json` and prints `T016_VERDICT`):

```bash
python3 .lab/lab.py --peers 3 --seconds 220 -- bash -lc '
  if [ "$LAB_PEER" = "0" ]; then ruby t016/setup_all.rb; fi
  exec ruby t016/load.rb'
```

## Observed result with the fix

The three-peer run recorded in `VERDICT-green.json` (and `state/verdict.json`):

- `ok: true`, `violations: []`; 13,775 ledger writes from 3 independent
  clients over a 20 s window, 0 client/drain errors and 0 timeouts.
- 9 injected crossing rollbacks (3 per client): no business row and no job
  or archive run on either library.
- 9 injected crossing commits plus 13,766 healthy commits: exactly one job
  and one archive run per business key (`jobs_old=5549=runs_old`,
  `jobs_new=8217=runs_new`), all on the library where the business
  transaction committed; zero cross-library leakage.
- 5,549 colliding numeric job ids across the two sequences, each mapping to a
  different business key (`same_biz: false`).
- Healthy transaction P95 ≈ 0.72 ms on the old phase and 0.74 ms on the new
  phase; P95 delta `+0.021 ms` (budget +50 ms); per-request max ≈ 5.2 ms.

Against the pristine `lib/que/connection_pool.rb` (mutation), the same
`cross_check.rb` fails with 4 violations (exit 2): rolled-back crossings leave
`new_jobs=1` orphans and committed crossings land their job on the new library
while the business row commits on the old one. With the fix the identical
script exits 0 with `CROSS_CHECK violations=0`. `pool_check.rb` (7/7) and
`thread_check.rb` (the two threaded reentrancy/guard cases from
`spec/que/connection_pool_spec.rb`) also pass.
