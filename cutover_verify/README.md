# T12 pool-generation handover verification

Companion verification for `FB-20261209-SS-T12`
(“保留连接池代次交接中租出的会话”).

## Root cause

`PoolConnectionHolder.release()` decided reuse-vs-teardown once, before the
asynchronous `Connection.reset()` completed. The pool generation
(`Pool._generation`, advanced by `expire_connections()`), the leased holder
lifetime (`_in_use`/proxy), and the reset completion are independent async
points. If a generation advance or pool shutdown landed while the reset was
in flight, release still called `_release()`, which unconditionally re-queued
the holder. A borrower already parked on the empty queue could then receive
that holder just as `Pool.close()`’s teardown closed the same connection — the
intermittent “another request is handed the session that is exiting”
mis-delivery. A closing pool also had no way to fail parked acquirers, and
`close()` waits for every lease before closing any idle connection, so idle
retirement could not meet the 2 s reclaim budget while a pre-cutover
transaction was still open.

## Fix (`asyncpg/pool.py`)

* Release re-checks generation and `Pool.is_closing()` at the reset
  completion point and closes a stale/retiring session instead of re-queuing
  it.
* `PoolConnectionHolder._release()` never re-enqueues a holder once the pool
  is closing/retired.
* `_PoolConnectionHolderQueue.fail_waiters()` fails acquisitions parked on an
  empty queue during terminal shutdown with a clear `InterfaceError`.
* `Pool.close()` fails parked waiters and coalesces with an in-flight
  `retire()` drain.
* New public `Pool.retire()`: stops lending immediately, fails queued
  acquirers, closes **idle** connections right away (≤2 s reclaim), leaves
  leased transactions untouched, and closes their sessions on release without
  re-entering the borrow queue; a background drain marks the pool closed.
  Each holder owns at most one connection, so the peak stays within
  `max_size` per pool and the active pair within the sum of the two caps.

## Checks

* `race_check.py` — deterministic state-machine oracle over the real
  `Pool`/`PoolConnectionHolder` with a scriptable fake backend. Stretches the
  reset completion and races release vs waiting acquirer vs close/retire.
  On the pristine baseline it reports the exact bad handoff
  (`proxy detached (_con=None)`) in ~all iterations; on the patched code
  hundreds of iterations report `RACE_CHECK_OK` with zero bad handoffs and
  clean `InterfaceError` rejections for shutdown waiters.

  ```sh
  .venv/bin/python cutover_verify/race_check.py 200
  .venv/bin/python cutover_verify/retire_check.py
  ```

* `../tests/test_pool.py` — regression tests:
  `test_pool_generation_change_during_reset`,
  `test_pool_close_fails_waiting_acquirer_without_handoff`,
  `test_pool_retire_reclaims_idle_while_lease_open`,
  `test_pool_retire_fails_queued_acquirer`. Run with a PostgreSQL cluster
  (`python -m unittest tests.test_pool.TestPool -v` or pytest).

* `../.feedback/t12_cutover.py` — full two-real-PostgreSQL acceptance:
  two pools with declared caps, three load streams, a crossing transaction,
  confirmed cutover, `retire()` idle-reclaim timing, routing by real
  `inet_server_port()`/`pg_backend_pid()`, commit receipt and cross-database
  visibility, connection peaks and per-request records. Writes
  `cutover_verify/evidence/t12-peer-<n>.json` and prints
  `T12_SCENARIO_OK`.

  Local two-cluster run (the desktop review’s `pg_lab.py` sets the same
  `LAB_OLD_*`/`LAB_NEW_*` variables):

  ```sh
  python .feedback/t12_cutover.py --peer 0
  ```

  Batch Linux lab with three independent peer containers:

  ```sh
  ./cutover_verify/run_lab.sh            # PEERS=3, 240 s
  PEERS=1 T12_ROUNDS=2 ./cutover_verify/run_lab.sh
  ```
