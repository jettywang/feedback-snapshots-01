# Snapshot-coordinated settlement reporting

A small layer on top of `psycopg` that lets the three SQL sessions of one
settlement report read the **same PostgreSQL snapshot**, and that keeps reports
consistent during a near-zero-downtime cutover between two independent
PostgreSQL clusters.

It is a standalone package; the vendored `psycopg` / `psycopg_pool` trees are
not modified.

## Why snapshots are needed

A settlement report is split into several shard queries. If each shard runs in
its own session with the default read-committed behaviour, every statement can
see a different database version. During a cutover, when both the old and the
new database are still accepting writes, the report can then come back half
from the old cluster and half from the new one.

PostgreSQL solves the single-cluster case with exported snapshots:

1. one *leader* session starts `BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY`
   and calls `pg_export_snapshot()`, keeping the transaction open;
2. every *follower* session starts the same kind of transaction and runs
   `SET TRANSACTION SNAPSHOT '<id>'`;
3. all followers now share the leader's exact read horizon, regardless of what
   other transactions commit afterwards.

Two independently created clusters have independent transaction horizons. A
snapshot id is only meaningful inside the cluster that exported it, so it can
never be imported on the other server (PostgreSQL raises
`undefined_object: snapshot "..." does not exist`). The coordinator records
each cluster's `system_identifier` (from `pg_control_system()`) and refuses to
adopt a credential on a foreign cluster rather than silently mixing data.

## Components

| File | Responsibility |
| --- | --- |
| `coordinator.py` | Owns leader transactions; issues/adopts/releases snapshots; holds the cutover fence and authority epoch. |
| `credentials.py` | `SnapshotCredential` (the portable snapshot handle) and its terminal `SnapshotState` lifecycle. |
| `report.py` | `run_report()` opens one follower per shard, adopts the **same** credential on all of them before any query, then runs the shard queries. |
| `errors.py` | Exception hierarchy that distinguishes a fenced authority from a stale/foreign snapshot. |
| `demo.py` | End-to-end, two-cluster self-check run inside the lab. |
| `test_snapshot_report.py` | Deterministic state-machine unit tests (no live database required). |

### Credential lifecycle

```
ISSUED  ──release()──────────────► RELEASED      (normal end; unusable)
ISSUED  ──cutover()/close()──────► INVALIDATED   (fenced; clear unavailable state)
ISSUED  ──foreign/stale adopt()──► REJECTED      (server refused the snapshot)
```

States are terminal: a credential never becomes usable again.
`SnapshotCredential.raise_if_unavailable()` and the dedicated exception types
give callers a clear, catchable "this snapshot is no longer usable" signal.

## How each requirement is met

- **Three sessions, one snapshot.** `run_report()` issues one credential and
  adopts it on every shard connection in a first phase, before reading any row.
  Demo step `[1]` proves the three sessions return identical counts and ignore
  rows committed after the snapshot was taken.
- **No half-old / half-new report.** All shards are pinned to one snapshot id
  on one cluster identity before querying. A foreign-cluster adoption raises
  `SnapshotClusterMismatch` (demo step `[2]`).
- **One visible transaction point for an accepted report.** Every shard stores
  the credential's `cluster_identity`; `ReportResult.consistent` asserts they
  all match. A report either returns fully consistent data or raises.
- **New reports go to the new authority.** `cutover()` advances a monotonic
  epoch and flips the current authority; subsequent `issue()` calls export from
  the new cluster (demo steps `[3]`/`[3b]`).
- **Invalidated snapshots have a clear unavailable state.** Fenced credentials
  move to `INVALIDATED`; adopting them raises
  `SnapshotCredentialUnavailable(state="invalidated")` / `AuthorityFenced`
  (demo steps `[3b]`/`[4b]`).
- **Healthy writes, zero failures.** `HealthyWriter` pins each logical write id
  to one cluster and retries the same id until the commit is confirmed, so no
  logical row is lost or duplicated across clusters (demo step `[6]`).
- **Runtime within 130% of a single database.** The only added cost is one
  leader transaction plus `BEGIN`/`SET TRANSACTION SNAPSHOT` per shard. Demo
  step `[5]` measures the best-of-five coordinated run against a plain
  read-committed baseline and asserts the ratio is below `1.30` (observed
  ~`1.01–1.04`).

## Running

The end-to-end check expects the lab environment variables
(`LAB_OLD_HOST/PORT`, `LAB_NEW_HOST/PORT`, `LAB_USER`, `LAB_PASSWORD`,
`LAB_DB`) and two reachable PostgreSQL servers:

```sh
python3 .feedback/lab.py --seconds 180 -- \
    bash -lc 'cd /work && python3 -m snapshot_report.demo'
```

The state-machine unit tests need no database:

```sh
python -m pytest snapshot_report/test_snapshot_report.py -p no:asyncio
```

## Minimal usage

```python
from snapshot_report import SnapshotCoordinator, ShardSpec, run_report

with SnapshotCoordinator(old_conninfo, new_conninfo) as coord:
    credential = coord.issue()          # export on the current authority
    # ... pass the credential to any number of follower sessions ...
    coord.release(credential)

    result = run_report(
        coord,
        [ShardSpec("a", old_conninfo, "SELECT count(*) FROM ledger"),
         ShardSpec("b", old_conninfo, "SELECT count(*) FROM ledger"),
         ShardSpec("c", old_conninfo, "SELECT count(*) FROM ledger")],
    )
    assert result.consistent

    coord.cutover()                     # fence old, promote new, epoch += 1
```
