# T08 — 在线换库时保护大对象本地编号归属 (`lo_cutover`)

Exercise `FB-20261209-SS-T08` (psycopg 3.3.10 / PostgreSQL 17, two independent
clusters `LAB_OLD_*` and `LAB_NEW_*`).

This directory adds a self-contained reference service and a live acceptance
harness for the scenario in the prompt: attachments live in PostgreSQL large
objects (LOs), the Psycopg service records the returned OID in a business
table, the old and new clusters allocate the same numeric OIDs for different
bytes, and a migration/cutover runs while independent upload and download
processes stay online.

## The failure being fixed

* **Same-number wrong object (同号错件).** An OID is a per-database handle.
  Two fresh clusters both hand out `16385`, `16386`, … for their first LOs,
  but those OIDs name unrelated bytes on each cluster. Copying the business
  table's OID values (or reusing the source OID on the target) makes a
  credential read the *new cluster's native* object with the same number.
* **Half object published early (取消的半件).** A segmented upload that has
  written some `lowrite` chunks but not committed must never be downloadable;
  a cancelled upload must remove the LO and every reference atomically.
* **Migration-before-completion.** The migrator may only copy committed,
  complete attachments; an in-flight upload has no committed credential row.
* **Cutover-window ambiguity.** A credential issued before the switch must
  keep returning the original complete bytes before and after the gate flips.

## Design invariants (how the code guarantees them)

1. **Credentials are stable logical handles; OIDs are local.**
   `lo_attachments(credential PK, content_sha256, content_len, oid, cluster,
   state)` stores the OID of the LO in the *same* cluster as the row. The
   credential token (`att_<uuid>`) is what clients hold; no code path ever
   sends a source OID to the other cluster.
2. **Uploads are one transaction.** `lo_create(0)` → `lo_open(INV_WRITE)` →
   bounded `lowrite` chunks (64 KiB, with short-write loop) → `lo_close` →
   insert the `complete` credential row (+ session row) all run inside one
   psycopg `Transaction`. Clean exit commits; exception / `cancel()` rolls
   back. PostgreSQL removes the rolled-back `pg_largeobject_metadata` /
   `pg_largeobject` rows, so a cancelled half vanishes and leaves no reference
   (verified live on PG 17: a rolled-back OID raises
   `UndefinedObject: large object … does not exist`).
3. **Migration copies bytes and allocates fresh target OIDs.**
   `migrate_credential()` streams the source LO through `loread` chunks into a
   NEW transaction that does `lo_create(0)` (a brand-new target OID, never
   the source number), streams with a running SHA-256, reads the target back
   and re-hashes, then upserts the NEW business row and `lo_migration_map`.
   Any mismatch/error rolls the target copy back. A per-credential
   `pg_advisory_xact_lock(9001, hashtext(credential))` serializes concurrent
   migrators (threads or independent processes) so one credential can never
   produce two target LOs. Migration is idempotent.
4. **Cutover is a persisted monotonic gate with safe fallback.**
   `lo_cutover_gate(id=1, authority in ('old','new'), epoch)` is written to
   both clusters by `cutover()` / `rollback()` (epoch strictly increases;
   readers take the highest epoch across the two gates). `resolve(credential)`
   reads the authority-first cluster, then falls back to the other cluster's
   *own* row/OID. A late OLD commit during the drain is therefore still served
   from OLD with its original bytes instead of being misread through a
   colliding NEW OID; the continuous migrator and the final drain copy it to
   NEW afterwards.
5. **Everything is streaming and bounded.** No attachment is ever fully
   buffered: chunks are 64 KiB, SHA-256 runs incrementally, downloads yield
   chunks. The RSS check samples `VmRSS` (Linux `/proc`) / `proc_pidinfo`
   (macOS) around a 16 MiB put+get and asserts extra RSS < 8 MiB.
6. **End-state reconciliation is ground-truth.** `audit()` checks every
   business reference against `pg_largeobject_metadata` (orphan references)
   and re-streams every referenced LO to compare SHA-256/length; the
   acceptance additionally enumerates *all* OIDs on both clusters, proves the
   numeric collisions carry distinct content, and asserts the set of LO OIDs
   equals the set of committed business-row OIDs on each cluster (no leftover
   half or benchmark object).

## Package layout

```
lo_cutover/
  config.py        LAB_OLD_*/LAB_NEW_* env -> ClusterConfig (also LO_*_DSN)
  errors.py        CredentialUnavailable(reason), DigestMismatch, UploadCancelled
  schema.py        DDL: lo_attachments / lo_upload_sessions / lo_migration_map / lo_cutover_gate
  content.py       deterministic bounded chunk streams + chunk normalisation
  storage.py       lo_create/lo_open/lowrite/loread/lo_close + streaming digest
  metrics.py       RssSampler, percentile, LatencyStats
  service.py       AttachmentCutover facade, UploadHandle, DownloadStream,
                   routing, migration, cutover/rollback, audit, object digests
  workers.py       upload/download/migration/cancel-chaos thread loops + registry
  acceptance.py    run_all()/main() — the full graded scenario and thresholds
  demo.py          narrative entry point (python -m lo_cutover.demo)
tools/local_pg.py  start two disposable localhost PG clusters and run a command
tests/test_lo_cutover.py  pure unit tests + real dual-cluster invariant tests
```

## Run the acceptance

Against the provided Linux laboratory (two PG 17 containers, workspace mounted
at `/work`, psycopg source on `PYTHONPATH`):

```sh
python3 .feedback/lab.py --seconds 240 -- python -m lo_cutover.acceptance all
```

The command exits non-zero if any check fails and prints a final
`T08_ACCEPTANCE_JSON {...}` line plus `ACCEPTANCE PASS/FAIL`. Modes:
`all` (default), `scenario`, `rss`, `latency`, `cancel`, `collision`, `audit`.

Against two local PostgreSQL clusters (the desktop-review style harness;
`tools/local_pg.py` auto-discovers a `postgres`/`initdb` install via
`LO_PG_BIN`, `PATH`, or the PG 17.7 build left by the sibling T10 review):

```sh
.venv/bin/python tools/local_pg.py -- .venv/bin/python -m lo_cutover.acceptance all
```

Fine-grained pytest (DB tests skip without `LAB_OLD_HOST`/`LAB_NEW_HOST`):

```sh
PYTHONPATH="$PWD/psycopg:$PWD/psycopg_pool:$PWD" \
  .venv/bin/python -m pytest tests/test_lo_cutover.py -q -p no:asyncio -o addopts=""
```

> The `-p no:asyncio -o addopts=""` workaround is only for this prepared venv,
> where pytest-asyncio 1.5 plus the repo's `filterwarnings = ["error"]` fails
> at configure time on its unset loop-scope option; the package itself is sync.

## Driving the service from a reviewer probe

```python
from lo_cutover import AttachmentCutover, CredentialUnavailable

svc = AttachmentCutover()          # reads LAB_OLD_* / LAB_NEW_*
svc.ensure_schema()

# Independent native histories that collide on OID numbers (the fixture's
# two fresh clusters already start at the same OID range).
old = svc.upload(iter_pattern(seed, 300_000), credential="c-1", cluster="old")
new_native = svc.upload(iter_pattern(other_seed, 300_000),
                        credential="c-new-native", cluster="new")
assert old.oid == new_native.oid and old.sha256 != new_native.sha256

# A segmented upload held open across the cutover is not downloadable;
# cancel() rolls the half object back.
handle = svc.begin_upload(credential="held", cluster="old")
handle.write(chunk)          # bounded 64 KiB chunks
assert _unavailable(svc, "held")
handle.cancel()

# Migration + switch; credentials keep resolving to the original bytes.
svc.migrate_all()
epoch = svc.cutover()
svc.verify_credential("c-1")                 # streams + asserts sha256/length
svc.rollback()
svc.verify_credential("c-1")
svc.cutover()

report = svc.audit()                         # orphans / digest / map checks
assert report.ok
old_oids = svc.object_digests(svc.old)       # ground-truth OID -> (sha, len)
new_oids = svc.object_digests(svc.new)
```

For adversarial probes the durable contract is: every committed credential row
in either cluster binds (via that cluster's own OID) to a stream whose
SHA-256/length equals the row; cancelled or still-open uploads raise
`CredentialUnavailable` (`reason="not_found"|"incomplete"`); and no
`lo_attachments.oid` is missing from `pg_largeobject_metadata`.

## Thresholds enforced by `acceptance all`

* 16 MiB put+stream-get: digest exact; sampled extra RSS `< 8 MiB`.
* 300 healthy 8 KiB `lowrite` short writes: `failures == 0`, P99 `< 100 ms`
  (plus 60 end-to-end 4 KiB uploads with the same zero-failure/P99 budget).
* Concurrent load (2 uploaders, 3 verifier/downloaders, migration loop,
  cancel chaos) across `cutover -> rollback -> cutover`: zero upload/download/
  migration/cancel failures and a dedicated straddle verifier clean.
* Final state: all registry credentials verified; audit clean; object-list
  set equality and collision-content assertions pass.
