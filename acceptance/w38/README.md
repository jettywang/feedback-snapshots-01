# W38 — Snapshot-bound, crash-recoverable SQLite history paging

Task `FB-20261209-SS-W38` (UID 76505): a Sequel export delivers SQLite
history page by page and records progress per delivered page. Two
connections move the sort field concurrently, a long-lived reader pins an
old WAL view, and a checkpoint interleaves with a service crash. After
restart the resume must continue the *same* transaction view with no
duplicate/skip; if the recorded view is gone it must report the last
confirmed position as a recognizable terminal state instead of silently
switching snapshots. Budgets: extra RSS of a 32 MiB export < 12 MiB;
healthy page/health query P99 < 50 ms.

## Run the dynamic acceptance drill

```sh
bash .feedback/ruby-env.sh acceptance/w38/accept.rb
```

The script is self-contained (temporary databases under `$TMPDIR`) and ends
with `W38 ACCEPTANCE PASSED (57 checks)` and exit code 0. It writes
`report.json` and all worker logs into the printed work directory.

It orchestrates, with real OS processes and threads:

1. Seeds 48 `history` rows (`(sort_key, id)` ordering, `biz_no` identity)
   in WAL mode with the `(sort_key, id)` index.
2. Starts a persistent old reader (`w38_service.rb pin`) that pins the
   pristine view before any update.
3. Starts two updater processes (`w38_service.rb updater`, disjoint id
   partitions) that continuously move `sort_key` and write atomic
   `update_audit` rows.
4. Runs export **run-A** (`w38_service.rb run`, page size 7) with a
   SIGKILL hook after page 2, then a `PRAGMA wal_checkpoint(PASSIVE)`.
5. Resumes run-A in a fresh process (`w38_service.rb resume`). The library
   reopens the recorded WAL snapshot token and continues from the durable
   cursor. The drill compares the whole delivered stream against an
   independent `view_dump` of the token: exact row-for-row equality, no
   duplicate/missing business id, contiguous page progress, per-page
   manifests and cursor chains, one shared token per run.
6. Exercises `Dataset#snapshot_paged_each` in the driver process.
7. Runs **run-B** with a crash after page 1, stops every pin/updater, and
   forces `PRAGMA wal_checkpoint(TRUNCATE)` plus a marker write (WAL
   restart). Resuming run-B returns `status: "view_expired"` with
   `last_confirmed` equal to the durable page-1 cursor/manifest; the run is
   persisted as `view_expired` and no page is appended.
8. Starts an explicit new epoch **run-C** against the current snapshot and
   verifies it matches a fresh `current_dump` with a distinct token.
9. Verifies every audited concurrent update is still visible after
   crash/checkpoint/reopen and all business records remain.
10. Seeds a ~32 MiB table (32 000 rows × 1 KiB payload), runs the streaming
    export and measures peak RSS against a baseline process and P99 of the
    indexed page fetch and the progress/health lookup.

A faster library-level regression suite (minitest 5/6 compatible):

```sh
bash .feedback/ruby-env.sh spec/adapters/sqlite_snapshot_pager_spec.rb
```

## Library API

`Sequel::SQLite::SnapshotPager` is loaded automatically by the SQLite
adapter (`lib/sequel/adapters/sqlite.rb`).

```ruby
DB = Sequel.sqlite('history.db')          # the pager enables WAL itself
pager = Sequel::SQLite::SnapshotPager.new(
  DB,
  dataset: DB[:history],                 # filters/columns are preserved
  order: [:sort_key, :id],               # last column is a unique tie-breaker
  identity: :biz_no,                     # business id for page manifests
  page_size: 500
)

result = pager.run('export-run-1') do |page|
  downstream.publish(page.rows)          # one Page per fetched page
end
# result.status == :complete; each page has a progress row committed after
# the publish block returns.

# In a new process after a crash:
result = pager.resume('export-run-1') do |page|
  downstream.publish(page.rows)
end
case result.status
when :continued     # recorded WAL view reopened; remaining pages delivered
when :complete      # run already finished
when :view_expired  # old snapshot gone; result.last_confirmed is the final
                    # durable position {run_id, page_seq, cursor, business_ids}
end

# Dataset convenience (yields individual rows like Dataset#paged_each):
DB[:history].snapshot_paged_each(order: [:sort_key, :id],
                                 identity: :biz_no,
                                 rows_per_fetch: 500, run_id: 'export-run-1') { |row| ... }
```

### Progress tables (created idempotently)

- `sequel_w38_export_runs`: one row per export epoch with the run id,
  ordering, page size, **snapshot token** (96 hex chars = the 48-byte
  `WalIndexHdr` copied by SQLite's snapshot API), decoded token info
  (wal-index version, page size, mxFrame, salt), status
  (`active`/`complete`/`view_expired`), counters and last cursor.
- `sequel_w38_export_pages`: one durable row per delivered page with
  `(run_id, page_seq)` unique index, the cursor tuple, the page's business
  identities manifest, row count and the shared snapshot token.

The token is the real transaction view identity: it is the WAL wal-index
header of the read transaction the pages were fetched from. Resume reopens
it with `sqlite3_snapshot_open`; if the WAL was restarted/checkpointed past
the snapshot it raises `SnapshotViewUnavailable`, which `resume` converts
to the explicit `:view_expired` terminal result. The pager never falls back
to a fresh snapshot for the same run; a new epoch is an explicit new
`run_id` with its own token.

### Snapshot bridge

The `sqlite3` gem does not bind `sqlite3_snapshot_get/open` and hides the
symbols of its statically linked SQLite. `vendor/sqlite-snapshot/libw38sqlite.dylib`
is a prebuilt arm64 macOS bridge (SQLite 3.54.1 amalgamation with
`SQLITE_ENABLE_SNAPSHOT=1`) loaded through `fiddle`. The loader honors
`SEQUEL_W38_SNAPSHOT_BRIDGE`, then the vendored library, then a system
`libsqlite3` after a functional capability probe. Rebuild with
`vendor/sqlite-snapshot/build_bridge.sh` and an amalgamation directory.
Without a functional bridge the in-run snapshot pin still holds for the
life of a process, but a cross-process reopen cannot restore the old view
and resume returns `:view_expired` with the last confirmed position.

## Files

- `lib/sequel/adapters/sqlite/snapshot_pager.rb` — bridge binding, streaming
  snapshot reader, progress store and pager orchestration.
- `lib/sequel/adapters/sqlite.rb` — loads the pager and adds
  `Dataset#snapshot_paged_each`.
- `acceptance/w38/w38_service.rb` — CLI used by the drill (run/resume/pin/
  updater/checkpoint/view_dump/current_dump/perf/baseline).
- `acceptance/w38/accept.rb` — the 57-check dynamic acceptance drill.
- `spec/adapters/sqlite_snapshot_pager_spec.rb` — minitest regression specs.
- `vendor/sqlite-snapshot/` — snapshot bridge binary and build script.
