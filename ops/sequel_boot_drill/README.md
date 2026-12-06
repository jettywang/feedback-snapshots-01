# Sequel boot drill (local, repeatable)

This directory is an operations drill for the startup sequence:

1. Load the Database check extension on a **new** Sequel::Database object.
2. Prepare the schema/data on a connection created by that object's own pool.
3. Freeze the Database configuration.
4. Serve the first ordinary request query.

The drill deliberately runs two generations in one process:

- **generation-1**: the first extension (`ops_drill_gate`) installs and checks a
  connection; the second extension (`ops_drill_second_check`) runs a real
  connection check and then raises in the middle of its own initialization.
  This generation must never freeze and must never serve a request.
- **generation-2**: a fresh Database object with a fresh pool runs a complete
  setup and serves real ordinary queries through the gate.

The point of the drill is the contrast: Sequel's `@loaded_extensions` (and the
`Database#extension` return value) can list both extension names even when
generation-1 failed mid-way.  Therefore, the drill never treats "the extension
name is registered" as proof that a connection was checked.  Readiness in the
report is derived only from recorded per-connection check results, a completed
second setup, and a completed freeze.

## Quick start (no external services)

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Iops/sequel_boot_drill/lib \
  ops/sequel_boot_drill/bin/drill run --adapter mock
```

The mock adapter uses Sequel's real Database -> Dataset -> ConnectionPool ->
`log_connection_yield` path, records each query, and gives each generation its
own pool.  It does not verify a server connection, which the report labels
explicitly.

### Real SQLite backend

```sh
GEM_PATH="$TMPDIR/drill-gems:$(gem env path)" ruby -Ilib -Iops/sequel_boot_drill/lib \
  ops/sequel_boot_drill/bin/drill run --adapter sqlite --database /tmp/drill.sqlite
```

The `sqlite` adapter needs the `sqlite3` gem in `GEM_PATH` (the repo's
`.feedback` bundle intentionally pins only the library's own test dependencies).
On this machine the gem is available from the batch cache; install it into a
throwaway `GEM_PATH` as follows if needed:

```sh
gem install --local --install-dir "$TMPDIR/drill-gems" --no-document \
  "$HOME/Documents/用户反馈项目/batches/feedback-20261130-backend-security-280-7558/ruby-package-cache/sqlite3-2.10.2-arm64-darwin.gem"
```

## What is checked per generation

| Evidence | Source | Meaning |
| --- | --- | --- |
| `registered_extensions` | `@loaded_extensions` | Names Sequel accepted; **not** readiness |
| `extension_calls` | gate/second extension callbacks | per-call outcome including `failed` |
| `connection_checks` | `new_connection` wrapper | real `SELECT 1` on each pool connection, with connection and pool object ids |
| `second_setup_queries` | second extension | real query made during the second extension's own initialization (always routed through the gate, so the connection must already be checked) |
| `setup_queries` | gate | schema/data work before freeze; recorded separately from request queries |
| `freeze` | `Database#freeze` wrapper | before/after `database_frozen`, `opts_frozen`, `pool_frozen`, `dataset_class_frozen` |
| `query_checks` | gate | first and later request queries with the connection id and `connection_checked` |
| `rejected_queries` | gate | request queries denied because the object was aborted, unfrozen, or on an unchecked connection |

The `first_query` entry is the first **ordinary** query after freeze.  It is
not a readiness probe and it is not inferred from extension loading.

## Reading the report

`artifacts/boot_report.json` contains both generations, a `comparison` section
and a `verdict`.  Printed form (after `drill run`):

```sh
ops/sequel_boot_drill/bin/drill report
```

The verdict fails if any of the following is false:

- generation-1's second extension failed
- generation-1 never froze and was never ready
- generation-1's ordinary request was rejected
- generation-2 became ready, served a request, and its first request query
  was on the same connection that passed the generation check
- generation-2 had later ordinary queries on that same checked connection
- the two generations use different Database and pool objects
- extension registration alone did not make generation-1 ready

## Running the regression tests

```sh
.feedback/bundle-env exec ruby -Ilib -Iops/sequel_boot_drill/lib -Iops/sequel_boot_drill/test \
  ops/sequel_boot_drill/test/boot_drill_test.rb
```

The tests use the mock adapter only, so they need no SQLite gem.  The report
test is skipped until `drill run` has produced `artifacts/boot_report.json`.

## Operator notes

- A failed generation is sealed (`phase == "aborted"`); holding a stale
  reference and querying it raises `Sequel::OpsDrillGate::NotReady` instead of
  borrowing the second generation's readiness.  The drill explicitly reopens
  generation-1 after generation-2 is ready and records that it still rejects
  the request, stays unfrozen, and has zero request `query_checks`.
- Each generation gets a distinct Database object and a distinct connection
  pool.  Do not reuse a pool across generations in a real deployment; create a
  new Database object per boot.
- The extension files live in `ops/sequel_boot_drill/lib`, not
  `lib/sequel/extensions`.  The drill's load path puts them there so the
  project's shipped extension set is untouched.
- Because the gate compares connection object identity and per-generation
  check records, a connection from generation-1 can never satisfy
  generation-2's gate even if both use the same adapter or file database.
