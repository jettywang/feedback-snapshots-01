# Lograge migration read-and-reconcile example

A self-contained, locally runnable example of reading Lograge request events
during the migration from the legacy **raw hash** wire format to **JSON**, and
reconciling both formats back onto the real request identity.

It uses Lograge's *real* formatters from this repository, not lookalikes:

- `Lograge::Formatters::Json` emits the new JSON line.
- `Lograge::Formatters::Raw` returns the event hash untouched; the logger then
  persists `Hash#inspect`, which is the legacy raw line.

Nothing in the archive is rewritten. Reconciliation is a schema-on-read layer,
so legacy-only history stays queryable while new JSON events flow in.

## Run it

```sh
ruby examples/lograge_reconciliation/bin/demo
ruby examples/lograge_reconciliation/spec/reconciliation_spec.rb
# or, with rake:
rake -f examples/lograge_reconciliation/Rakefile test
```

Ruby standard library only; no `bundle install` is required.

## What the generated spool contains

`SpoolGenerator` writes one `.log` file per source application and deliberately
covers every migration edge case:

| Scenario | How it appears |
| --- | --- |
| Two formats, one request | `R-1001` arrives as JSON first and as a delayed raw hash afterwards |
| Duplicate notification | a second JSON copy of `R-1001` (a retried delivery) |
| Same id, different application | `warehouse-app` also emits a request id `R-1001` |
| Explicit null vs missing key | `R-1002` has `"user_id": null` but no `referrer` key at all |
| Legacy-only history | `R-1003` exists only as a raw hash line |
| Unlinkable record | a raw health-check event with no `request_id` |
| Unparseable record | a truncated line the literal parser cannot recover |

## Reconciliation rules

- **Identity is composite.** A request is keyed by `[source_app, request_id]`.
  The warehouse's `R-1001` never merges with billing's `R-1001`.
- **Only genuinely identical requests merge.** Observations sharing an identity
  are additionally checked on a business fingerprint (`method`, `path`,
  `status`). A mismatch is recorded as a conflict on the group rather than
  silently merged. Scalar comparisons tolerate `200` vs `"200"`, while each
  observation keeps its original typed value.
- **Provenance is retained.** Every observation keeps its source application,
  file and line number, wire format (`json` or `ruby_literal`) and receipt
  order. Business lookups return all of them.
- **Types are preserved, including null.** Each value is stored with its
  original Ruby class. An explicit `nil` is reported as type `null` and is
  distinct from a key that is absent.
- **Failures and unlinkable records stay separate.** Parse failures carry the
  1-based line/column where parsing broke plus the raw bytes; records without
  an identity go into an isolation bucket and can never be absorbed into
  another request.

## Layout

- `lib/spool_generator.rb` — builds the spool with the real Lograge formatters
- `lib/ruby_literal_parser.rb` — safe, non-`eval` parser for `Hash#inspect`
  output, with position-tracked `ParseError`
- `lib/event_model.rb` — format detection, `TypedValue`, `Observation`,
  `ParseFailure` and the per-line reader
- `lib/reconciler.rb` — identity grouping, fingerprint conflicts and isolation
- `lib/query_service.rb` — support-facing business lookup, null/missing
  queries, failure and unlinkable views
- `lib/pipeline.rb` — reads spool files in arrival order and runs reconciliation
- `spec/reconciliation_spec.rb` — 17 minitest cases covering every rule above
