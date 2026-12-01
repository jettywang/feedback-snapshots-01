# Retention cleanup with reviewed holds (synthetic demo)

A self-contained demo of version-count-based history cleanup with manual
retention exceptions. It uses no database: the offline bundle has no sqlite3
gem and network installs are blocked, so `VersionStore` is an in-memory table
whose columns mirror PaperTrail's `versions` table one-to-one
(`item_type`, `item_id`, `event`, `object`, `object_changes`,
`whodunnit`, `created_at`). Every cleanup decision is expressed against those
same fields, so porting the logic to ActiveRecord is a query rewrite, not a
redesign.

## Run

```sh
.feedback/bundle-env exec ruby .feedback/retention_demo/demo.rb
.feedback/bundle-env exec ruby .feedback/retention_demo/retention_demo_test.rb
```

## Files

- `version_store.rb` - PaperTrail-shaped version rows and the version table
  (chronological `for_item`, explicit per-row `destroy`, deleted-row archive).
- `versioned_record.rb` - `has_paper_trail` analogue: create/update/destroy
  append versions with full snapshots; `reify` rebuilds any historical state.
- `holds.rb` - `RetentionHold` (one record + one window, validated on entry),
  `HoldRegistry` (rejects invalid approvals and keeps the reason), `AuditLog`
  (append-only decision trail).
- `cleaner.rb` - `RetentionPolicy` (keep most recent N), `ComplianceGateway`
  (verification that can be interrupted), `VersionCleaner`.
- `compliance.rb` - read-only "why was this kept/deleted" queries for the
  compliance desk.
- `demo.rb` / `retention_demo_test.rb` - narrated scenario and minitest checks.

## Decision order per version

Evaluated independently for every version; there is no item-wide delete.

1. `HELD` - a valid hold names this record and its timestamp is inside the
   hold window. Holds never match another record or an out-of-window version.
2. `BASELINE` - the `create` event is always kept so reification stays intact.
3. `PENDING_REVIEW` - policy unconfigured/changed or compliance verification
   interrupted. The version is parked and retried; nothing is deleted while a
   check cannot be completed.
4. `POLICY_RECENT` - inside the keep-most-recent-N tail.
5. `DELETED` - only after all four checks fail, one row at a time.

## Scenario at a glance

- Two records: C-0001 (10 versions) and C-0002 (6 versions).
- Two valid approvals with different durations: a 30-day window on C-0001
  (Sep 1-30) and a 2-year window on C-0002 (Mar 2026 - Feb 2028), plus one
  malformed hold whose inverted window is rejected.
- Run 1/2 with the compliance gateway down: eligible rows become
  `PENDING_REVIEW`, zero deletions.
- Run 3/4 after recovery: C-0001 v6-v7 deleted, everything else explainably
  retained; C-0002 fully held.
- New events then a final run: new versions are recorded normally; C-0001 v8-v9
  age out while v1-v5 stay held; every C-0002 version including the new one
  stays `HELD` until the 2-year window closes.
