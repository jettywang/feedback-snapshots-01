-- replay.sql — recorded SQL from BackfillService, replayed through the
-- sqlite3 CLI. Statements are grouped by scenario; the runner script
-- (spec/02_sqlite_replay.rb) drives each scenario on a fresh database and
-- verifies the rows and constraint errors, so this file doubles as
-- human-readable evidence of what Sequel actually sent to the database.
--
-- Placeholder tokens are substituted by the runner:
--   :TS_APPROVAL  -> approval created_at timestamp
--   :TS_LEDGER_C  -> ledger created_at timestamp
--   :TS_LEDGER_U  -> ledger updated_at timestamp

-- ===========================================================================
-- SCENARIO A — preview only.
-- A preview runs NO SQL at all (the model validations are in-memory). The
-- runner proves this by asserting table row counts stay at zero after a
-- preview. Nothing appears in this scenario by design.

-- ===========================================================================
-- SCENARIO B — successful backfill commit (one atomic transaction).
-- Order mirrors BackfillService#commit exactly:
--   1. approval row, status 'approved', not yet linked to a ledger row
--   2. the ledger INSERT protected by ledger_entries_business_key_u
--   3. approval linked to the new rowid and marked 'written'
BEGIN;
INSERT INTO backfill_approvals
  (business_key, payload, status, requested_context, created_at)
VALUES
  ('{"tenant_id":42,"external_ref":"LEGACY-2019-0007"}',
   '{"tenant_id":42,"external_ref":"LEGACY-2019-0007","amount_cents":1999,"currency":"USD","state":"posted","legacy_source":"migration-batch-3"}',
   'approved', 'backfill_import', :TS_APPROVAL);
INSERT INTO ledger_entries
  (tenant_id, external_ref, amount_cents, currency, state,
   legacy_source, created_at, updated_at)
VALUES
  (42, 'LEGACY-2019-0007', 1999, 'USD', 'posted',
   'migration-batch-3', :TS_LEDGER_C, :TS_LEDGER_U);
UPDATE backfill_approvals
  SET ledger_entry_id = last_insert_rowid(), status = 'written'
  WHERE id = (SELECT max(id) FROM backfill_approvals);
COMMIT;

-- ===========================================================================
-- SCENARIO C — preview succeeded, then another connection inserts the same
-- business key first. Replaying the recorded INSERT now fails at the UNIQUE
-- index, and the surrounding transaction must roll the approval row back.
--
-- The runner opens a *second* sqlite3 connection, runs the "racer" INSERT
-- below and commits it, then replays Scenario B's statements on connection 1
-- and expects:
--   Error: UNIQUE constraint failed: ledger_entries.tenant_id, ledger_entries.external_ref
-- followed by a ROLLBACK, leaving zero trace of the failed approval.
INSERT INTO ledger_entries
  (tenant_id, external_ref, amount_cents, currency, state,
   legacy_source, created_at, updated_at)
VALUES
  (42, 'LEGACY-2019-0007', 1999, 'USD', 'posted',
   'racer-connection', :TS_LEDGER_C, :TS_LEDGER_U);
