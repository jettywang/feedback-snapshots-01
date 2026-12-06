-- Backfill contract schema (SQLite).
--
-- This DDL is the authoritative source for the guarantees the model cannot
-- make on its own. In particular, ledger_entries_business_key_u is the
-- UNIQUE index that turns a racing duplicate INSERT into
-- "UNIQUE constraint failed" at commit time only.

CREATE TABLE IF NOT EXISTS ledger_entries (
  id                   INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id            INTEGER NOT NULL,
  external_ref         TEXT    NOT NULL,
  amount_cents         INTEGER NOT NULL,
  currency             TEXT    NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
  state                TEXT              CHECK (state IN ('pending', 'posted')),
  confirmation_channel TEXT,
  operator_id          TEXT,
  legacy_source        TEXT,
  created_at           TEXT    NOT NULL,
  updated_at           TEXT    NOT NULL,
  -- Structural backstop for the shared model rules. These NOT NULL/CHECK
  -- constraints hold regardless of which validation_context was used.
  CHECK (length(external_ref) BETWEEN 1 AND 128)
);

-- The business key. This is the constraint that only exists at the database
-- layer: a green preview never consults it; only a real INSERT can prove it.
CREATE UNIQUE INDEX IF NOT EXISTS ledger_entries_business_key_u
  ON ledger_entries (tenant_id, external_ref);

-- Immutable approval/audit trail. One row per attempted backfill, linked to
-- the ledger row only after the INSERT succeeds.
CREATE TABLE IF NOT EXISTS backfill_approvals (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  business_key     TEXT    NOT NULL,
  payload          TEXT    NOT NULL,
  status           TEXT    NOT NULL CHECK (status IN ('approved', 'written', 'rejected')),
  requested_context TEXT   NOT NULL,
  ledger_entry_id  INTEGER REFERENCES ledger_entries(id),
  created_at       TEXT    NOT NULL
);

-- Evidence helper views used by the replay script.
CREATE VIEW IF NOT EXISTS v_ledger_rows AS
  SELECT id, tenant_id, external_ref, amount_cents, currency, state,
         legacy_source, created_at
  FROM ledger_entries
  ORDER BY id;

CREATE VIEW IF NOT EXISTS v_approvals AS
  SELECT id, status, requested_context, ledger_entry_id, business_key
  FROM backfill_approvals
  ORDER BY id;
