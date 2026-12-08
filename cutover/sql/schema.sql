-- Shared schema for the cutover locking/settlement library.
-- Applied identically to BOTH independent PostgreSQL clusters (old and new)
-- so either side can own a device at any routing generation.

-- Global monotonic source of fencing tokens for THIS cluster.
CREATE TABLE IF NOT EXISTS routing_seq (
  id integer PRIMARY KEY DEFAULT 1,
  next_token bigint NOT NULL DEFAULT 1,
  CONSTRAINT routing_seq_singleton CHECK (id = 1)
);
INSERT INTO routing_seq (id) VALUES (1) ON CONFLICT DO NOTHING;

-- Durable device lock records. A device has at most one active lease per
-- cluster (partial unique index), and the library additionally refuses to
-- create an active lease while the peer cluster still holds one.
CREATE TABLE IF NOT EXISTS device_leases (
  lease_id      text PRIMARY KEY,
  device_id     text NOT NULL,
  holder        text NOT NULL,
  cluster       text NOT NULL CHECK (cluster IN ('old','new')),
  fencing_token bigint NOT NULL,
  acquired_at   timestamptz NOT NULL DEFAULT now(),
  heartbeat_at  timestamptz NOT NULL DEFAULT now(),
  released_at   timestamptz,
  status        text NOT NULL DEFAULT 'acquired'
                CHECK (status IN ('acquired','settled','released','aborted_stale','aborted_error')),
  settle_id     text
);
CREATE UNIQUE INDEX IF NOT EXISTS device_leases_active_uk
  ON device_leases (device_id) WHERE released_at IS NULL;
CREATE INDEX IF NOT EXISTS device_leases_device_idx
  ON device_leases (device_id, acquired_at);

-- Settlement ledger. settle_id equals lease_id, so a retry after a lost
-- connection reuses the same key and ON CONFLICT makes it idempotent.
CREATE TABLE IF NOT EXISTS settlements (
  settle_id     text PRIMARY KEY,
  lease_id      text NOT NULL REFERENCES device_leases (lease_id),
  device_id     text NOT NULL,
  attempt_no    integer NOT NULL,
  holder        text NOT NULL,
  cluster       text NOT NULL,
  fencing_token bigint NOT NULL,
  amount        integer NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT settlements_device_attempt_uk UNIQUE (device_id, attempt_no)
);

-- Cross-container coordination (routing generation, barriers, flags).
-- Authoritatively maintained on the old cluster.
CREATE TABLE IF NOT EXISTS drill_control (
  key        text PRIMARY KEY,
  value      text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Per-operation latency/result evidence written by every worker container.
CREATE TABLE IF NOT EXISTS drill_metrics (
  id            bigserial PRIMARY KEY,
  peer          integer NOT NULL,
  holder        text NOT NULL,
  device_id     text NOT NULL,
  attempt_no    integer NOT NULL,
  phase         text NOT NULL,
  cluster       text NOT NULL,
  result        text NOT NULL,
  elapsed_ms    double precision NOT NULL,
  fencing_token bigint,
  settle_id     text,
  recorded_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS drill_metrics_phase_idx ON drill_metrics (phase, peer);

-- Concrete pg_locks evidence captured while a device is held, later joined
-- back to its lease and settlement line by line. A bigint advisory lock is
-- stored by PostgreSQL as (classid=high32, objid=low32, objsubid=1).
CREATE TABLE IF NOT EXISTS lock_snapshots (
  id          bigserial PRIMARY KEY,
  captured_at timestamptz NOT NULL DEFAULT now(),
  cluster     text NOT NULL,
  device_id   text,
  holder_app  text,
  locktype    text NOT NULL,
  classid     bigint,
  objid       bigint,
  objsubid    integer,
  granted     boolean,
  mode        text,
  pid         integer
);
