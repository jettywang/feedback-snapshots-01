-- T004 acceptance schema: Solid Queue 1.7.2 tables (PostgreSQL dialect)
-- plus the T004 business ledger and the batch member manifest added by the fix.

CREATE TABLE IF NOT EXISTS solid_queue_jobs (
  id bigserial PRIMARY KEY,
  queue_name varchar NOT NULL,
  class_name varchar NOT NULL,
  arguments text,
  priority integer DEFAULT 0 NOT NULL,
  active_job_id varchar,
  scheduled_at timestamp(6),
  finished_at timestamp(6),
  concurrency_key varchar,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL,
  batch_id bigint
);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_on_active_job_id ON solid_queue_jobs (active_job_id);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_on_batch_id ON solid_queue_jobs (batch_id);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_on_class_name ON solid_queue_jobs (class_name);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_on_finished_at ON solid_queue_jobs (finished_at);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_for_filtering ON solid_queue_jobs (queue_name, finished_at);
CREATE INDEX IF NOT EXISTS index_solid_queue_jobs_for_alerting ON solid_queue_jobs (scheduled_at, finished_at);

CREATE TABLE IF NOT EXISTS solid_queue_batches (
  id bigserial PRIMARY KEY,
  active_job_batch_id varchar,
  batch_key varchar,
  description varchar,
  on_finish text,
  on_success text,
  on_failure text,
  metadata text,
  total_jobs integer DEFAULT 0 NOT NULL,
  completed_jobs integer DEFAULT 0 NOT NULL,
  failed_jobs integer DEFAULT 0 NOT NULL,
  expected_members integer,
  enqueued_at timestamp(6),
  finished_at timestamp(6),
  failed_at timestamp(6),
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS index_solid_queue_batches_on_active_job_batch_id ON solid_queue_batches (active_job_batch_id);
CREATE UNIQUE INDEX IF NOT EXISTS index_solid_queue_batches_on_batch_key ON solid_queue_batches (batch_key);
CREATE INDEX IF NOT EXISTS index_solid_queue_batches_on_finished_at ON solid_queue_batches (finished_at);

CREATE TABLE IF NOT EXISTS solid_queue_batch_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  batch_id bigint NOT NULL REFERENCES solid_queue_batches(id) ON DELETE CASCADE,
  created_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_batch_executions_on_batch_id ON solid_queue_batch_executions (batch_id);

-- New: declared member manifest with business credentials scoped per batch.
CREATE TABLE IF NOT EXISTS solid_queue_batch_members (
  id bigserial PRIMARY KEY,
  batch_id bigint NOT NULL REFERENCES solid_queue_batches(id) ON DELETE CASCADE,
  member_key varchar NOT NULL,
  member_no integer,
  state varchar DEFAULT 'pending' NOT NULL,
  job_id bigint REFERENCES solid_queue_jobs(id) ON DELETE SET NULL,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL,
  UNIQUE (batch_id, member_key),
  UNIQUE (batch_id, member_no)
);
CREATE INDEX IF NOT EXISTS index_solid_queue_batch_members_on_batch_and_state ON solid_queue_batch_members (batch_id, state);

CREATE TABLE IF NOT EXISTS solid_queue_ready_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_poll_all ON solid_queue_ready_executions (priority, job_id);
CREATE INDEX IF NOT EXISTS index_solid_queue_poll_by_queue ON solid_queue_ready_executions (queue_name, priority, job_id);

CREATE TABLE IF NOT EXISTS solid_queue_claimed_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  process_id bigint,
  created_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_claimed_executions_on_process_id_and_job_id ON solid_queue_claimed_executions (process_id, job_id);

CREATE TABLE IF NOT EXISTS solid_queue_blocked_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  concurrency_key varchar NOT NULL,
  expires_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_blocked_executions_for_release ON solid_queue_blocked_executions (concurrency_key, priority, job_id);
CREATE INDEX IF NOT EXISTS index_solid_queue_blocked_executions_for_maintenance ON solid_queue_blocked_executions (expires_at, concurrency_key);

CREATE TABLE IF NOT EXISTS solid_queue_failed_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  error text,
  created_at timestamp(6) NOT NULL
);

CREATE TABLE IF NOT EXISTS solid_queue_scheduled_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  scheduled_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_dispatch_all ON solid_queue_scheduled_executions (scheduled_at, priority, job_id);

CREATE TABLE IF NOT EXISTS solid_queue_semaphores (
  id bigserial PRIMARY KEY,
  key varchar NOT NULL UNIQUE,
  value integer DEFAULT 1 NOT NULL,
  expires_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS index_solid_queue_semaphores_on_expires_at ON solid_queue_semaphores (expires_at);
CREATE INDEX IF NOT EXISTS index_solid_queue_semaphores_on_key_and_value ON solid_queue_semaphores (key, value);

CREATE TABLE IF NOT EXISTS solid_queue_pauses (
  id bigserial PRIMARY KEY,
  queue_name varchar NOT NULL UNIQUE,
  created_at timestamp(6) NOT NULL
);

CREATE TABLE IF NOT EXISTS solid_queue_processes (
  id bigserial PRIMARY KEY,
  kind varchar NOT NULL,
  last_heartbeat_at timestamp(6) NOT NULL,
  supervisor_id bigint,
  pid integer NOT NULL,
  hostname varchar,
  metadata text,
  created_at timestamp(6) NOT NULL,
  name varchar NOT NULL,
  UNIQUE (name, supervisor_id)
);
CREATE INDEX IF NOT EXISTS index_solid_queue_processes_on_last_heartbeat_at ON solid_queue_processes (last_heartbeat_at);
CREATE INDEX IF NOT EXISTS index_solid_queue_processes_on_supervisor_id ON solid_queue_processes (supervisor_id);

CREATE TABLE IF NOT EXISTS solid_queue_recurring_tasks (
  id bigserial PRIMARY KEY,
  key varchar NOT NULL UNIQUE,
  schedule varchar NOT NULL,
  command varchar(2048),
  class_name varchar,
  arguments text,
  queue_name varchar,
  priority integer DEFAULT 0,
  static boolean DEFAULT true NOT NULL,
  description text,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);

CREATE TABLE IF NOT EXISTS solid_queue_recurring_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL UNIQUE REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  task_key varchar NOT NULL,
  run_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL,
  UNIQUE (task_key, run_at)
);

-- Customer business receipt ledger, present independently in each database.
CREATE TABLE IF NOT EXISTS t004_batches (
  business_batch_ref varchar PRIMARY KEY,
  expected_members integer NOT NULL,
  receipt_status varchar NOT NULL,
  receipt_member_count integer NOT NULL DEFAULT 0,
  updated_at timestamp(6) NOT NULL
);

CREATE TABLE IF NOT EXISTS t004_members (
  id bigserial PRIMARY KEY,
  business_batch_ref varchar NOT NULL,
  member_no integer NOT NULL,
  member_key varchar NOT NULL,
  active_job_id varchar,
  state varchar NOT NULL DEFAULT 'declared',
  updated_at timestamp(6) NOT NULL,
  UNIQUE (business_batch_ref, member_no),
  UNIQUE (member_key)
);
CREATE INDEX IF NOT EXISTS idx_t004_members_batch ON t004_members (business_batch_ref, member_no);

CREATE TABLE IF NOT EXISTS t004_executions (
  id bigserial PRIMARY KEY,
  batch_ref varchar NOT NULL,
  member_no integer NOT NULL,
  member_key varchar NOT NULL,
  pid integer,
  ran_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_t004_exec_batch ON t004_executions (batch_ref, member_key);

CREATE TABLE IF NOT EXISTS t004_normal_executions (
  id bigserial PRIMARY KEY,
  seq integer NOT NULL,
  tag varchar,
  pid integer,
  latency_ms double precision,
  ran_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_t004_normal_tag ON t004_normal_executions (tag, seq);

CREATE TABLE IF NOT EXISTS t004_callbacks (
  id bigserial PRIMARY KEY,
  batch_key varchar NOT NULL,
  kind varchar NOT NULL,
  pid integer,
  ran_at timestamp(6) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_t004_callbacks_batch ON t004_callbacks (batch_key, kind);

-- Gate used by the scenario to make the target reject exactly one member.
CREATE TABLE IF NOT EXISTS t004_failure_gate (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  armed boolean NOT NULL DEFAULT false,
  batch_ref varchar,
  member_no integer,
  failure_message varchar
);
INSERT INTO t004_failure_gate (id, armed) VALUES (1, false) ON CONFLICT (id) DO NOTHING;
