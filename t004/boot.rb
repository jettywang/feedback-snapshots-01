# frozen_string_literal: true

# Standalone T004 harness boot: loads the LOCAL Solid Queue sources from /work
# against one of the two independent PostgreSQL fixtures (old/new).
require "active_record"
require "active_job"
require "active_support/all"
require "rails"
require "zeitwerk"
require "pg"
require "concurrent"

REPO_ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(REPO_ROOT, "lib")) unless $LOAD_PATH.include?(File.join(REPO_ROOT, "lib"))

require "solid_queue"
require_relative File.join(REPO_ROOT, "lib", "active_job", "queue_adapters", "solid_queue_adapter")

# The Rails engine normally wires app/ models and jobs; do it manually here.
APP_LOADER = Zeitwerk::Loader.new
APP_LOADER.push_dir(File.join(REPO_ROOT, "app", "models"))
APP_LOADER.push_dir(File.join(REPO_ROOT, "app", "jobs"))
APP_LOADER.inflector.inflect("api" => "API")
APP_LOADER.setup
APP_LOADER.eager_load

ActiveJob::Base.include(ActiveJob::ConcurrencyControls)
ActiveJob::Base.include(ActiveJob::BatchId)
ActiveJob::Base.queue_adapter = ActiveJob::QueueAdapters::SolidQueueAdapter.new

module T004
  module DB
    def self.side
      ENV.fetch("T004_SIDE", "new")
    end

    def self.host
      key = "LAB_#{side.upcase}_HOST"
      ENV.fetch(key)
    end

    def self.port
      ENV.fetch("LAB_#{side.upcase}_PORT", ENV.fetch("LAB_OLD_PORT", "5432"))
    end

    def self.config
      {
        adapter: "postgresql",
        host: host,
        port: port.to_i,
        database: ENV.fetch("LAB_DB", "lab"),
        username: ENV.fetch("LAB_USER", "lab"),
        password: ENV.fetch("LAB_PASSWORD", "lab"),
        pool: 16,
        prepared_statements: false,
        variables: { "client_min_messages" => "warning" }
      }
    end

    def self.connect!
      ActiveRecord::Base.establish_connection(config)
      ActiveRecord::Base.connection
    end

    def self.load_schema!
      sql = File.read(File.join(__dir__, "schema_pg.sql"))
      ActiveRecord::Base.connection.execute("SELECT pg_advisory_lock(78215004)")
      sql.split(/;\s*\n/).each do |stmt|
        stmt = stmt.strip
        next if stmt.empty? || stmt.start_with?("--") && stmt.lines.all? { |l| l.strip.start_with?("--") || l.strip.empty? }
        ActiveRecord::Base.connection.execute(stmt)
      end
      ActiveRecord::Base.connection.execute("SELECT pg_advisory_unlock(78215004)")
    rescue => e
      warn "schema load issue: #{e.class}: #{e.message}"
      raise
    end

    def self.wipe!
      tables = %w[
        t004_executions t004_normal_executions
        t004_members t004_batches
        solid_queue_batch_members solid_queue_batch_executions solid_queue_batches
        solid_queue_ready_executions solid_queue_claimed_executions
        solid_queue_blocked_executions solid_queue_failed_executions
        solid_queue_scheduled_executions solid_queue_recurring_executions
        solid_queue_recurring_tasks solid_queue_semaphores solid_queue_pauses
        solid_queue_processes solid_queue_jobs
      ]
      ActiveRecord::Base.connection.execute(
        "TRUNCATE TABLE #{tables.join(", ")} RESTART IDENTITY CASCADE"
      )
      # The gate is a singleton fixture row; reset it rather than truncating it.
      ActiveRecord::Base.connection.execute(
        "INSERT INTO t004_failure_gate (id, armed) VALUES (1, false) ON CONFLICT (id) DO NOTHING"
      )
      ActiveRecord::Base.connection.execute("UPDATE t004_failure_gate SET armed=false, batch_ref=NULL, member_no=NULL, failure_message=NULL WHERE id=1")
    end
  end

  # Customer business job: its deterministic job_id is the business member credential.
  class MemberJob < ActiveJob::Base
    queue_as :t004

    def perform(batch_ref, member_no, member_key)
      T004::ExecutionLog.record(batch_ref, member_no, member_key, Process.pid, Thread.current.object_id)
      sleep ENV.fetch("T004_JOB_WORK_MS", "5").to_i / 1000.0
      true
    end
  end

  class NormalJob < ActiveJob::Base
    queue_as :t004

    def perform(seq, enqueued_at_ms = nil, tag = "core")
      latency = enqueued_at_ms ? (Time.now.to_f * 1000.0 - enqueued_at_ms).round(1) : nil
      T004::ExecutionLog.record_normal(seq, tag, Process.pid, latency)
      true
    end
  end

  class ReceiptCallbackJob < ActiveJob::Base
    queue_as :t004

    def perform(batch_key, kind)
      T004::ExecutionLog.record_callback(batch_key, kind, Process.pid)
      true
    end
  end

  # Execution evidence persisted in the shared database so all peer containers
  # and the final verifier can observe real job products.
  module ExecutionLog
    def self.record(batch_ref, member_no, member_key, pid, _tid)
      conn = ActiveRecord::Base.connection
      conn.execute(
        "INSERT INTO t004_executions (batch_ref, member_no, member_key, pid, ran_at)
         VALUES (#{conn.quote(batch_ref)}, #{member_no.to_i}, #{conn.quote(member_key)}, #{pid.to_i}, now())"
      )
    end

    def self.record_normal(seq, tag, pid, latency_ms)
      conn = ActiveRecord::Base.connection
      latency = latency_ms.nil? ? "NULL" : latency_ms.to_f.to_s
      conn.execute(
        "INSERT INTO t004_normal_executions (seq, tag, pid, latency_ms, ran_at)
         VALUES (#{seq.to_i}, #{conn.quote(tag)}, #{pid.to_i}, #{latency}, now())"
      )
    end

    def self.record_callback(batch_key, kind, pid)
      conn = ActiveRecord::Base.connection
      conn.execute(
        "INSERT INTO t004_callbacks (batch_key, kind, pid, ran_at)
         VALUES (#{conn.quote(batch_key)}, #{conn.quote(kind)}, #{pid.to_i}, now())"
      )
    end

    def self.member_products(batch_ref)
      ActiveRecord::Base.connection.select_values(
        "SELECT DISTINCT member_key FROM t004_executions WHERE batch_ref = #{ActiveRecord::Base.connection.quote(batch_ref)} ORDER BY 1"
      )
    end
  end
end
