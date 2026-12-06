# frozen-string-literal: true
#
# Driver for the local Sequel boot drill.  It builds one Database generation,
# runs the preparation, freeze, and first request steps, and returns a plain
# evidence Hash.  The evidence is the only thing the runbook compares; it never
# treats Sequel's extension registry as a readiness signal.
#
# The default backend is Sequel's mock adapter, which still exercises the real
# Dataset -> Database -> ConnectionPool -> log_connection_yield path and gives
# each boot its own connection pool.  Set OPS_DRILL_ADAPTER=sqlite (and install
# the sqlite3 gem) to run the exact same drill against a real SQLite file.

require "json"
require "time"
require "sequel"

module OpsDrill
  DEFAULT_PROBE_ROW = {:id => 1, :note => "prepared row"}.freeze

  # Boot handles kept by generation label when boot is called with
  # :remember => true.  Used by the drill to prove that a failed object
  # remains sealed after a later generation becomes ready.
  def self.handles
    @handles ||= {}
  end

  # Build and drive one boot generation.
  #
  # generation:   label recorded on every connection check and query check.
  # fail_second:  when true, the second extension does its real connection
  #               check and then raises during its own initialization.
  # adapter:      :mock (default) or :sqlite.
  # database:     SQLite database path when adapter is :sqlite.
  #
  # Returns the evidence Hash even when the second extension fails, so the
  # failed object can be inspected rather than silently discarded.
  def self.boot(generation:, fail_second: false, adapter: nil, database: nil, remember: false)
    adapter ||= (ENV["OPS_DRILL_ADAPTER"] || "mock").to_sym
    db, backend_note = build_database(adapter, generation: generation, fail_second: fail_second, database: database)

    evidence = {
      "generation" => generation,
      "process_id" => Process.pid,
      "started_at" => Time.now.utc.iso8601(6),
      "adapter" => adapter.to_s,
      "backend_note" => backend_note,
      "database_object_id" => db.object_id,
      "pool_type" => db.pool.pool_type.to_s,
      "pool_object_id" => db.pool.object_id,
      "steps" => [],
      "failure" => nil,
      "request" => nil
    }

    record_step(evidence, "database_created", "pool_size" => db.pool.size)
    record_step(evidence, "gate_loaded", extension_calls: db.ops_drill_gate_state[:extension_calls].dup)

    begin
      prepare(db, adapter)
      record_step(evidence, "prepared", "pool_size" => db.pool.size,
        "connection_checks" => db.ops_drill_gate_state[:connection_checks].dup)

      begin
        db.extension(:ops_drill_second_check)
        record_step(evidence, "second_extension_loaded", "second_ready" => db.ops_drill_gate_state[:second_ready])
      rescue Exception => e
        evidence["failure"] = {
          "class" => e.class.name,
          "message" => e.message
        }
        db.ops_drill_gate_abort!(:second_extension_failed) unless db.ops_drill_gate_state[:phase] == :aborted
        record_step(evidence, "second_extension_failed", "second_ready" => db.ops_drill_gate_state[:second_ready],
          "phase" => db.ops_drill_gate_state[:phase].to_s)
      end

      # Freeze is a separate verified step, never implied by extension loading.
      begin
        db.freeze
        record_step(evidence, "frozen", "frozen" => db.frozen?)
      rescue Exception => e
        evidence["failure"] ||= {}
        evidence["failure"]["freeze_error"] = {"class" => e.class.name, "message" => e.message}
        record_step(evidence, "freeze_blocked", "phase" => db.ops_drill_gate_state[:phase].to_s)
      end

      # This is an ordinary request query, not a readiness probe.
      evidence["request"] = attempt_request(db)
      record_step(evidence, "request_attempted", "request" => evidence["request"])
    ensure
      evidence["readiness"] = stringify(db.ops_drill_gate_readiness)
      evidence["state"] = stringify(summarize_state(db))
      evidence["finished_at"] = Time.now.utc.iso8601(6)
      db.disconnect if db
      handles[generation] = db if remember
    end

    evidence
  end

  # Re-read the recorded evidence from an existing (possibly failed) handle
  # without implying that its extension registration is readiness.
  def self.snapshot(db)
    {
      "readiness" => stringify(db.ops_drill_gate_readiness),
      "state" => stringify(summarize_state(db))
    }
  end

  # Build a Database with the gate extension loaded before any connection is
  # created, and with the second extension configured to be loaded afterwards.
  def self.build_database(adapter, generation:, fail_second:, database:)
    opts = {
      :test => false,
      :keep_reference => false,
      :max_connections => 1,
      :preconnect_extensions => :ops_drill_gate,
      :ops_drill_gate_generation => generation,
      :ops_drill_fail_second => fail_second
    }

    case adapter
    when :mock
      db = Sequel.mock(opts)
      db.fetch = [DEFAULT_PROBE_ROW]
      db.numrows = 1
      [db, "Sequel mock adapter; queries are recorded rather than sent to a server"]
    when :sqlite
      begin
        require "sqlite3"
      rescue LoadError
        raise Sequel::Error, "adapter sqlite requested but the sqlite3 gem is not available; run with .feedback/bundle-env and add sqlite3, or use adapter mock"
      end
      opts[:database] = database || ":memory:"
      db = Sequel.sqlite(opts)
      [db, "SQLite #{SQLite3::VERSION} file backend"]
    else
      raise ArgumentError, "unsupported drill adapter #{adapter.inspect}"
    end
  end

  # Real preparation work on an already-checked connection.  The gate records
  # these as setup_queries, not request queries.
  def self.prepare(db, adapter)
    db.create_table!(:requests) do
      primary_key :id
      String :note
    end
    db[:requests].insert(:note => "prepared row")
  end

  # An ordinary query from the request path.  On a failed or unfrozen object it
  # is rejected and recorded; on a ready object it is the first query_checks row.
  def self.attempt_request(db)
    first_sql = db[:requests].where(:id => 1).sql
    begin
      rows = db[:requests].where(:id => 1).all
    rescue Exception => e
      return {
        "sql" => first_sql,
        "rows" => nil,
        "outcome" => "rejected",
        "error_class" => e.class.name,
        "error_message" => e.message
      }
    end
    ds = db[:requests]
    follow_up_sql = ds.select{count(:*)}.sql
    count = ds.count
    {
      "sql" => first_sql,
      "rows" => rows,
      "outcome" => "served",
      "follow_up_sql" => follow_up_sql,
      "follow_up_result" => count
    }
  end

  def self.summarize_state(db)
    state = db.ops_drill_gate_state
    {
      "generation" => state[:generation],
      "phase" => state[:phase].to_s,
      "prepare_open" => state[:prepare_open],
      "second_ready" => state[:second_ready],
      "connection_setup_queries" => state[:connection_setup_queries],
      "second_setup_queries" => state[:second_setup_queries],
      "setup_queries" => state[:setup_queries],
      "query_checks" => state[:query_checks],
      "rejected_queries" => state[:rejected_queries],
      "connection_checks" => state[:connection_checks],
      "extension_calls" => state[:extension_calls],
      "second_check" => state[:second_check_record],
      "freeze" => state[:freeze],
      "aborted" => state[:aborted],
      "database_frozen" => db.frozen?,
      "opts_frozen" => db.opts.frozen?,
      "pool_frozen" => db.pool.frozen?,
      "loaded_extensions_frozen" => db.instance_variable_get(:@loaded_extensions).frozen?
    }
  end

  # Convert nested evidence to string keys so both the JSON report and
  # in-process comparisons read the same shape.
  def self.stringify(value)
    case value
    when Hash
      value.each_with_object({}) { |(k, v), h| h[k.to_s] = stringify(v) }
    when Array
      value.map { |v| stringify(v) }
    when Symbol
      value.to_s
    else
      value
    end
  end

  def self.record_step(evidence, name, details = {})
    evidence["steps"] << {"name" => name, "at" => Time.now.utc.iso8601(6)}.merge(details)
  end
end
