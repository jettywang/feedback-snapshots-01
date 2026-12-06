# frozen-string-literal: true
#
# Local deployment-drill extension.  This file is intentionally outside
# lib/sequel/extensions: the runbook puts ops/sequel_boot_drill/lib on the
# load path so the drill can exercise a Database extension without changing
# Sequel's shipped extension set.
#
# The gate has three jobs:
# 1. Check every newly created connection with a real statement and record the
#    result per connection.
# 2. Record the Database#freeze transition.
# 3. Only allow ordinary request queries after freeze, and only on a connection
#    that was checked for the same boot generation.  Queries made during
#    connection setup or the explicit preparation window are recorded
#    separately and never count as request readiness.

module Sequel
  module OpsDrillGate
    # Raised when a query reaches the gate before the Database is frozen or
    # before the connection has passed this boot generation's check.
    class NotReady < Sequel::Error
    end

    CHECK_SQL = "SELECT 1 AS ops_drill_gate_check".freeze

    def self.extended(db)
      db.instance_exec do
        generation = opts[:ops_drill_gate_generation]
        @ops_drill_gate = {
          :generation => generation,
          :phase => :prepare,
          :prepare_open => true,
          :second_ready => false,
          :in_connect => false,
          :in_attestation => false,
          :in_second_setup => false,
          :connections => {},
          :connection_checks => [],
          :connection_setup_queries => [],
          :second_setup_queries => [],
          :setup_queries => [],
          :query_checks => [],
          :rejected_queries => [],
          :extension_calls => [],
          :freeze => nil,
          :aborted => nil
        }
      end
    end

    # Set by the drill before any connection is created (the Database option
    # :ops_drill_gate_generation is read by self.extended, or the helper can
    # set it directly when connecting later).
    def ops_drill_gate_generation=(generation)
      @ops_drill_gate[:generation] = generation
    end

    # Read-only view used by the drill report.
    def ops_drill_gate_state
      @ops_drill_gate
    end

    # Record another Database#extension call from the drill.  The gate and the
    # second extension both call this so the report can compare what Sequel
    # accepted with what actually ran.
    def ops_drill_gate_record_extension_call!(name, outcome, extra = {})
      @ops_drill_gate[:extension_calls] << {
        :name => name,
        :generation => @ops_drill_gate[:generation],
        :outcome => outcome,
        :loaded_extensions => @loaded_extensions.dup
      }.merge(extra)
      self
    end

    # A readiness answer derived only from recorded facts, never from the
    # extension registry.  It requires a completed second setup, at least one
    # connection checked for this generation, and a completed freeze.
    def ops_drill_gate_ready?
      ops_drill_gate_readiness[:reasons].empty?
    end

    def ops_drill_gate_readiness
      state = @ops_drill_gate
      checks = state[:connection_checks].select do |check|
        check[:generation] == state[:generation] && check[:ok]
      end
      checked_connections = state[:connections].select do |conn, gen|
        gen == state[:generation] &&
          checks.any?{|check| check[:connection_id] == conn.object_id}
      end
      checked_ids = checked_connections.keys.map(&:object_id)

      reasons = []
      reasons << :aborted if state[:phase] == :aborted
      reasons << :second_not_ready unless state[:second_ready]
      reasons << :no_connection_checked if checked_ids.empty?
      reasons << :not_frozen unless state[:phase] == :frozen && frozen?
      reasons << :freeze_evidence_missing unless state.dig(:freeze, :after, :database_frozen) &&
        state.dig(:freeze, :after, :opts_frozen) && state.dig(:freeze, :after, :pool_frozen)

      {
        :generation => state[:generation],
        :registered_extensions => @loaded_extensions.dup,
        :extension_calls => state[:extension_calls],
        :second_ready => state[:second_ready],
        :second_check => state[:second_check_record],
        :checked_connections => checked_ids,
        :freeze => state[:freeze],
        :first_query => state[:query_checks].first,
        :rejected_queries => state[:rejected_queries],
        :ready => reasons.empty?,
        :reasons => reasons
      }
    end

    # Called by the gate extension's registration callback after the module
    # has been added, so unverified extension loading can be recorded.
    def ops_drill_gate_install!(name)
      ops_drill_gate_record_extension_call!(name, :extended)
    end

    # Called by the second extension when its initialization fails.  Sealing the
    # gate here means the failed object cannot be used as a partially ready
    # database by later code that happens to still hold a reference to it.
    def ops_drill_gate_abort!(reason)
      state = @ops_drill_gate
      state[:phase] = :aborted
      state[:prepare_open] = false
      state[:second_ready] = false
      state[:aborted] = reason
      self
    end

    # Called by the second extension after its setup is complete.
    def ops_drill_gate_second_ready!(record)
      @ops_drill_gate[:second_ready] = true
      @ops_drill_gate[:second_check_record] = record
      self
    end

    def ops_drill_gate_begin_second_setup!
      @ops_drill_gate[:in_second_setup] = true
      self
    end

    def ops_drill_gate_end_second_setup!
      @ops_drill_gate[:in_second_setup] = false
      self
    end

    # Wrap connect so adapter connection-time PRAGMA/initialization statements
    # are not mistaken for request queries.
    def connect(server)
      state = @ops_drill_gate
      state[:in_connect] = true
      super
    ensure
      state[:in_connect] = false
    end

    # Check each new connection with a real statement, record the result, and
    # only then register it as checked for this generation.
    def new_connection(server)
      conn = super
      state = @ops_drill_gate
      generation = state[:generation]

      unless generation
        disconnect_connection(conn)
        raise Error, "ops drill gate generation was not set before connecting"
      end

      state[:in_attestation] = true
      begin
        result = conn.send(connection_execute_method, CHECK_SQL)
        check = {
          :generation => generation,
          :connection_id => conn.object_id,
          :pool_id => pool.object_id,
          :sql => CHECK_SQL,
          :result => result.inspect,
          :ok => true
        }
      rescue Exception => e
        check = {
          :generation => generation,
          :connection_id => conn.object_id,
          :pool_id => pool.object_id,
          :sql => CHECK_SQL,
          :result => nil,
          :ok => false,
          :error_class => e.class.name,
          :error_message => e.message
        }
        state[:connection_checks] << check
        disconnect_connection(conn)
        raise
      ensure
        state[:in_attestation] = false
      end

      state[:connection_checks] << check
      state[:connections][conn] = generation
      conn
    end

    # Record the freeze transition before delegating to Sequel.  A freeze is
    # only accepted after the second extension's setup completed.
    def freeze
      state = @ops_drill_gate
      unless state[:second_ready]
        raise NotReady, "cannot freeze before second extension setup completes"
      end
      unless state[:prepare_open]
        raise NotReady, "cannot freeze after the gate was aborted"
      end
      unless state[:connections].any? do |conn, gen|
          gen == state[:generation] &&
            state[:connection_checks].any?{|check| check[:connection_id] == conn.object_id && check[:ok]}
        end
        raise NotReady, "cannot freeze before a connection has passed the check"
      end

      state[:freeze] = {
        :generation => state[:generation],
        :before => freeze_snapshot
      }
      state[:prepare_open] = false
      state[:phase] = :freezing
      super
      state[:phase] = :frozen
      state[:freeze][:after] = freeze_snapshot
      self
    end

    def log_connection_yield(sql, conn, args = nil, &block)
      state = @ops_drill_gate

      if state[:in_connect]
        state[:connection_setup_queries] << {
          :sql => sql,
          :connection_id => conn.object_id
        }
        return super
      end

      if state[:in_attestation]
        return super
      end

      unless state[:connections][conn] == state[:generation]
        state[:rejected_queries] << connection_metadata(conn, sql).merge(:reason => :unchecked_connection)
        raise NotReady, "connection #{conn.object_id} has not passed the check for generation #{state[:generation].inspect}"
      end

      if state[:in_second_setup]
        state[:second_setup_queries] << {
          :generation => state[:generation],
          :connection_id => conn.object_id,
          :sql => sql
        }
        return super
      end

      if state[:phase] == :prepare && state[:prepare_open]
        state[:setup_queries] << {
          :generation => state[:generation],
          :connection_id => conn.object_id,
          :pool_id => pool.object_id,
          :sql => sql
        }
        return super
      end

      unless state[:phase] == :frozen && frozen?
        reason = if state[:phase] == :aborted
          :aborted
        elsif state[:phase] == :freezing
          :freeze_in_progress
        else
          :not_frozen
        end
        state[:rejected_queries] << connection_metadata(conn, sql).merge(:reason => reason)
        raise NotReady, "database is not frozen (phase #{state[:phase].inspect})"
      end

      state[:query_checks] << {
        :generation => state[:generation],
        :connection_id => conn.object_id,
        :pool_id => pool.object_id,
        :connection_check_sql => CHECK_SQL,
        :connection_checked => true,
        :sql => sql,
        :frozen => frozen?,
        :ordinal => state[:query_checks].length + 1
      }
      super
    end

    private

    def connection_metadata(conn, sql)
      {
        :generation => @ops_drill_gate[:generation],
        :connection_id => conn.object_id,
        :pool_id => pool.object_id,
        :sql => sql
      }
    end

    def freeze_snapshot
      {
        :database_frozen => frozen?,
        :opts_frozen => opts.frozen?,
        :pool_frozen => pool.frozen?,
        :dataset_class_frozen => dataset_class.frozen?,
        :loaded_extensions => @loaded_extensions.dup
      }
    end
  end

  Database.register_extension(:ops_drill_gate) do |db|
    db.extend(OpsDrillGate)
    db.ops_drill_gate_install!(:ops_drill_gate)
  end
end
