# frozen-string-literal: true
#
# Second, deliberately interruptible Database extension for the boot drill.
# The drill controls success versus failure at this exact point: the first
# extension (ops_drill_gate) has already been recorded in the Database's
# extension list and has checked connections, but this extension either
# completes its own setup or raises in the middle of initialization.

module Sequel
  module OpsDrillSecondCheck
    def self.extended(db)
      db.instance_exec do
        @ops_drill_second_check = {
          :calls => 0,
          :fail_message => opts[:ops_drill_fail_second] ? "drill: second initialization interrupted" : nil,
          :checks_by_generation => {}
        }
      end
    end

    # The drill sets this before loading the second extension.
    def ops_drill_second_check_fail_with(message)
      @ops_drill_second_check[:fail_message] = message
      self
    end

    # Called by the extension registration callback after this module has
    # already been added to the Database's singleton class.  The failure
    # version does real setup work (and a real query) before raising, so the
    # partial object has visible extension-registration and connection-check
    # records but no readiness record.
    def ops_drill_second_check_install!(generation)
      state = @ops_drill_second_check
      state[:calls] += 1
      state[:checks_by_generation][generation] = {
        :stage => :started,
        :connection_checked => false,
        :prepared => false
      }

      ops_drill_gate_begin_second_setup!
      begin
        conn = nil
        synchronize do |c|
          conn = c
          sql = "SELECT 1 AS ops_drill_second_check"
          result = log_connection_yield(sql, c){ c.send(connection_execute_method, sql) }
          state[:checks_by_generation][generation] = {
            :stage => :check_ran,
            :connection_checked => true,
            :connection_id => conn.object_id,
            :result => result.inspect,
            :prepared => false
          }
        end
        raise Error, "second extension lost its connection" unless conn

        if message = state[:fail_message]
          state[:checks_by_generation][generation][:stage] = :failed
          ops_drill_gate_abort!(:second_check_failed)
          raise Error, "second extension initialization failed: #{message}"
        end

        state[:checks_by_generation][generation][:stage] = :prepared
        state[:checks_by_generation][generation][:prepared] = true
      ensure
        ops_drill_gate_end_second_setup!
      end

      ops_drill_gate_second_ready!(state[:checks_by_generation][generation])
      self
    end
  end

  Database.register_extension(:ops_drill_second_check) do |db|
    db.extend(OpsDrillSecondCheck)
    generation = db.instance_variable_get(:@ops_drill_gate)[:generation]
    db.ops_drill_gate_record_extension_call!(:ops_drill_second_check, :extended)
    begin
      db.ops_drill_second_check_install!(generation)
    rescue Exception => e
      db.ops_drill_gate_record_extension_call!(:ops_drill_second_check, :failed, :error_class => e.class.name, :error_message => e.message)
      raise
    end
  end
end
