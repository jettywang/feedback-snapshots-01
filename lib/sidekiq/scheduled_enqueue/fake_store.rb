# frozen_string_literal: true

require "securerandom"

module Sidekiq
  module ScheduledEnqueue
    # An in-memory test double for the storage boundary. It performs *no* real
    # I/O: every "command" mutates a local structure and is appended to an
    # audit log so a test can reconstruct exactly what happened to each job.
    #
    # The store models the three boundaries a scheduled job crosses:
    #
    #   1. planned dequeue  -> #claim_due (removes due members from the set)
    #   2. client middleware -> handled by the enqueuer, not the store
    #   3. queue write       -> #push_to_queue (may fail before or after the
    #                           local mutation, modelling an ambiguous timeout)
    #
    # Failure injection is configured per job id so scenarios are deterministic.
    #
    #   store.fail_before_write("abc") -> raise before any state changes
    #   store.fail_after_write("abc")  -> mutate the queue, then raise with no
    #                                     receipt returned (timeout after write)
    class FakeStore
      # Raised for every injected failure. Carries the phase so callers and
      # tests can tell a pre-write failure from a missing receipt.
      class Fault < RuntimeError
        attr_reader :phase, :jid

        def initialize(phase, jid)
          @phase = phase
          @jid = jid
          super("injected #{phase} failure for jid=#{jid.inspect}")
        end
      end

      # One entry in the append-only command log.
      Command = Struct.new(:seq, :name, :args, :result, :error) do
        def to_h
          {
            seq: seq,
            command: name,
            args: args,
            result: result,
            error: error&.message
          }
        end
      end

      attr_reader :scheduled_sets, :queues, :queue_members, :command_log

      def initialize
        # sorted_set name => Hash[member_json => score(float)]
        @scheduled_sets = Hash.new { |hash, key| hash[key] = {} }
        # queue name => Set of member json currently present (dedupe by content)
        @queues = Hash.new { |hash, key| hash[key] = [] }
        @queue_members = Hash.new { |hash, key| hash[key] = {} }
        # jid => :before_write or :after_write
        @injected = {}
        @command_log = []
        @seq = 0
      end

      ## Test seeding -------------------------------------------------------

      # Seed a due (or future) job. +member+ is the job payload hash; +score+
      # is its scheduled execution time. Returns the stored member json.
      def schedule(set_name, member, score)
        json = encode(member)
        record("schedule", [set_name, score, json]) do
          @scheduled_sets[set_name][json] = score.to_f
          json
        end
      end

      # Inject a failure for a specific job id.
      # +phase+ is :before_write or :after_write.
      def inject_fault(jid, phase)
        raise ArgumentError, "unknown phase #{phase.inspect}" unless %i[before_write after_write].include?(phase)

        @injected[jid] = phase
      end

      ## Storage boundary ---------------------------------------------------

      # Planned dequeue. Atomically returns and removes up to +limit+ members
      # whose score is <= +now+, in ascending score order. Each result is a
      # [member_json, score] pair preserving the order jobs become due. This
      # mirrors the zpop-by-score behaviour of the real scheduler.
      def claim_due(set_name, now, limit: 100)
        record("claim_due", [set_name, now, limit]) do
          due = @scheduled_sets[set_name].select { |_json, score| score <= now }
          due = due.sort_by { |_json, score| score }
          due.first(limit).map { |json, score|
            @scheduled_sets[set_name].delete(json)
            [json, score]
          }
        end
      end

      # The write boundary. Returns a receipt hash on success.
      #
      # * :before_write fault raises before touching the queue.
      # * :after_write fault mutates the queue (the write landed) but raises
      #   instead of returning a receipt, modelling a timeout whose outcome
      #   is unknown to the caller.
      #
      # Pushing the same member json twice is a no-op, so a reconciled retry
      # can never create a duplicate queue entry.
      def push_to_queue(queue_name, member_json)
        jid = decode(member_json)["jid"]
        record("push_to_queue", [queue_name, jid]) do
          # Faults are one-shot: a failure is raised on the first attempt for
          # this jid, then cleared so a reconciled retry can genuinely succeed.
          phase = @injected.delete(jid)
          raise Fault.new(:before_write, jid) if phase == :before_write

          # The local mutation happens before the after_write fault below, so
          # the write has actually landed even though no receipt is returned.
          unless @queue_members[queue_name].key?(member_json)
            @queue_members[queue_name][member_json] = true
            @queues[queue_name] << member_json
          end

          raise Fault.new(:after_write, jid) if phase == :after_write

          {receipt: true, jid: jid, queue: queue_name, position: @queues[queue_name].index(member_json)}
        end
      end

      # Read boundary used by reconciliation to resolve an unknown result.
      def queued?(queue_name, member_json)
        record("queued?", [queue_name, decode(member_json)["jid"]]) do
          @queue_members[queue_name].key?(member_json)
        end
      end

      # Re-add a member to the scheduled set with its original score, used when
      # a job must be scheduled for a fresh attempt rather than retried inline.
      def reschedule(set_name, member_json, score)
        record("reschedule", [set_name, score, decode(member_json)["jid"]]) do
          @scheduled_sets[set_name][member_json] = score.to_f unless @scheduled_sets[set_name].key?(member_json)
          true
        end
      end

      ## Diagnostics --------------------------------------------------------

      def scheduled?(set_name, member_json)
        @scheduled_sets[set_name].key?(member_json)
      end

      # Test helper: drop a member from a queue without going through the write
      # boundary. Models an after-write timeout whose mutation never landed.
      def force_remove(queue_name, member_json)
        @queue_members[queue_name].delete(member_json)
        @queues[queue_name].delete(member_json)
      end

      def queue_size(queue_name)
        @queues[queue_name].size
      end

      def queue_jids(queue_name)
        @queues[queue_name].map { |json| decode(json)["jid"] }
      end

      # Snapshot of every command, in execution order, for assertions.
      def audit_trail
        @command_log.map(&:to_h)
      end

      # Drop the accumulated command log (state is untouched). Useful to start
      # a fresh audit window immediately before a scheduler run.
      def reset_audit_trail
        @command_log.clear
        @seq = 0
      end

      def commands_named(name)
        @command_log.select { |cmd| cmd.name == name }.map(&:to_h)
      end

      private

      def record(name, args)
        result = nil
        error = nil
        begin
          result = yield
        rescue => e
          error = e
          raise
        ensure
          @seq += 1
          @command_log << Command.new(@seq, name, args, error.nil? ? result : nil, error)
        end
      end

      def encode(member)
        Sidekiq.dump_json(member)
      end

      def decode(member_json)
        Sidekiq.load_json(member_json)
      end
    end
  end
end
