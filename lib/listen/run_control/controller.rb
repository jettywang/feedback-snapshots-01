# frozen_string_literal: true

require 'set'
require 'listen/run_control/clock'
require 'listen/run_control/rule_book'
require 'listen/run_control/event'
require 'listen/run_control/pending_queue'
require 'listen/run_control/audit'
require 'listen/run_control/ingest_gate'
require 'listen/run_control/dispatch_gate'

module Listen
  module RunControl
    # Orchestrates runtime updates to the file-monitoring include list.
    #
    # The two real checkpoints in the Listen pipeline are modelled explicitly:
    #   * checkpoint A (IngestGate)  - admission against the current rule gen
    #   * checkpoint B (DispatchGate)- the last step before the public callback
    #
    # Between them sits the PendingQueue, which is where events are parked when
    # the operator changes the rules. A normal switchover lets already-approved
    # old batches drain; an emergency pause quarantines their batch ids and
    # drops the public callback instead of publishing.
    class Controller
      NORMAL = :normal
      EMERGENCY = :emergency

      attr_reader :rule_book, :queue, :audit, :ingest_gate, :dispatch_gate,
                  :public_callback

      def initialize(initial_includes, clock: FakeClock.new, &public_callback)
        @clock = clock
        @rule_book = RuleBook.new(initial_includes, clock: clock)
        @queue = PendingQueue.new
        @audit = Audit.new(clock)
        @public_callback = public_callback || default_callback
        @ingest_gate = IngestGate.new(@rule_book, @queue, @clock, @audit)
        @dispatch_gate = DispatchGate.new(self, @audit)

        @mode = :running
        @quarantined_batches = Set.new
      end

      # --- checkpoint A entry point ---------------------------------------
      def ingest(type, change, relative_path)
        @ingest_gate.ingest(type, change, relative_path)
      end

      # --- checkpoint B entry point ---------------------------------------
      def dispatch
        @dispatch_gate.drain
      end

      # Runtime include-list update. `mode` selects the trajectory:
      #   :normal    - old batches keep their approval and drain at checkpoint B
      #   :emergency - old batches are quarantined, callbacks dropped
      def update_rules(includes, mode: NORMAL)
        old_gen = @rule_book.current
        new_gen = @rule_book.update(includes)
        return new_gen if new_gen == old_gen

        parked = @queue.batches
        @audit.record_rule_switch(old_gen, new_gen, mode, parked)

        case mode
        when NORMAL
          # Nothing is quarantined: parked events stay approved and drain under
          # the generation stamped on them, even though newer events use new_gen.
        when EMERGENCY
          @quarantined_batches.merge(parked)
          @mode = :paused
          @audit.record_pause(new_gen, parked)
        else
          raise ArgumentError, "unknown mode: #{mode.inspect}"
        end
        new_gen
      end

      # Lifts an emergency pause. Quarantined batches still parked in the queue
      # are purged (their callbacks must never be published), after which normal
      # processing resumes under the current generation.
      def resume
        raise 'cannot resume: controller is not paused' unless paused?

        purged = @queue.remove_batches(@quarantined_batches.to_a)
        purged.each do |event|
          @audit.record_drop(event, 'quarantined batch purged on resume')
        end
        current = @rule_book.current
        @audit.record_resume(current, purged)
        @quarantined_batches.clear
        @mode = :running
        current
      end

      def paused?
        @mode == :paused
      end

      def quarantined?(batch_id)
        @quarantined_batches.include?(batch_id)
      end

      def drop_reason(event)
        if quarantined?(event.batch_id)
          "emergency pause: batch #{event.batch_id} quarantined"
        else
          'unknown'
        end
      end

      private

      def default_callback
        ->(event) { event }
      end
    end
  end
end
