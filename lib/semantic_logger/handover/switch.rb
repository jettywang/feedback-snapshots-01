# frozen_string_literal: true
# Extracted collaborator of the Semantic Logger appender handover protocol (see handover.rb).
module SemanticLogger
  module Handover
    # Coordinates one online replacement of a single named appender (route) through the real
    # Semantic Logger appender registry and pipeline ordering.
    #
    #   switch = SemanticLogger.handover("alerts")
    #   old    = MyAlertExit.new(...)
    #   switch.register(old, async: true)          # old is now generation G1
    #   ... events logged ...
    #   new    = MyAlertExit.new(...)
    #   result = switch.replace!(new)             # prepare -> fence cut -> drain/close old
    #   result.ok?                                # true once old close is confirmed
    #   switch.unacked                            # events still without a receipt
    #
    # The switch does not wrap or replace the logger itself: application code keeps logging
    # through `SemanticLogger[...]` as usual, and every other registered appender keeps
    # receiving every event subject to its own level and filter.
    class Switch
      # How long the controller waits for the fence command to run on the chain worker.
      FENCE_WAIT_SECONDS = 10

      attr_reader :name, :ledger, :async, :appender_options, :generations, :boundary, :state

      def initialize(name:, ledger: nil, async: true, on_audit: nil, **appender_options)
        @name             = name
        @ledger           = ledger || Ledger.new(name, listener: on_audit)
        @ledger.listener  = on_audit if on_audit
        @async            = async
        @appender_options = appender_options
        @generations      = []
        @active           = nil
        @boundary         = nil
        @state            = :new
        @fence_number     = 0
        @cut_error        = nil
        @cut_done         = nil
      end

      # The generation currently responsible for the route.
      def active_generation
        @active
      end

      alias current active_generation

      # The generation replaced by the latest committed switch, if any.
      def previous_generation
        @generations.length > 1 ? @generations[-2] : nil
      end

      # Register the exit that currently owns the route. Returns its `Generation` record; the
      # registered object is the real appender proxy (an `Appender::Async` when `async:` is
      # true), and `generation.sink` is the exit instance the protocol tracks.
      def register(sink, async: @async, **options)
        generation = @ledger.new_generation(sink: sink, role: :current)
        bind(sink, generation)
        proxy = add_appender_proxy(sink, async, options)
        generation.proxy  = proxy
        generation.status  = :active
        @generations << generation
        @active           = generation
        @state            = :active
        @ledger.audit!(:exit_registered, generation: generation.id, route: name,
                       exit_name: generation.name, sink_class: sink.class.name, async: async)
        generation
      end

      # Run the handover protocol for `candidate`:
      #
      # 1. Prepare the candidate (calls `#prepare_for_handover!` when present, or the block).
      #    Failure returns a failed `Outcome` without touching the registry; the old exit keeps
      #    receiving.
      # 2. Enqueue the cut as a fence in the main processing chain and run the registry swap on
      #    the chain worker between events (inline in synchronous mode).
      # 3. Remove the old proxy from the appender list (done by the fence) and close it through
      #    `SemanticLogger.remove_appender`, which drains its queue and confirms close.
      def replace!(candidate, prepare: true, &prepare_block)
        old = @active or raise HandoverError, "No exit is registered for route #{name.inspect}; call #register first"
        raise HandoverError, "Route #{name.inspect} has already been switched" if @state == :switched

        candidate_generation = @ledger.new_generation(sink: candidate, role: :candidate)
        bind(candidate, candidate_generation)
        candidate_generation.status = :preparing
        @ledger.audit!(:prepare_started, generation: candidate_generation.id, route: name,
                       exit_name: candidate.respond_to?(:name) ? candidate.name : candidate.class.name)

        preparation_error = run_preparation(candidate, prepare, prepare_block)
        if preparation_error
          candidate_generation.status  = :prepare_failed
          candidate_generation.failed_at = Time.now
          candidate_generation.error   = preparation_error
          @ledger.audit!(:prepare_failed, generation: candidate_generation.id,
                          error_class: preparation_error.class.name, message: preparation_error.message)
          return Outcome.new(ok: false, stage: :prepare, error: preparation_error,
                             old_generation: old, current_generation: candidate_generation)
        end
        candidate_generation.prepared_at = Time.now
        candidate_generation.status      = :prepared
        @ledger.audit!(:prepare_succeeded, generation: candidate_generation.id)

        boundary = commit_cut!(old, candidate_generation, candidate)
        if @cut_error
          return Outcome.new(ok: false, stage: :fence, error: @cut_error, boundary: boundary,
                             old_generation: old, current_generation: candidate_generation)
        end

        old.status = :draining
        @ledger.audit!(:old_close_started, generation: old.id)
        confirmed = close_generation(old)
        old.closed_at         = Time.now
        old.close_confirmed   = confirmed
        old.status            = confirmed == false ? :close_failed : :closed
        @ledger.audit!(:old_close_confirmed, generation: old.id, confirmed: confirmed != false)

        @state = :switched
        Outcome.new(ok: true, boundary: boundary, old_generation: old,
                    current_generation: candidate_generation)
      end

      # Events of this route that no owning exit has acknowledged.
      def unacked
        @ledger.unacked
      end

      def unacked_tokens
        @ledger.unacked_tokens
      end

      # Ordered protocol occurrences for review.
      def trail
        @ledger.trail
      end

      # Plain-data report for logs, dashboards, or a review record.
      def report
        {
          route: name, state: @state, boundary: @boundary&.to_h,
          generations: @generations.map(&:to_h), ledger: @ledger.summary,
          unacked_tokens: unacked_tokens
        }
      end

      private

      def bind(sink, generation)
        sink.bind_handover!(ledger, generation) if sink.respond_to?(:bind_handover!)
      end

      def add_appender_proxy(sink, async, options)
        args = {appender: sink}
        args[:async] = true if async
        args.merge!(@appender_options)
        args.merge!(options)
        SemanticLogger.add_appender(**args)
      end

      def run_preparation(candidate, prepare, block)
        if block
          block.call(candidate)
        elsif prepare && candidate.respond_to?(:prepare_for_handover!)
          candidate.prepare_for_handover!
        end
        nil
      rescue StandardError => e
        e
      end

      # The cut is the linearization boundary. In asynchronous mode it is handed to the main
      # processor's worker thread, which runs it between queued events; in synchronous mode the
      # calling thread is itself the fan-out thread, so the cut runs inline.
      def commit_cut!(old, candidate_generation, candidate)
        @fence_number += 1
        boundary = Boundary.new(
          number: @fence_number, old_generation: old, new_generation: candidate_generation,
          entry_sequence_at_submit: Handover.entry_sequence
        )
        @boundary = boundary
        cut       = build_cut(boundary, old, candidate_generation, candidate)

        if chain_worker?
          done       = Queue.new
          @cut_done  = done
          @cut_error = nil
          SemanticLogger::Logger.processor.processor.hand_over(&cut)
          if done.pop(timeout: FENCE_WAIT_SECONDS).nil?
            raise HandoverError, "handover fence ##{boundary.number} did not run within #{FENCE_WAIT_SECONDS}s"
          end
        else
          @cut_done  = nil
          @cut_error = nil
          cut.call
        end
        boundary.committed!(Handover.entry_sequence)
        boundary
      end

      def build_cut(boundary, old, candidate_generation, candidate)
        proc do
          begin
            proxy = add_appender_proxy(candidate, @async, {})
            candidate_generation.proxy = proxy
            # The old proxy was registered by #register; remove it from fan-out now, on the
            # chain worker, between events. It is closed afterwards by #close_generation.
            SemanticLogger.appenders.delete(old.proxy)

            old.status                = :draining
            candidate_generation.status = :active
            @active                   = candidate_generation
            @generations << candidate_generation
            boundary.committed!(Handover.entry_sequence)
            @ledger.audit!(:boundary_committed, fence: boundary.number,
                           old: old.id, new: candidate_generation.id, boundary: boundary.to_h)
            @cut_error = nil
          rescue StandardError => e
            @cut_error = e
            @ledger.audit!(:boundary_failed, fence: boundary.number,
                           error_class: e.class.name, message: e.message)
          ensure
            @cut_done&.push(true)
          end
        end
      end

      # Whether the shared chain is the asynchronous Processor whose worker can run the fence.
      # In synchronous mode (SemanticLogger.sync!) there is no queue processor to hand to.
      def chain_worker?
        return false if SemanticLogger.sync?

        processor = SemanticLogger::Logger.processor
        processor.respond_to?(:processor) && processor.processor.respond_to?(:hand_over)
      end

      # Close the old generation through the supported removal path. The fence already removed
      # the proxy from the appender list; Processor#remove then closes the proxy, whose queue
      # drains the events the old exit accepted and whose close confirmation is awaited.
      def close_generation(generation)
        proxy = generation.proxy
        return true unless proxy

        result = SemanticLogger.remove_appender(proxy)
        result.nil? ? true : result
      end    end
  end
end
