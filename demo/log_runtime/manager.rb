# frozen_string_literal: true

require 'thread'
require 'log_runtime/snapshot'

module LogRuntime
  # Publishes and rolls back request-logging configuration for a running Rails
  # process.
  #
  # Guarantees:
  #
  #   * A publish is built in a private staging area and only becomes visible to
  #     new requests once *every* registration step succeeds. If a step raises,
  #     everything already staged is torn down and the previously active
  #     configuration keeps serving requests untouched.
  #
  #   * The active configuration is a single immutable Snapshot swapped in one
  #     atomic reference assignment. A request reads that reference once on
  #     entry and holds the snapshot for its whole lifetime, so a request that
  #     crosses a publish boundary is logged by exactly one pipeline.
  #
  #   * +revert+ restores the stock Rails behaviour captured at boot (native
  #     ActionController/ActionView subscribers and the Rails::Rack::Logger
  #     "Started" line) and detaches every Lograge listener this manager added.
  class Manager
    # Name of the step that attaches the gating Lograge subscriber. Only these
    # teardowns are safe to run during revert; the native-silencing teardown
    # re-attaches framework subscribers and is left to NativeBaseline#restore!.
    GATING_STEP = 'attach_lograge_subscriber'

    # Raised when a publish cannot be completed. The previously active
    # configuration remains in force and is available via +current+.
    class PublishFailed < StandardError
      attr_reader :cause, :failed_step

      def initialize(message, failed_step:, cause:)
        super(message)
        @failed_step = failed_step
        @cause = cause
      end
    end

    attr_reader :current

    def initialize(native_baseline:, logger: nil)
      @native_baseline = native_baseline
      @logger = logger
      @mutex = Mutex.new
      @generation = 0
      @live = []          # listeners/handles belonging to the active config
      @current = native_baseline.snapshot
    end

    # True when the stock Rails pipeline is the active configuration.
    def native?
      @mutex.synchronize { @current.native? }
    end

    # Build and atomically publish a new configuration.
    #
    # +steps+ is an ordered array of callables, each receiving the staging
    # context. Each step must return a callable "teardown" used to undo it if a
    # later step (or the optional injected +failure+) raises.
    #
    # Pass +inject_failure_after:+ the number of steps to let succeed before
    # forcing an error, to exercise the partial-registration rollback path.
    def publish(mode:, native_logger:, lograge_logger:, formatter:, steps:,
                inject_failure_after: nil, meta: nil)
      @mutex.synchronize do
        context = staging_context
        staged = []
        begin
          steps.each_with_index do |step, index|
            before = context.listener_count
            teardown = step.call(context)
            staged << {
              name: step.name, teardown: teardown,
              listener_count: context.listener_count - before
            }
            if inject_failure_after && index == inject_failure_after
              raise PublishFailed.new('injected failure', failed_step: step.name, cause: nil)
            end
          end

          commit(mode, native_logger, lograge_logger, formatter, staged, meta)
        rescue StandardError => error
          rollback_staged(staged)
          failure = error.is_a?(PublishFailed) ? error : PublishFailed.new(
            "publish failed at #{error.class}: #{error.message}",
            failed_step: staged.last&.fetch(:name), cause: error
          )
          @logger&.warn("[LogRuntime] publish aborted, keeping generation #{@current.generation}: #{failure.message}")
          raise failure
        end
      end
    end

    # Restore the native Rails configuration captured at boot.
    def revert(steps:)
      @mutex.synchronize do
        context = staging_context
        staged = []
        begin
          steps.each do |step|
            before = context.listener_count
            staged << {
              name: step.name, teardown: step.call(context),
              listener_count: context.listener_count - before
            }
          end
          # Detach the active gating subscribers directly. We deliberately do
          # NOT run the silence step's teardown here: it re-attaches framework
          # subscribers, which would double up against the baseline restore
          # below. The baseline is the single authority for framework wiring.
          detach_gating_subscribers
          @native_baseline.restore!
          @live = staged
          @generation += 1
          @current = @native_baseline.with_generation(@generation)
          @current
        rescue StandardError => error
          rollback_staged(staged)
          raise PublishFailed.new(
            "revert failed at #{error.class}: #{error.message}",
            failed_step: staged.last&.fetch(:name), cause: error
          )
        end
      end
    end

    # Number of live notification listeners attached by the active config.
    # Used to prove repeated publishes do not stack callbacks.
    def listener_count
      @mutex.synchronize { @live.sum { |entry| entry[:listener_count] || 0 } }
    end

    # Read the active snapshot. Cheap and lock-free on the hot path; the
    # reference is swapped atomically under the mutex.
    def snapshot
      @current
    end

    # Unconditionally return to native, tearing down any active listeners and
    # restoring framework subscribers. Does not run staged steps, so it is safe
    # to call from any current mode (including native) to establish a baseline.
    def force_native!(baseline)
      @mutex.synchronize do
        teardown_live
        baseline.restore!
        @generation += 1
        @current = baseline.with_generation(@generation)
        @current
      end
    end

    private

    def staging_context
      Context.new
    end

    def commit(mode, native_logger, lograge_logger, formatter, staged, meta)
      @generation += 1
      snapshot = Snapshot.new(
        generation: @generation, mode: mode,
        native_logger: native_logger, lograge_logger: lograge_logger,
        formatter: formatter, meta: meta
      )
      teardown_live
      @live = staged
      @current = snapshot
      @logger&.info("[LogRuntime] published generation #{snapshot.generation} mode=#{snapshot.mode}")
      snapshot
    end

    def teardown_live
      @live.reverse_each do |entry|
        entry[:teardown]&.call
      rescue StandardError => error
        @logger&.error("[LogRuntime] teardown error: #{error.message}")
      end
      @live = []
    end

    # Detach only the gating Lograge subscribers from the active config. The
    # framework subscribers are restored separately and exclusively by the
    # native baseline, so the two never double-register.
    def detach_gating_subscribers
      @live.each do |entry|
        entry[:teardown]&.call if entry[:name] == GATING_STEP
      rescue StandardError => error
        @logger&.error("[LogRuntime] gating detach error: #{error.message}")
      end
    end

    def rollback_staged(staged)
      staged.reverse_each do |entry|
        entry[:teardown]&.call
      rescue StandardError => error
        @logger&.error("[LogRuntime] staged rollback error: #{error.message}")
      end
    end

    # Scratch object handed to registration steps while a publish is in flight.
    class Context
      attr_accessor :subscriber, :patterns

      def initialize
        @patterns = {}
      end

      def record_listener(pattern, listener)
        @patterns[pattern] = listener
      end

      def listener_count
        @patterns.size
      end
    end
  end
end
