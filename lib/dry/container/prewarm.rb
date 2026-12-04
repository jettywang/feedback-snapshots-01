# frozen_string_literal: true

require "dry/container/error"
require "dry/container/registry"
require "dry/container/resolver"
require "dry/container/mixin"

module Dry
  class Container
    # Base class for errors raised by release prewarming.
    #
    # @api public
    class PrewarmError < Error; end

    # Coordinates a safe replacement of objects inside a {Dry::Container}.
    #
    # A release candidate is registered in a disposable shadow stage that is a
    # shallow copy of the currently approved container. Only the keys listed in
    # `required` are explicitly resolved (warmed); their transitive dependencies
    # are constructed through the same stage, so the real dependency graph is
    # exercised before anything becomes visible to the live container.
    #
    # If any required object fails to construct or resolve, the attempt is
    # aborted and the stage is discarded: the live container keeps serving the
    # previously approved objects and no staged instance can reach later
    # requests. When every required key warms successfully, the stage hash is
    # published with a single atomic reference swap, switching the whole
    # prepared graph over at once.
    #
    # Every attempt returns a {Result} that saves both outcomes -- the
    # registrations made in the stage and the resolved objects -- together with
    # an ordered {Trace} of the real construction and resolution calls.
    #
    # @example
    #   prewarm = Dry::Container::Prewarm.new(container, required: %i[crypto policy client])
    #   result = prewarm.run do |stage|
    #     stage.register(:crypto, memoize: true) { Crypto.new }
    #     stage.register(:policy, memoize: true) { Policy.new }
    #     stage.register(:client, memoize: true) do
    #       SecurityClient.new(crypto: stage.resolve(:crypto), policy: stage.resolve(:policy))
    #     end
    #   end
    #   result.success? # => true, and `container.resolve(:client)` is the new client
    #
    # @api public
    class Prewarm
      # Raised by {Prewarm#run!} when an attempt is aborted.
      #
      # @api public
      class Failed < PrewarmError
        # @return [Prewarm::Result] the aborted attempt
        attr_reader :result

        # @param result [Prewarm::Result]
        def initialize(result)
          @result = result
          super(
            "prewarm aborted while warming #{result.failed_key.inspect}: " \
            "#{result.error.class}: #{result.error.message}"
          )
        end
      end

      # A single ordered observation recorded during a prewarm attempt.
      #
      # @api public
      Event = Struct.new(:seq, :type, :key, :detail, keyword_init: true) do
        # @return [Hash] plain-data representation suitable for logging or JSON
        def to_h
          { seq: seq, type: type, key: key, detail: detail }
        end
      end

      # Ordered, thread-safe observation log of one prewarm attempt.
      #
      # @api public
      class Trace
        def initialize
          @mutex = Mutex.new
          @events = []
          @sequence = 0
        end

        # Record an event and return it.
        #
        # @param type [Symbol]
        # @param key [String, Symbol, nil]
        # @param detail [Object]
        # @return [Event]
        def record(type, key = nil, detail = nil)
          event = nil
          @mutex.synchronize do
            @sequence += 1
            event = Event.new(seq: @sequence, type: type.to_sym, key: key&.to_s, detail: detail)
            @events << event
          end
          event
        end

        # @return [Array<Event>] events in recording order
        def events
          @mutex.synchronize { @events.dup }
        end

        # Keys that emitted the given event type, in call order.
        #
        # @param type [Symbol]
        # @return [Array<String>]
        def keys_for(type)
          events.select { |event| event.type == type }.map(&:key)
        end

        # Keys whose factory finished constructing successfully, in real order.
        #
        # @return [Array<String>]
        def construct_done_keys
          keys_for(:construct_done)
        end

        # Keys whose factory raised while constructing, in real order.
        #
        # @return [Array<String>]
        def construct_failed_keys
          keys_for(:construct_failed)
        end
      end

      # A registration captured in the shadow stage.
      #
      # @api public
      Registration = Struct.new(:key, :item, :options, :sequence, keyword_init: true)

      # The saved outcome of one prewarm attempt.
      #
      # A result always retains the registration records ({#registrations})
      # and the resolution results ({#resolved}) for the attempt, even when the
      # attempt is aborted. An aborted result is never committed and its stage
      # is not reachable from the live container.
      #
      # @api public
      class Result
        # @return [Dry::Container, Class] the live container that owns the cutover
        attr_reader :container

        # @return [Array<String>] the formally required keys in warm order
        attr_reader :required_keys

        # @return [Trace] ordered lifecycle and construction events
        attr_reader :trace

        # @return [Hash<String, Registration>] saved registration outcome
        attr_reader :registrations

        # @return [Hash<String, Object>] saved resolution outcome for required keys
        attr_reader :resolutions

        # @return [Hash<String, Object>] alias for {#resolutions}
        alias resolved resolutions

        # @return [Exception, nil] the captured failure, if any
        attr_reader :error

        # @return [Symbol, nil] phase that failed (`:registration` or `:warm`)
        attr_reader :failed_phase

        # @return [String, nil] key being warmed when the failure occurred
        attr_reader :failed_key

        # @return [Dry::Container] the disposable shadow stage
        attr_accessor :stage

        # @return [Symbol] `:prepared`, `:committed`, or `:aborted`
        attr_reader :status

        # @param container [Dry::Container, Class]
        # @param required_keys [Array<String>]
        # @param trace [Trace]
        def initialize(container:, required_keys:, trace:)
          @container = container
          @required_keys = required_keys.dup.freeze
          @trace = trace
          @registrations = {}
          @resolutions = {}
          @error = nil
          @failed_phase = nil
          @failed_key = nil
          @stage = nil
          @status = :prepared
        end

        # @return [Boolean] whether every required key warmed without error
        def success?
          status != :aborted
        end

        # @return [Boolean] whether the attempt failed and was discarded
        def failure?
          status == :aborted
        end

        # @return [Boolean]
        def aborted?
          status == :aborted
        end

        # @return [Boolean] whether the stage has not been published yet
        def prepared?
          status == :prepared
        end

        # @return [Boolean] whether the stage was atomically published
        def committed?
          status == :committed
        end

        # Keys that were successfully resolved in this attempt, in warm order.
        #
        # These are the dependencies that actually took effect before the
        # attempt ended.
        #
        # @return [Array<String>]
        def effective_keys
          resolutions.keys
        end

        # Fetch a saved resolution by string or symbol key.
        #
        # @param key [String, Symbol]
        # @return [Object, nil]
        def [](key)
          resolutions[key.to_s]
        end

        # Mark the attempt as aborted with the captured failure.
        #
        # @param phase [Symbol]
        # @param key [String, nil]
        # @param error [Exception]
        # @return [void]
        def fail!(phase:, key:, error:)
          @status = :aborted
          @failed_phase = phase
          @failed_key = key&.to_s
          @error = error
        end

        # Atomically publish the warmed stage to the live container.
        #
        # The live container's underlying hash is replaced with the stage hash
        # in a single reference assignment, so concurrent readers either see
        # the last approved graph or the fully warmed release graph -- never a
        # mix of the two.
        #
        # @return [Result] self
        # @raise [PrewarmError] if the attempt was aborted
        def commit!
          raise PrewarmError, "cannot commit an aborted prewarm" if aborted?
          return self if committed?

          container.instance_variable_set(:@_container, stage._container)
          @status = :committed
          trace.record(:commit, nil, required_keys)
          self
        end

        # Plain-data snapshot of both saved outcomes and the call order.
        #
        # @return [Hash]
        def summary
          {
            status: status,
            required_keys: required_keys,
            effective_keys: effective_keys,
            registered_keys: registrations.keys,
            resolved_keys: resolutions.keys,
            construct_order: trace.construct_done_keys,
            failed_construct_keys: trace.construct_failed_keys,
            failed_phase: failed_phase,
            failed_key: failed_key,
            error: error ? { class: error.class.name, message: error.message } : nil,
            events: trace.events.map(&:to_h)
          }
        end
      end

      # @param container [Dry::Container, Class] the live approved container
      # @param required [Array<String, Symbol>] keys the release formally
      #   requires; only these keys are explicitly warmed
      #
      # @raise [ArgumentError] when no required keys are given
      def initialize(container, required:)
        required_keys = Array(required).map(&:to_s)
        raise ArgumentError, "Prewarm requires at least one required key" if required_keys.empty?

        @container = container
        @required_keys = required_keys.freeze
      end

      # @return [Dry::Container, Class]
      attr_reader :container

      # @return [Array<String>]
      attr_reader :required_keys

      # Convenience entry point: build a coordinator and run one attempt.
      #
      # @param container [Dry::Container, Class]
      # @param required [Array<String, Symbol>]
      # @yield [StageBuilder]
      # @return [Result]
      def self.call(container, required:, &registrations)
        new(container, required: required).run(&registrations)
      end

      # Run one complete attempt: stage candidates, warm the required keys and
      # atomically commit the stage when all of them succeed. Failures are
      # captured on the returned {Result} rather than raised, so callers can
      # keep serving the approved container and retry after fixing the cause.
      #
      # @yield [StageBuilder] register release candidates in the shadow stage
      # @return [Result]
      def run(&registrations)
        result = prepare(&registrations)
        result.commit! if result.success?
        result
      end

      # Like {#run}, but raises {Failed} when the attempt is aborted.
      #
      # @yield [StageBuilder]
      # @return [Result]
      # @raise [Failed]
      def run!(&registrations)
        result = run(&registrations)
        raise Failed, result if result.failure?

        result
      end

      # Stage candidates and warm the required keys without publishing.
      #
      # The returned successful {Result} stays `:prepared`; call
      # {Result#commit!} to perform the atomic cutover. This is the explicit
      # two-phase entry point for callers that want to inspect the warmed
      # result before switching.
      #
      # @yield [StageBuilder]
      # @return [Result]
      def prepare(&registrations)
        trace = Trace.new
        result = Result.new(container: container, required_keys: required_keys, trace: trace)

        stage = container.dup
        result.stage = stage

        builder = StageBuilder.new(stage, trace, result.registrations)

        begin
          registrations.call(builder)
        rescue StandardError => error
          trace.record(:abort, nil, "registration:#{error.class}: #{error.message}")
          result.fail!(phase: :registration, key: nil, error: error)
          return result
        end

        required_keys.each do |key|
          trace.record(:warm_start, key)

          begin
            value = stage.resolve(key)
          rescue StandardError => error
            trace.record(:warm_failed, key, "#{error.class}: #{error.message}")
            trace.record(:abort, key, error.class.name)
            result.fail!(phase: :warm, key: key, error: error)
            return result
          end

          result.resolutions[key] = value
          trace.record(:warm_ok, key)
        end

        trace.record(:warm_complete, nil, required_keys)
        result
      end

      # DSL yielded to the registration block.
      #
      # It registers candidates into the disposable shadow stage while allowing
      # a planned key to override the approved entry inherited from the live
      # container. Reads are delegated to the stage so candidate factories can
      # resolve the exact dependency graph that will serve after cutover.
      #
      # @api public
      class StageBuilder
        # @param stage [Dry::Container]
        # @param trace [Trace]
        # @param records [Hash<String, Registration>]
        def initialize(stage, trace, records)
          @stage = stage
          @trace = trace
          @records = records
        end

        # Register a release candidate in the shadow stage.
        #
        # Mirrors {Dry::Container::Mixin#register} option handling (including
        # `memoize: true`) but replaces any inherited entry for the same key in
        # the shadow only; the live container is never touched here.
        #
        # @param key [String, Symbol]
        # @param options [Hash]
        # @yield the factory that builds the object on resolution
        # @return [StageBuilder] self
        def register(key, options = Dry::Container::EMPTY_HASH, &factory)
          key_string = key.to_s
          options = {} unless options.is_a?(Hash)

          @trace.record(:register, key_string, memoize: options[:memoize] == true)

          @stage._container.delete(key_string)
          @stage.register(key, options, &wrap_factory(key_string, factory))

          item = @stage._container[key_string]
          @records[key_string] = Registration.new(
            key: key_string,
            item: item,
            options: item.options.dup,
            sequence: @records.size + 1
          )

          self
        end

        # Resolve a key from the shadow stage while building candidates.
        #
        # @param key [String, Symbol]
        # @yield [String] optional missing-key fallback
        # @return [Object]
        def resolve(key, &block)
          @stage.resolve(key, &block)
        end

        # @param key [String, Symbol]
        # @return [Object]
        def [](key)
          @stage[key]
        end

        # @param key [String, Symbol]
        # @return [Boolean]
        def key?(key)
          @stage.key?(key)
        end

        # @return [Array<String>]
        def keys
          @stage.keys
        end

        private

        def wrap_factory(key, factory)
          trace = @trace

          lambda do
            trace.record(:construct_start, key)
            begin
              value = factory.call
            rescue StandardError => error
              trace.record(:construct_failed, key, "#{error.class}: #{error.message}")
              raise
            end
            trace.record(:construct_done, key, value.class.name)
            value
          end
        end
      end
    end
  end
end
