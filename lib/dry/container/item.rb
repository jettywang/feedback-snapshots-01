# frozen_string_literal: true

module Dry
  class Container
    # Base class to abstract Memoizable and Callable implementations
    #
    # @api abstract
    #
    class Item
      # Lifecycle states observable without invoking the registered item.
      #
      # * `:pending` - a callable factory has not started construction yet
      # * `:building` - a factory invocation is currently in progress
      # * `:ready` - the item holds an available value (a registered object
      #   or a completed memoized construction)
      #
      # @api public
      STATUSES = %i[pending building ready].freeze

      # @return [Mixed] the item to be solved later
      attr_reader :item

      # @return [Hash] the options to memoize, call or no.
      attr_reader :options

      # @api abstract
      def initialize(item, options = {})
        @item = item
        @options = {
          call: item.is_a?(::Proc) && item.parameters.empty?
        }.merge(options)

        # Status is guarded by its own short-lived mutex so that observers can
        # read `:building` while a factory thread holds the (separate)
        # construction mutex in {Memoizable#call}.
        @status_mutex = ::Mutex.new
        @status = callable? ? :pending : :ready
      end

      # @api abstract
      def call
        raise NotImplementedError
      end

      # The current construction lifecycle state. This read never calls the
      # registered factory and never waits on a construction lock.
      #
      # @return [Symbol] one of {STATUSES}
      #
      # @api public
      def status
        @status_mutex.synchronize { @status }
      end

      # @return [Bool] whether the item currently holds a ready value
      #
      # @api public
      def ready?
        status == :ready
      end

      # @return [Bool] whether a factory invocation is in progress
      #
      # @api public
      def building?
        status == :building
      end

      # @return [Bool] whether a callable factory has not been constructed yet
      #
      # @api public
      def pending?
        status == :pending
      end

      # The state reported by the public registry manifest. Unlike {#status},
      # a non-memoized callable factory returns to `:pending` once its
      # invocation finishes because the container does not cache its result.
      #
      # @return [Symbol] `:ready`, `:preparing` or `:pending`
      #
      # @api public
      def manifest_state
        case status
        when :building
          :preparing
        when :ready
          :ready
        else
          :pending
        end
      end

      # @private
      def value?
        !callable?
      end

      # @private
      def callable?
        options[:call]
      end

      # Build a new item with transformation applied
      #
      # @private
      def map(func)
        if callable?
          self.class.new(-> { func.(item.call) }, options)
        else
          self.class.new(func.(item), options)
        end
      end

      # @private
      def mark_building!
        transition_status!(:building)
      end

      # @private
      def mark_ready!
        transition_status!(:ready)
      end

      # @private
      def mark_pending!
        transition_status!(:pending)
      end

      private

      def transition_status!(new_status)
        @status_mutex.synchronize { @status = new_status }
      end
    end
  end
end
