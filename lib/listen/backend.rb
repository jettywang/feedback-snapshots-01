# frozen_string_literal: true

require 'listen/adapter'
require 'listen/adapter/base'
require 'listen/adapter/config'

require 'forwardable'

# This class just aggregates configuration object to avoid Listener specs
# from exploding with huge test setup blocks
module Listen
  class Backend
    extend Forwardable

    def initialize(directories, queue, silencer, config)
      adapter_select_opts = config.adapter_select_options

      adapter_class = Adapter.select(adapter_select_opts)

      # Use default from adapter if possible
      @min_delay_between_events = config.min_delay_between_events
      @min_delay_between_events ||= adapter_class::DEFAULTS[:wait_for_delay]
      @min_delay_between_events ||= 0.1

      adapter_opts = config.adapter_instance_options(adapter_class)

      generation = config.respond_to?(:generation) ? config.generation : 0
      aconfig = Adapter::Config.new(directories, queue, silencer, adapter_opts)
      aconfig.generation = generation if generation != 0
      @adapter_class = adapter_class
      @adapter_opts = adapter_opts
      @adapter = adapter_class.new(aconfig)
      @queue = queue
      @silencer = silencer
      @adapter_config = aconfig
    end

    def start(options = nil)
      options ? @adapter.start(options) : @adapter.start
    end

    def stop(options = nil)
      options ? @adapter.stop(options) : @adapter.stop
    end

    # Stops ingestion without closing the shared event queue. Used while
    # switching roots so already delivered events stay drainable.
    def detach
      @adapter.stop(keep_queue: true)
    end

    # Replaces the watched root while keeping the same queue and callbacks.
    # Returns the resolved directories so callers can seed snapshots by the
    # same keys the adapter will use.
    def switch_to(directories, generation: 0)
      aconfig = Adapter::Config.new(directories, @queue, @silencer, @adapter_opts)
      aconfig.generation = generation if generation != 0
      @adapter_config = aconfig
      @adapter = @adapter_class.new(aconfig)
      aconfig.directories
    end

    attr_reader :min_delay_between_events

    def directories
      @adapter_config.directories
    end

    private

    attr_reader :adapter
  end
end
