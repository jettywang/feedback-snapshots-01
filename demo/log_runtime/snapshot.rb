# frozen_string_literal: true

module LogRuntime
  # An immutable description of how a single request should be logged.
  #
  # A snapshot is captured when a request enters the stack and is the only
  # logging authority consulted while that request is in flight. Swapping the
  # active configuration therefore never changes the logging of a request that
  # already started: each request follows exactly one snapshot from start to
  # finish and can never be processed by two different "lean" pipelines.
  #
  # +mode+ is one of:
  #   :native - the stock Rails pipeline (Rails::Rack::Logger "Started" line and
  #             the ActionController/ActionView log subscribers), no Lograge.
  #   :dual   - keep the native Rails lines *and* emit a Lograge line.
  #   :lean   - suppress the native Rails lines and emit only a Lograge line.
  class Snapshot
    MODES = %i[native dual lean].freeze

    attr_reader :generation, :mode, :native_logger, :lograge_logger, :formatter, :meta

    def initialize(generation:, mode:, native_logger:, lograge_logger:, formatter:, meta: nil)
      raise ArgumentError, "unknown mode #{mode.inspect}" unless MODES.include?(mode)

      @generation = generation
      @mode = mode
      @native_logger = native_logger
      @lograge_logger = lograge_logger
      @formatter = formatter
      @meta = meta
      freeze
    end

    def native?
      @mode == :native
    end

    def lograge?
      @mode != :native
    end

    def native_enabled?
      @mode == :native || @mode == :dual
    end

    def native_suppressed?
      @mode == :lean
    end

    def key
      [@generation, @mode]
    end
  end
end
