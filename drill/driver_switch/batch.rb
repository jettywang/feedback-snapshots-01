# frozen_string_literal: true

module DriverSwitch
  # Immutable evidence record produced by one driver pass over one directory.
  # These are the rows the on-call operator compares before trusting
  # monitoring again.
  class Batch
    attr_reader :dir, :driver, :at, :watermark, :observed_files,
                :planned_files, :complete, :degraded, :reason, :events

    def initialize(dir:, driver:, at:, watermark:, observed_files:,
                   planned_files:, complete:, reason:, degraded:, events:)
      @dir = dir
      @driver = driver
      @at = at
      @watermark = watermark
      @observed_files = observed_files
      @planned_files = planned_files
      @complete = complete
      @degraded = degraded
      @reason = reason
      @events = events
    end

    def complete?
      @complete
    end

    def degraded?
      @degraded
    end

    def to_h
      {
        dir: @dir,
        driver: @driver,
        at: @at,
        watermark: @watermark,
        observed_files: @observed_files,
        planned_files: @planned_files,
        complete: @complete,
        degraded: @degraded,
        reason: @reason,
        event_count: @events.size
      }
    end
  end
end
