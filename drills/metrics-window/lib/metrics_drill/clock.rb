# frozen_string_literal: true

module MetricsDrill
  # Deterministic clock for the window drill.
  #
  # `now` is the wall clock handed to the real `ExecutionTracker#flush(time)`
  # and to `Sidekiq::Metrics::Query.new(now:)`, so minute-bucket attribution
  # is fully scripted. `mono_ms` stands in for `Sidekiq::Component#mono_ms`
  # (CLOCK_MONOTONIC) which the real tracker calls twice per job to measure
  # duration; the harness binds the tracker instance's `mono_ms` to this
  # clock so execution times are exact and repeatable without sleeping.
  class ControlledClock
    def initialize(time:, mono_ms: 10_000)
      @now = time.utc
      @mono_ms = mono_ms
    end

    attr_reader :now

    def mono_ms
      @mono_ms
    end

    def set_now!(time)
      @now = time.utc
      self
    end

    def advance_wall!(seconds: 0, minutes: 0)
      @now += seconds + 60 * minutes
      self
    end

    # Advance the fake monotonic clock by an observed job duration.
    def advance_mono!(milliseconds)
      @mono_ms += milliseconds
      self
    end

    def iso8601
      @now.utc.iso8601
    end
  end
end
