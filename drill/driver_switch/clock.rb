# frozen_string_literal: true

module DriverSwitch
  # Virtual, monotonic clock. Everything in the drill is driven by explicit
  # ticks so that a run is fully deterministic and replayable, unlike real
  # wall-clock time where the native->polling blind window cannot be measured.
  class Clock
    attr_reader :now

    def initialize(start: 0)
      @now = start
    end

    def advance(seconds)
      raise ArgumentError, 'time cannot move backwards' if seconds.negative?
      @now += seconds
    end
  end
end
