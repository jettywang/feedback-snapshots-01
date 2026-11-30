# frozen_string_literal: true

module Listen
  module RunControl
    # A deterministic, manually advanced clock used instead of wall time.
    #
    # The real Listen::MonotonicTime reads Process::CLOCK_MONOTONIC, which
    # cannot be paused at a chosen checkpoint. Tests and the demo drive this
    # clock explicitly so the ordering "event received -> rule changed ->
    # callback published" is fully reproducible.
    class FakeClock
      def initialize(start = 0)
        @now = start
      end

      attr_reader :now

      def advance(seconds)
        raise ArgumentError, 'time can only move forward' if seconds.negative?

        @now += seconds
        self
      end

      # Test helper mirroring Listen::MonotonicTime.now so the same call site
      # works against either clock.
      def to_f
        @now
      end
    end
  end
end
