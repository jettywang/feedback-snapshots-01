# frozen_string_literal: true

module Listen
  module Event
    # A request to wait until every event queued before it has been processed.
    # It is placed directly on the event queue and consumed by the processor.
    class Flush
      def initialize(timeout)
        @timeout = timeout
        @mutex = Mutex.new
        @condition = ConditionVariable.new
        @done = false
      end

      def acknowledge
        @mutex.synchronize do
          @done = true
          @condition.broadcast
        end
      end

      def wait
        @mutex.synchronize do
          @condition.wait(@mutex, @timeout) unless @done
          @done
        end
      end
    end
  end
end
