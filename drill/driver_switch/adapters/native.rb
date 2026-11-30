# frozen_string_literal: true
require_relative 'base'

module DriverSwitch
  module Adapters
    # Stub for an OS-native driver (Darwin fsevent / Linux inotify family).
    #
    # It consumes the pushed event stream from its own per-directory cursor.
    # While running it is complete by construction (the OS stream is the
    # source of truth). Once it is stopped, the cursor freezes: any event
    # that lands afterwards is invisible to it. That frozen cursor is the
    # blind window the polling rebuild must close.
    class Native < Base
      def native?
        true
      end

      def driver
        'native:stub-stream/v1'
      end

      # Drain events currently buffered for +dir+ (all events up to "now").
      # Returns nil when the native stream has been stopped, making the loss
      # of coverage explicit instead of silently returning an empty batch.
      def poll(dir)
        return nil if @stopped

        events = source.events_up_to(clock.now).select do |event|
          event[:dir] == dir && event[:time] > @cursors[dir]
        end
        @cursors[dir] = events.map { |event| event[:time] }.max || @cursors[dir]
        build_batch(
          dir: dir,
          events: events,
          planned: source.inventory_count(dir),
          complete: true,
          reason: 'native stream push drain'
        )
      end

      def stop
        @stopped = true
      end

      def restore_stopped(stopped)
        @stopped = stopped
      end

      def stopped?
        !!@stopped
      end

      def cursor(dir)
        @cursors[dir]
      end
    end
  end
end
