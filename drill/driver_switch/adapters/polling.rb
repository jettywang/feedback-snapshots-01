# frozen_string_literal: true
require_relative 'base'

module DriverSwitch
  module Adapters
    # Stub polling driver: each #sweep is a full directory re-scan, mirroring
    # Listen::Adapter::Polling which invalidates a directory recursively on
    # every latency tick.
    #
    # A failed scan never kills the driver. It returns a degraded batch plus
    # an open Gap for that one directory, while sweeps of every other
    # directory keep returning complete batches.
    class Polling < Base
      Gap = Struct.new(:dir, :opened_at, :last_error, :watermark_before,
                       :closed_at, keyword_init: true)

      def polling?
        true
      end

      def driver
        'polling:stub-rescan/v1'
      end

      def initialize(name:, source:, clock:)
        super
        @gaps = {}
      end

      # One full sweep of a single directory.
      def sweep(dir)
        events, expected = source.scan_at(dir, clock.now)
        new_watermark = events.map { |event| event[:time] }.max || @cursors[dir]
        @cursors[dir] = new_watermark
        observed = events.map { |event| event[:rel] }.uniq.size
        build_batch(
          dir: dir,
          events: events,
          planned: expected,
          # A scan is complete only when the re-scan reconciled against every
          # path that should exist at this moment. This is the scan-integrity
          # gate; a faulted scan returns a degraded batch instead.
          complete: observed >= expected,
          reason: 'polling full rescan'
        )
      rescue ScanFault => error
        open_gap(dir, error)
      end

      def gaps
        @gaps.dup
      end

      def open_gaps
        @gaps.select { |_, gap| gap.closed_at.nil? }
      end

      def close_gap(dir, at:)
        gap = @gaps[dir]
        return nil unless gap
        return gap if gap.closed_at # closing is idempotent; marker retained

        gap.closed_at = at
        gap
      end

      def cursor(dir)
        @cursors[dir]
      end

      def restore_gaps(gap_hashes)
        @gaps = gap_hashes.each_with_object({}) do |(dir, values), hash|
          hash[dir.to_s] = Gap.new(
            dir: dir.to_s,
            opened_at: values[:opened_at],
            watermark_before: values[:watermark_before],
            last_error: values[:last_error],
            closed_at: values[:closed_at]
          )
        end
      end

      private

      def open_gap(dir, error)
        @gaps[dir] ||= Gap.new(
          dir: dir,
          opened_at: clock.now,
          watermark_before: @cursors[dir],
          last_error: error.message,
          closed_at: nil
        )
        gap = @gaps[dir]
        gap.last_error = error.message
        build_batch(
          dir: dir,
          events: [],
          planned: source.inventory_count(dir),
          complete: false,
          degraded: true,
          reason: "scan failed, gap held: #{error.message}"
        )
      end
    end
  end
end
