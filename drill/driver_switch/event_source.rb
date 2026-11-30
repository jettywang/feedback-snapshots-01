# frozen_string_literal: true

module DriverSwitch
  # A deterministic, in-memory stand-in for a watched host directory tree.
  #
  # Real "listen" gets change events either from an OS-native stream
  # (fsevent/inotify) or from a polling re-scan. The drill cannot rely on
  # either, so events are pre-loaded onto a timeline keyed by virtual time.
  #
  # Each event is a plain hash:
  #   { time: 12, dir: 'svc-a', type: :modified, rel: 'config.yml' }
  #
  # Two access patterns model the two drivers:
  #   * #native_stream (push): every event with time <= deadline is handed
  #     over, and the driver's own cursor decides what it actually saw.
  #   *#scan_at (pull): a polling sweep at time T returns every event whose
  #     mtime is <= T, plus a synthetic full-tree marker used to prove
  #     scan completeness against the planned inventory.
  class EventSource
    attr_reader :events, :faults

    def initialize(events, inventory)
      @events = events.sort_by { |event| event[:time] }
      # inventory: { 'dir' => number_of_files_expected_in_a_full_scan }
      @inventory = inventory
      # faults: { 'dir' => { from: time, to: time } } windows in which a
      # directory cannot be scanned (permission/IO failure). Reads of other
      # directories must keep working during the same window.
      @faults = {}
    end

    def inject_fault(dir, from:, to:)
      @faults[dir.to_s] = { from: from, to: to }
    end

    # Reset to the no-fault baseline. Used when rebuilding a controller from
    # a checkpoint, so restored faults do not stack on top of scenario faults.
    def reset_faults
      @faults = {}
    end

    def clear_fault(dir)
      @faults.delete(dir.to_s)
    end

    def faulted?(dir, time)
      window = @faults[dir.to_s]
      window && time >= window[:from] && time <= window[:to]
    end

    # Events whose mtime is at or before +deadline+. Used by both drivers;
    # the driver layer decides which of these were actually observable.
    def events_up_to(deadline)
      @events.take_while { |event| event[:time] <= deadline }
    end

    # Model of one polling sweep of +dir+ at virtual time +time+.
    # Returns [events, planned_file_count].
    # Raises ScanFault when this directory is inside an injected fault
    # window; other directories are unaffected by that fault.
    def scan_at(dir, time)
      raise ScanFault, "directory #{dir} unreadable at t=#{time}" if faulted?(dir, time)

      seen = events_up_to(time).select { |event| event[:dir] == dir }
      [seen, expected_files_at(dir, time)]
    end

    # Number of distinct paths that a complete scan of +dir+ at +time+ must
    # account for. Removed files still count: observing the removal is itself
    # required evidence. This grows over time instead of assuming knowledge
    # of the final tree, which matches how a real mid-window rescan works.
    def expected_files_at(dir, time)
      events_up_to(time)
        .select { |event| event[:dir] == dir }
        .map { |event| event[:rel] }
        .uniq
        .size
    end

    # Final planned size, kept for human-readable reporting only.
    def inventory_count(dir)
      @inventory.fetch(dir, 0)
    end

    def directories
      @inventory.keys
    end
  end

  class ScanFault < StandardError; end
end
