# frozen_string_literal: true

module DriverSwitch
  # Decides, per directory, whether evidence produced after the switch has
  # covered evidence that existed before it.
  #
  # Coverage rule (watermark based):
  #   A new batch covers an old batch when new.watermark >= old.watermark AND
  #   the new batch is itself complete. Degraded/failed scans never cover
  #   anything, even if their watermark looks high, because their file counts
  #   did not reconcile against the planned inventory.
  #
  # The blind window of a native->polling switch is [native_stop_time,
  # first_complete_poll_watermark]. Events inside it are only trusted once a
  # complete sweep reaches them.
  class Coverage
    def initialize
      # dir (always a String) => { native:, polling:, switch_at:, gaps: }
      @state = Hash.new do |hash, key|
        hash[key.to_s] = { native: [], polling: [], switch_at: nil, gaps: [] }
      end
    end

    # Single entry point so symbol and string directory keys never diverge,
    # including keys that arrive via a JSON round-trip.
    def entry_for(dir)
      @state[dir.to_s]
    end

    def record_switch(dir, at:)
      entry_for(dir)[:switch_at] = at
    end

    def record_gap(dir, opened_at:, closed_at: nil)
      entry_for(dir)[:gaps] << { opened_at: opened_at, closed_at: closed_at }
    end

    def close_gap(dir, closed_at:)
      open_gap = entry_for(dir)[:gaps].reverse.find { |gap| gap[:closed_at].nil? }
      open_gap[:closed_at] = closed_at if open_gap
    end

    def open_gap?(dir)
      entry_for(dir)[:gaps].any? { |gap| gap[:closed_at].nil? }
    end

    # Only markers survive in the checkpoint. Batches themselves are evidence
    # and live in the ledger; the coverage markers (switch time, gap windows)
    # are reconstructed here so gate decisions resume exactly.
    def snapshot
      @state.transform_values do |info|
        { switch_at: info[:switch_at], gaps: info[:gaps] }
      end
    end

    def restore(snapshot)
      (snapshot || {}).each do |dir, info|
        info = symbolize(info)
        entry = entry_for(dir)
        entry[:switch_at] = info[:switch_at]
        entry[:gaps] = (info[:gaps] || []).map { |gap| symbolize(gap) }
      end
      self
    end

    # Replay ledger batch rows back into coverage. Batches are evidence owned
    # by the ledger, not duplicated in the checkpoint; this rebuilds the
    # watermark comparisons a fresh CLI process needs for its gate decision.
    def replay_batch(row)
      batch = ReplayedBatch.new(row)
      record_batch(batch)
    end

    def record_batch(batch)
      bucket = batch.driver.start_with?('native') ? :native : :polling
      entry_for(batch.dir)[bucket] << batch
    end

    def dirs
      @state.keys
    end

    def last_native(dir)
      entry_for(dir)[:native].last
    end

    def complete_polling_batches(dir)
      entry_for(dir)[:polling].select(&:complete?)
    end

    # Has every pre-switch native batch been covered by a complete poll batch?
    # An open gap vetoes coverage: even if an earlier complete batch reached
    # the old watermark, the fault means events after it are not yet trusted.
    def covered?(dir)
      info = entry_for(dir)
      return false if open_gap?(dir)
      return false if info[:native].empty?
      return false if (coverers = complete_polling_batches(dir)).empty?

      latest_cover = coverers.map(&:watermark).max
      info[:native].all? { |batch| latest_cover >= batch.watermark }
    end

    # Has a complete poll sweep covered the whole blind window? The window
    # runs from the switch moment; when a scan fault opened a gap it extends
    # until that gap is closed by a complete backfill sweep.
    def blind_window_closed?(dir)
      info = entry_for(dir)
      return false unless info[:switch_at]
      return false if open_gap?(dir)
      return false if (coverers = complete_polling_batches(dir)).empty?

      target = blind_window_target(dir)
      coverers.map(&:watermark).max >= target
    end

    # [window_open, watermark_reached_so_far]; readability aid for operators.
    def blind_window(dir)
      info = entry_for(dir)
      return nil unless info[:switch_at]

      coverers = complete_polling_batches(dir)
      reached = coverers.map(&:watermark).max || info[:switch_at]
      [blind_window_target(dir), reached]
    end

    def summary(dir)
      info = entry_for(dir)
      {
        dir: dir.to_s,
        native_batches: info[:native].size,
        polling_batches: info[:polling].size,
        complete_polling: complete_polling_batches(dir).size,
        switch_at: info[:switch_at],
        gaps: info[:gaps].size,
        open_gap: open_gap?(dir),
        old_batches_covered: covered?(dir),
        blind_window_closed: blind_window_closed?(dir),
        blind_window: blind_window(dir)
      }
    end

    private

    # A gap pushes the required watermark out to the moment the fault ended,
    # because events landing during the fault are only trusted after a
    # complete sweep that ran after recovery.
    def blind_window_target(dir)
      info = entry_for(dir)
      latest_gap = info[:gaps].reject { |gap| gap[:closed_at].nil? }.map { |gap| gap[:closed_at] }.max
      latest_gap || info[:switch_at]
    end

    def symbolize(hash)
      hash.each_with_object({}) { |(key, value), memo| memo[key.to_sym] = value }
    end
  end
end

# Minimal batch reconstructed from a ledger row. Only the fields coverage
# decisions rely on (dir, driver, watermark, completeness) are needed.
class ReplayedBatch
  attr_reader :dir, :driver, :watermark

  def initialize(row)
    data = row[:data] || row
    @dir = data[:dir].to_s
    @driver = data[:driver]
    @watermark = data[:watermark]
    @complete = data[:complete]
  end

  def complete?
    @complete
  end
end
