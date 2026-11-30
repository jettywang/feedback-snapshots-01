# frozen_string_literal: true

require_relative 'clock'
require_relative 'event_source'
require_relative 'batch'
require_relative 'ledger'
require_relative 'coverage'
require_relative 'store'
require_relative 'adapters/base'
require_relative 'adapters/native'
require_relative 'adapters/polling'
require_relative 'scenario'

module DriverSwitch
  # Orchestrates one native->polling switchover drill and is the only object
  # allowed to move the security posture state. Every move is written to the
  # append-only ledger before in-memory state changes, so the on-call reader
  # can reconstruct the full trajectory from disk alone.
  #
  # State machine (mirrors the host-security change workflow):
  #   :native_listening -> :switch_pending -> :polling_degraded
  #                     -> :polling_healthy -> :native_restored
  # A failed rebuild never rolls back to "healthy"; it parks in
  # :polling_degraded with open gaps until backfill closes them.
  class Controller
    STATES = %i[
      native_listening
      switch_pending
      polling_degraded
      polling_healthy
      native_restored
    ].freeze

    TRANSITIONS = {
      native_listening: %i[switch_pending],
      switch_pending: %i[polling_degraded polling_healthy],
      polling_degraded: %i[polling_healthy native_restored],
      polling_healthy: %i[native_restored polling_degraded]
    }.freeze

    class IllegalTransition < StandardError; end
    class NotReady < StandardError; end

    attr_reader :state, :ledger, :coverage, :clock, :native, :polling, :source

    def initialize(ledger_path:, source: nil, clock: nil)
      @clock = clock || Clock.new
      @source = source || Scenario.build
      @ledger = Ledger.new(ledger_path)
      @coverage = Coverage.new
      @state = :native_listening
      @native = Adapters::Native.new(name: 'native', source: @source, clock: @clock)
      @polling = Adapters::Polling.new(name: 'polling', source: @source, clock: @clock)
    end

    # --- phase 1: prove healthy native listening -------------------------
    def native_observe(dir)
      enforce_state!(:native_listening)
      # Advance to the last healthy moment so the native batch contains the
      # pre-switch events the later polling rebuild must be proven to cover.
      healthy_at = Scenario.switch_at - 1
      @clock.advance(healthy_at - @clock.now) if @clock.now < healthy_at
      batch = @native.poll(dir)
      record_batch(batch)
    end

    # --- phase 2: host security setting flips to polling -----------------
    def switch_to_polling(at: Scenario.switch_at)
      enforce_state!(:native_listening)
      transition!(:switch_pending, reason: 'host security policy: force_polling=true')
      @clock.advance(at - @clock.now) unless @clock.now >= at
      @source.directories.each { |dir| @coverage.record_switch(dir, at: at) }
      @native.stop
      ledger.append(
        at: @clock.now, kind: 'driver_stopped',
        driver: @native.driver, reason: 'native listener detached, blind window opens'
      )
    end

    # --- phase 3: polling rebuild, one directory at a time ---------------
    def polling_sweep(dir)
      enforce_states!(:switch_pending, :polling_degraded, :polling_healthy)
      batch = @polling.sweep(dir)
      record_batch(batch)
      if batch.degraded
        mark_degraded(batch)
      else
        ledger.append(
          at: @clock.now, kind: 'gap_check',
          dir: dir, open_gaps: @polling.open_gaps.keys,
          covered: @coverage.covered?(dir),
          blind_window_closed: @coverage.blind_window_closed?(dir)
        )
      end
      evaluate_posture
      batch
    end

    # --- phase 4: clear the faulted directory and backfill ---------------
    def clear_fault(dir)
      @source.clear_fault(dir)
      ledger.append(at: @clock.now, kind: 'fault_cleared', dir: dir)
    end

    def backfill(dir)
      enforce_states!(:polling_degraded, :polling_healthy)
      batch = @polling.sweep(dir)
      record_batch(batch)
      if batch.complete?
        closed = @polling.close_gap(dir, at: @clock.now)
        if closed && closed.closed_at == @clock.now
          @coverage.close_gap(dir, closed_at: @clock.now)
          ledger.append(
            at: @clock.now, kind: 'gap_closed',
            dir: dir, opened_at: closed.opened_at, closed_at: @clock.now,
            watermark_reached: batch.watermark
          )
        end
      else
        ledger.append(at: @clock.now, kind: 'gap_retained', dir: dir,
                      reason: batch.reason)
      end
      evaluate_posture
      batch
    end

    # --- phase 5: readiness decision -------------------------------------
    # Monitoring may be depended upon again only when ALL gates pass for
    # EVERY watched directory. This is the explicit "when can I trust it".
    def readiness
      @source.directories.each_with_object({}) do |dir, result|
        result[dir] = {
          driver_identity: current_driver_identity(dir),
          scan_integrity: scan_integrity(dir),
          old_batches_covered: @coverage.covered?(dir),
          blind_window_closed: @coverage.blind_window_closed?(dir),
          open_gap: @polling.open_gaps.key?(dir)
        }
      end
    end

    def ready?
      readiness.values.all? do |gates|
        gates[:driver_identity] == 'polling:stub-rescan/v1' &&
          gates[:scan_integrity] == :complete &&
          gates[:old_batches_covered] &&
          gates[:blind_window_closed] &&
          !gates[:open_gap]
      end
    end

    def restore_native
      unless ready?
        raise NotReady,
              "cannot restore dependency: failing gates #{failing_gates.inspect}"
      end

      transition!(:native_restored, reason: 'all readiness gates passed')
      ledger.append(at: @clock.now, kind: 'monitoring_dependency_restored',
                    verdict: 'safe_to_depend')
    end

    def status
      {
        state: @state,
        time: @clock.now,
        ready: ready?,
        readiness: readiness,
        open_gaps: @polling.open_gaps.keys,
        coverage: @source.directories.map { |dir| @coverage.summary(dir) }
      }
    end

    # Derived checkpoint written after every mutating verb. The ledger stays
    # the authoritative evidence; this only lets the next CLI process resume.
    def snapshot
      {
        state: @state.to_s,
        time: @clock.now,
        native: { stopped: @native.stopped?, cursors: dump_cursors(@native) },
        polling: {
          cursors: dump_cursors(@polling),
          gaps: @polling.gaps.transform_values { |gap| gap.to_h }
        },
        faults: @source.faults,
        coverage: coverage_snapshot
      }
    end

    def restore_snapshot(snapshot)
      return self if snapshot.empty?

      @state = snapshot.fetch(:state).to_sym
      @clock = Clock.new(start: snapshot.fetch(:time, 0))
      rebuild_adapters(snapshot)
      restore_coverage(snapshot[:coverage])
      replay_ledger_batches
      self
    end

    private

    def record_batch(batch)
      @coverage.record_batch(batch)
      ledger.append(at: @clock.now, kind: 'batch', **batch.to_h)
    end

    def mark_degraded(batch)
      transition!(:polling_degraded, reason: "rebuild gap on #{batch.dir}")
      gap = @polling.gaps[batch.dir]
      @coverage.record_gap(batch.dir, opened_at: gap&.opened_at || @clock.now)
      ledger.append(
        at: @clock.now, kind: 'gap_opened',
        dir: batch.dir, error: gap&.last_error,
        watermark_before: gap&.watermark_before,
        note: 'gap marker retained; other readable directories keep being checked'
      )
    end

    def evaluate_posture
      return unless %i[switch_pending polling_degraded polling_healthy].include?(@state)
      return if @polling.open_gaps.any?

      transition!(:polling_healthy, reason: 'no open gaps; evaluating coverage gates')
    end

    def current_driver_identity(dir)
      latest = @ledger.all('batch').reverse.find { |entry| entry[:data][:dir] == dir }
      latest ? latest[:data][:driver] : 'none'
    end

    def scan_integrity(dir)
      latest = @ledger.all('batch').reverse.find { |entry| entry[:data][:dir] == dir }
      return :unknown unless latest

      latest[:data][:complete] ? :complete : :degraded
    end

    def failing_gates
      readiness.reject { |_, gates| gates.values.all? }.keys
    end

    def transition!(new_state, reason:)
      unless @state == new_state || TRANSITIONS.fetch(@state, []).include?(new_state)
        raise IllegalTransition, "cannot move #{@state} -> #{new_state}"
      end
      return if @state == new_state

      previous = @state
      @state = new_state
      ledger.append(at: @clock.now, kind: 'state_transition',
                    from: previous.to_s, to: new_state.to_s, reason: reason)
    end

    def enforce_state!(allowed)
      enforce_states!(allowed)
    end

    def enforce_states!(*allowed)
      allowed = allowed.flatten
      raise IllegalTransition, "state #{@state} does not allow this action" unless allowed.include?(@state)
    end

    def dump_cursors(adapter)
      adapter.cursors
    end

    def coverage_snapshot
      @coverage.snapshot
    end

    def restore_coverage(snapshot)
      @coverage.restore(snapshot || {})
    end

    def replay_ledger_batches
      @ledger.all('batch').each { |entry| @coverage.replay_batch(entry) }
    end

    def rebuild_adapters(snapshot)
      @native = Adapters::Native.new(name: 'native', source: @source, clock: @clock)
      @polling = Adapters::Polling.new(name: 'polling', source: @source, clock: @clock)
      native_snap = snapshot[:native] || {}
      polling_snap = snapshot[:polling] || {}
      @native.restore_cursors(native_snap[:cursors] || {})
      @native.restore_stopped(native_snap[:stopped] || false)
      @polling.restore_cursors(polling_snap[:cursors] || {})
      @polling.restore_gaps(polling_snap[:gaps] || {})
      @source.reset_faults
      (snapshot[:faults] || {}).each do |dir, window|
        @source.inject_fault(dir, from: window[:from], to: window[:to])
      end
    end
  end
end
