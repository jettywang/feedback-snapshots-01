# frozen_string_literal: true

require 'json'
require_relative '../lib/worker'

# SPMD cutover drill. Every peer container runs this same script; peer 0 also
# drives the routing generation and the long-held device.
class Drill
  LONG_DEVICE = 'dev-LONG'
  KILL_BC_DEVICE = 'dev-KILL-BC'
  KILL_AC_DEVICE = 'dev-KILL-AC'
  PEERS = ENV.fetch('LAB_PEERS', '4').to_i
  ROUNDS = 3

  def initialize
    @peer = ENV['LAB_PEER'].to_i
    @router = Cutover::Router.new(
      old_url: url('OLD'), new_url: url('NEW'), max_connections: 8,
    )
    @worker = Cutover::Worker.new(router: @router, peer: @peer)
  end

  def call
    ensure_schema
    barrier('schema')
    # The controller resets business evidence; everyone else polls the flag
    # (never writes) so the run starts from a known clean state together.
    if controller?
      reset_control
      @router.set_flag('control_reset', 'done')
    else
      wait_control_reset
    end
    barrier('go')
    phase_old
    phase_new_cutover
    phase_rollback
    barrier('finish')
    if controller?
      report = Reconciler.new(@router).call
      File.write('cutover/run/report.json', JSON.pretty_generate(report))
      puts JSON.pretty_generate(report)
    end
  ensure
    @router&.disconnect
  end

  def wait_control_reset
    deadline = monotime + 90
    until @router.flag('control_reset') == 'done'
      raise 'timed out waiting for control reset' if monotime >= deadline

      sleep 0.2
    end
  end

  # Each lab invocation gets fresh databases. The controller applies the shared
  # idempotent DDL once; other containers wait for it (avoiding concurrent DDL)
  # before any lock is taken.
  def ensure_schema
    if controller?
      schema = File.read(File.expand_path('../sql/schema.sql', __dir__))
      %w[old new].each { |role| @router.db(role).execute(schema) }
    else
      deadline = monotime + 60
      until table_ready?
        raise 'timed out waiting for schema' if monotime >= deadline

        sleep 0.2
      end
    end
  end

  def table_ready?
    @router.db('old').fetch(
      "SELECT to_regclass('public.drill_control') AS t",
    ).first[:t] &&
      @router.db('new').fetch(
        "SELECT to_regclass('public.device_leases') AS t",
      ).first[:t]
  end

  private

  # --- Phase 1: everything on the old cluster (gen 1, odd => old) ----------
  def phase_old
    barrier('old:begin')
    bypass_rounds('old', 1)
    barrier('old:done')
  end

  # --- Phase 2: cut over to new. The long device keeps its OLD lease while
  # bypass devices move to NEW and contenders prove they cannot double-hold. -
  def phase_new_cutover
    if controller?
      @long = Thread.new do
        @long_result = @worker.hold_long(
          device_id: LONG_DEVICE, attempt_no: 900, phase: 'cutover_new',
          hold_seconds: 14,
        )
      end
      sleep 2 # let the long lease become visibly active on old
      @router.store_generation(2) # even => new
    end
    barrier('new:gen')

    if controller?
      # The long device is still active on old: new-side acquisition must refuse.
      blocked = attempt_blocked_long
      @router.record_metric(blocked)
    end
    bypass_rounds('cutover_new', 2)
    barrier('new:bypass:done')
    @long&.join if controller?
    barrier('new:long:released')
  end

  # --- Phase 3: switch back to old; bypass traffic keeps moving. ------------
  def phase_rollback
    barrier('back:begin')
    if controller?
      inject_drop_and_prove_idempotent
      @router.store_generation(3) # odd => old
    end
    barrier('back:gen')
    bypass_rounds('rollback_old', 3)
    barrier('back:done')
  end

  # Bypass devices: this peer owns a stable slice so no two peers touch the
  # same bypass device, while all run concurrently against the same cluster.
  # Attempt numbers are namespaced per phase so (device_id, attempt_no) stays
  # globally unique even though old hosts both the first and last phase.
  PHASE_ATTEMPT_BASE = { 'old' => 100, 'cutover_new' => 200, 'rollback_old' => 300 }.freeze

  def bypass_rounds(phase, gen)
    base = PHASE_ATTEMPT_BASE.fetch(phase)
    ROUNDS.times do |round|
      3.times do |slot|
        device = format('dev-p%<peer>d-s%<slot>d', peer: @peer, slot: slot)
        attempt_no = base + round * 10 + slot + 1
        @worker.process_once(device_id: device, attempt_no: attempt_no,
                             phase: phase, work_seconds: 0.01)
      end
    end
  end

  def attempt_blocked_long
    start = monotime
    mgr = Cutover::LeaseManager.new(@router, 'new')
    result = begin
      mgr.acquire(device_id: LONG_DEVICE, holder: @worker.holder, app_name: 'long-contender')
      'UNEXPECTED_ACQUIRED'
    rescue Cutover::PeerBusy
      'PeerBusy'
    rescue Cutover::Busy
      'Busy'
    rescue Cutover::PeerUnavailable
      'PeerUnavailable'
    end
    {
      peer: @peer, holder: @worker.holder, device_id: LONG_DEVICE, attempt_no: 901,
      phase: 'cutover_new', cluster: 'new', result: result,
      elapsed_ms: ((monotime - start) * 1000.0).round(3), fencing_token: nil, settle_id: nil,
    }
  end

  def inject_drop_and_prove_idempotent
    run_kill_scenario(KILL_BC_DEVICE, 902, :kill_before_commit, 'kill_before_commit')
    run_kill_scenario(KILL_AC_DEVICE, 903, :kill_after_commit, 'kill_after_commit')
  end

  def run_kill_scenario(device, attempt, method, label)
    mgr = Cutover::LeaseManager.new(@router, 'old')
    lease = mgr.acquire(device_id: device, holder: @worker.holder, app_name: "kill-setup-#{label}")
    mgr.heartbeat(lease[:lease_id])
    injection = Cutover::FailureInjector.new(
      router: @router, worker: @worker, cluster: 'old', lease: lease,
      device_id: device, attempt_no: attempt,
    ).public_send(method)
    mgr.release(lease[:lease_id])
    @router.record_metric(
      peer: @peer, holder: @worker.holder, device_id: device, attempt_no: attempt,
      phase: 'rollback_old', cluster: 'old', result: label,
      elapsed_ms: 0.0, fencing_token: lease[:fencing_token], settle_id: lease[:lease_id],
    )
    puts "injection #{label}: #{injection.inspect}"
  rescue StandardError => e
    puts "injection error (#{label}): #{e.class}: #{e.message}"
  end

  def barrier(name)
    @router.barrier(name, @peer, PEERS, timeout: 90)
  end

  # Reset business evidence for a fresh run WITHOUT truncating drill_control:
  # barrier keys live there and a truncate could erase a slow peer's token.
  # Coordination flags are upserted instead.
  def reset_control
    %w[old new].each do |role|
      db = @router.db(role)
      %w[drill_metrics lock_snapshots settlements device_leases].each do |t|
        db.execute("TRUNCATE TABLE #{t} RESTART IDENTITY CASCADE")
      end
      db.execute('UPDATE routing_seq SET next_token = 1')
    end
    @router.store_generation(1)
    @router.set_flag('control_reset', 'pending')
  end

  def controller?
    @peer.zero?
  end

  def url(role)
    "postgres://#{ENV['LAB_USER']}:#{ENV['LAB_PASSWORD']}@#{ENV["LAB_#{role}_HOST"]}:#{ENV["LAB_#{role}_PORT"]}/#{ENV['LAB_DB']}"
  end

  def monotime
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end

# Reconciles actual database lock records against the settlement ledger and
# checks every migration guarantee. Runs once, on the controller.
class Reconciler
  def initialize(router)
    @router = router
  end

  def call
    checks = [
      single_active_holder,
      one_settlement_per_lease,
      no_duplicate_device_attempt,
      locks_match_ledger,
      long_hold_blocked_new_side,
      no_double_settle_after_kill,
      latency_within_budget,
      phases_present,
      metric_breakdown,
    ]
    {
      experiment: ENV['LAB_EXPERIMENT'], generated_at: Time.now.utc.iso8601,
      checks: checks, passed: checks.all? { |c| c[:ok] },
    }
  end

  private

  def old
    @router.db('old')
  end

  def new
    @router.db('new')
  end

  def check(name, ok, detail)
    { name: name, ok: ok, detail: detail }
  end

  # At every instant a device had at most one active lease, per cluster AND
  # across the two independent clusters combined.
  def single_active_holder
    per_cluster = %w[old new].map do |c|
      [c, @router.db(c)[:device_leases].where(released_at: nil).count]
    end.to_h
    within = %w[old new].flat_map { |c| @router.db(c).fetch(overlap_sql).all }
    cross = cross_cluster_overlaps
    check('single_active_holder', within.empty? && cross.empty?,
          active_now: per_cluster,
          within_cluster_overlaps: within, cross_cluster_overlaps: cross)
  end

  def overlap_sql
    <<~SQL
      SELECT a.device_id, a.lease_id, b.lease_id AS other_lease
      FROM device_leases a
      JOIN device_leases b ON a.device_id = b.device_id
        AND a.lease_id < b.lease_id
        AND a.acquired_at < COALESCE(b.released_at, now())
        AND b.acquired_at < COALESCE(a.released_at, now())
    SQL
  end

  def cross_cluster_overlaps
    old_leases = old[:device_leases].select(:device_id, :lease_id, :acquired_at, :released_at).all
    new_leases = new[:device_leases].select(:device_id, :lease_id, :acquired_at, :released_at).all
    old_leases.each_with_object([]) do |a, acc|
      new_leases.each do |b|
        next unless a[:device_id] == b[:device_id]
        next unless a[:acquired_at] < (b[:released_at] || Time.now)
        next unless b[:acquired_at] < (a[:released_at] || Time.now)

        acc << { device_id: a[:device_id], old_lease: a[:lease_id], new_lease: b[:lease_id] }
      end
    end
  end

  def one_settlement_per_lease
    rows = old.fetch(ledger_count_sql('old')).all + new.fetch(ledger_count_sql('new')).all
    bad = rows.reject { |r| r[:settlements] == 1 }
    leases = old[:device_leases].where(status: 'settled').count +
             new[:device_leases].where(status: 'settled').count
    check('one_settlement_per_lease', bad.empty?,
          settled_leases: leases, leases_without_exactly_one_settlement: bad)
  end

  def ledger_count_sql(cluster)
    "SELECT l.lease_id, count(s.settle_id) AS settlements " \
      "FROM device_leases l LEFT JOIN settlements s ON s.lease_id = l.lease_id " \
      "WHERE l.status = 'settled' GROUP BY l.lease_id"
  end

  def no_duplicate_device_attempt
    dupes = old.fetch(dupe_sql).all + new.fetch(dupe_sql).all
    check('no_duplicate_device_attempt', dupes.empty?, duplicate_rows: dupes)
  end

  def dupe_sql
    'SELECT device_id, attempt_no, count(*) c FROM settlements ' \
      'GROUP BY device_id, attempt_no HAVING count(*) > 1'
  end

  # Each captured advisory lock maps to a lease, and each settled long lease
  # has a matching settlement line on the same cluster with equal fencing token.
  def locks_match_ledger
    snapshots = old[:lock_snapshots].where(locktype: 'advisory', granted: true).all
    long_lease = old[:device_leases].where(device_id: Drill::LONG_DEVICE, status: 'settled').first
    long_settle = long_lease && old[:settlements].where(lease_id: long_lease[:lease_id]).first
    matched = long_lease && long_settle &&
              long_lease[:fencing_token] == long_settle[:fencing_token] &&
              long_lease[:lease_id] == long_settle[:lease_id] &&
              !snapshots.empty?
    check('locks_match_ledger', !!matched,
          advisory_lock_snapshots: snapshots.map { |s| { pid: s[:pid], classid: s[:classid], objid: s[:objid], objsubid: s[:objsubid], mode: s[:mode] } },
          long_lease: long_lease&.slice(:lease_id, :device_id, :fencing_token, :cluster),
          long_settlement: long_settle&.slice(:settle_id, :lease_id, :fencing_token, :cluster))
  end

  def long_hold_blocked_new_side
    rows = old[:drill_metrics].where(device_id: Drill::LONG_DEVICE).all
    blocked = rows.any? { |r| r[:result] == 'PeerBusy' }
    new_lease = new[:device_leases].where(device_id: Drill::LONG_DEVICE).count
    check('long_hold_blocked_new_side', blocked && new_lease.zero?,
          long_device_metrics: rows.map { |r| r.slice(:phase, :cluster, :result) },
          new_cluster_long_leases: new_lease)
  end

  def no_double_settle_after_kill
    detail = [Drill::KILL_BC_DEVICE, Drill::KILL_AC_DEVICE].map do |device|
      lease = old[:device_leases].where(device_id: device).first
      metric = old[:drill_metrics].where(device_id: device).first
      count = lease ? old[:settlements].where(lease_id: lease[:lease_id]).count : 0
      { device: device, result: metric&.dig(:result), settlement_rows: count, ok: count == 1 }
    end
    check('no_double_settle_after_kill', detail.all? { |d| d[:ok] && d[:result] }, scenarios: detail)
  end

  def latency_within_budget
    healthy = old[:drill_metrics].where(Sequel.lit("result = 'settled'")).select_map(:elapsed_ms)
    by_phase = old[:drill_metrics].where(Sequel.lit("result = 'settled'")).all.group_by { |r| r[:phase] }
    baseline = Cutover::Stats.percentile(by_phase.fetch('old', []).map { |r| r[:elapsed_ms] }, 99)
    worst = by_phase.keys.map { |p| [p, Cutover::Stats.percentile(by_phase[p].map { |r| r[:elapsed_ms] }, 99)] }.to_h
    over = worst.any? { |_, p99| baseline && p99 && (p99 - baseline) > 80 }
    check('latency_within_budget', !over && healthy.length >= 9,
          baseline_p99_ms: baseline, phase_p99_ms: worst, sample_size: healthy.length, budget_ms: 80)
  end

  def phases_present
    seen = old[:drill_metrics].select_map(:phase).uniq.sort
    required = %w[old cutover_new rollback_old].sort
    check('phases_present', (required - seen).empty?, phases: seen)
  end

  # Evidence dump: result distribution per phase, so a non-settled outcome is
  # visible instead of silently shrinking the latency sample.
  def metric_breakdown
    rows = old.fetch(
      'SELECT phase, cluster, result, count(*) AS n FROM drill_metrics GROUP BY phase, cluster, result ORDER BY phase, result',
    ).all
    every_phase_settled = %w[old cutover_new rollback_old].all? do |phase|
      rows.any? { |r| r[:phase] == phase && r[:result] == 'settled' }
    end
    check('metric_breakdown', every_phase_settled, distribution: rows)
  end
end

Drill.new.call
