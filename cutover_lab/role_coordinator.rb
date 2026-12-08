# frozen_string_literal: true
# Peer 0: cutover coordinator and independent verdict.
#
# Drives the exact race from the task:
#   * the new CutoverSubscription runs independent OLD+NEW listener sessions
#     with durable-log reconciliation and receipts;
#   * a stock "legacy" OLD listener represents the production subscription;
#   * a stock "naive" OLD listener is detached at the reload barrier (the
#     buggy direct source switch) and must miss the still-open old tail;
#   * peers 1/2 are the old/new write containers, peer 3 is an independent
#     stock-only observer on both instances.
# After the cutover it reconciles every stream against the committed logs,
# checks receipts, rollback invisibility, order/unique-number alignment,
# the P99 latency budget and full listener-connection drain.

require_relative 'stock_listener'

module RoleCoordinator
  extend CutoverLab

  module_function

  CHANNEL = 'state_events'
  OLD_EXPECTED_KEYS = nil # derived from writer artifacts / table

  def run
    report = CutoverReport.new('SS-261208-T18 LISTEN/NOTIFY cutover verification')
    started = CutoverLab.mono
    tag = CutoverLab::TAG
    log "coordinator starting tag=#{tag} peers=#{CutoverLab::PEERS}"

    old_audit = CutoverLab.client_db('OLD', 'verify-coordinator')
    new_audit = CutoverLab.client_db('NEW', 'verify-coordinator')

    # --- Provision the coordination table (also creates it on NEW). --------
    CutoverLab.coord_set('coordinator_boot', JSON.generate({ :tag => tag, :at => Time.now.utc.iso8601 }))

    # --- The new cutover-capable subscription (library under test). --------
    bus_events = []
    bus_mutex = Mutex.new
    bus = Sequel::Postgres::CutoverSubscription.new(
      :sources => {
        :old => CutoverLab.source_spec('OLD', 'bus-old'),
        :new => CutoverLab.source_spec('NEW', 'bus-new')
      },
      :channel => CHANNEL,
      :subscriber_id => 't18-coord-bus',
      :reconcile_interval => 0.2,
      :listener_timeout => 0.1,
      :ready_timeout => 25,
      :drain_settle => 0.3,
      :logger => lambda { |level, message| CutoverLab.log("bus[#{level}] #{message}") },
      :handler => lambda { |event|
        bus_mutex.synchronize { bus_events << event }
      }
    )
    bus.start!
    report.check('C01 cutover bus has independent LISTEN sessions on OLD and NEW',
                 bus.ready?(:old) && bus.ready?(:new) &&
                   bus.listener_pid(:old).is_a?(Integer) && bus.listener_pid(:new).is_a?(Integer),
                 "old_pid=#{bus.listener_pid(:old)} new_pid=#{bus.listener_pid(:new)}")

    # --- Stock legacy OLD subscription (the production mechanism today). ----
    legacy_db = Sequel.connect(CutoverLab.source_spec('OLD', 'legacy-old'))
    legacy = StockListener.new(legacy_db, CHANNEL, 'legacy-old')
    report.check('C02 legacy stock OLD listener ready', legacy.wait_ready(20), "pid=#{legacy.backend_pid}")

    # --- Stock naive OLD listener that performs the unsafe direct switch. --
    naive_db = Sequel.connect(CutoverLab.source_spec('OLD', 'naive-old'))
    naive = StockListener.new(naive_db, CHANNEL, 'naive-old')
    report.check('C03 naive stock OLD listener ready before cutover', naive.wait_ready(20), "pid=#{naive.backend_pid}")

    CutoverLab.coord_set('subs_ready', '1')
    log 'subs_ready signaled; waiting for independent observer'
    CutoverLab.coord_wait('observer_ready', :timeout => 60)
    log 'observer ready; workloads can start'

    # Give the writer peers a moment to connect and start their streams.
    sleep 0.5

    # --- Wait for the old write container to park the held tail. -----------
    log 'waiting for old_tail_prepared (held old transaction)...'
    prepared_raw = CutoverLab.coord_wait('old_tail_prepared', :timeout => 150)
    prepared = JSON.parse(prepared_raw)
    report.check('C04 old tail transaction opened with a unique sequence',
                  prepared['key'] == 'old-tail-boundary' && prepared['seq'].is_a?(Integer) && prepared['seq'] > 0,
                  prepared_raw)

    # --- The reload barrier: arm reconciliation, then perform the source
    # switch the naive way on the throwaway listener (detach it BEFORE the
    # tail is allowed to commit).  The bus keeps BOTH old and new attached.
    reload_mono = CutoverLab.mono
    old_caught = bus.reconcile_full!(:old)
    new_caught = bus.reconcile_full!(:new)
    log "reload barrier reconciliation caught missing rows old=#{old_caught} new=#{new_caught}"

    naive.stop!
    naive_gone = wait_listeners_gone(old_audit, 't18-listener-naive-old', 8)
    report.check('C05 naive OLD listener detached and its backend closed at reload', naive_gone,
                 "naive_pid=#{naive.backend_pid}")

    reload_payload = JSON.generate({ :reload_mono => reload_mono, :old_reconciled => old_caught, :new_reconciled => new_caught })
    CutoverLab.coord_set('reload_done', reload_payload)
    log "reload complete at mono=#{reload_mono}; released old tail"

    # --- The old tail commits only now; wait for its bus delivery+receipt. --
    committed_raw = CutoverLab.coord_wait('old_tail_committed', :timeout => 40)
    committed = JSON.parse(committed_raw)
    tail_event = bus.find_event(:old, 'old-tail-boundary', :timeout => 30)
    report.check('C06 bus observes the delayed old tail after reload',
                  !tail_event.nil? && tail_event.seq == prepared['seq'] && tail_event.received_at >= reload_mono - 0.05,
                  "tail=#{tail_event&.to_h&.slice(:seq, :origin, :received_at)} reload_mono=#{reload_mono}")

    tail_receipt = bus.wait_for_receipt(:old, 'old-tail-boundary', :timeout => 20)
    report.check('C07 old tail has a durable acknowledgement receipt on OLD',
                 !tail_receipt.nil? && tail_receipt[:status] == 'acked' && tail_receipt[:seq] == prepared['seq'],
                 tail_receipt.inspect)

    # --- New-side boundary receipt (first post-switch NEW change). ---------
    new_head_raw = CutoverLab.coord_wait('new_head_done', :timeout => 90)
    new_head = JSON.parse(new_head_raw)
    new_head_event = bus.find_event(:new, 'new-head-boundary', :timeout => 30)
    new_head_receipt = bus.wait_for_receipt(:new, 'new-head-boundary', :timeout => 20)
    report.check('C08 first NEW change has bus delivery and receipt',
                  !new_head_event.nil? && new_head_event.seq == new_head['seq'] &&
                    new_head['receipt'] == true && !new_head_receipt.nil? && new_head_receipt[:status] == 'acked',
                  "head=#{new_head_raw} event_origin=#{new_head_event&.origin}")

    # --- Wait for both write containers to finish all their work. ----------
    old_done_raw = CutoverLab.coord_wait('old_writers_done', :timeout => 150)
    new_done_raw = CutoverLab.coord_wait('new_writers_done', :timeout => 150)
    old_done = JSON.parse(old_done_raw)
    new_done = JSON.parse(new_done_raw)
    report.check('C09 writer containers report completion with boundary receipts',
                  old_done['tail_receipt'] == true && new_done['head_receipt'] == true,
                  "old=#{old_done_raw} new=#{new_done_raw}")

    # Let in-flight notifications settle, then drain the bus on both sides.
    sleep 0.6
    old_drain = bus.drain_source!(:old, :timeout => 30)
    new_drain = bus.drain_source!(:new, :timeout => 30)
    log "drain old=#{old_drain[:committed]} committed / #{old_drain[:delivered]} delivered; " \
        "new=#{new_drain[:committed]} / #{new_drain[:delivered]}"

    # --- Stop the legacy stock OLD listener after collecting its order. -----
    legacy_keys = legacy.notified_keys
    legacy_latency = legacy.records
      .select { |r| r[:key]&.start_with?('lat-base-') }
      .map { |r| r[:latency_ms] }.compact
    legacy.stop!
    legacy_gone = wait_listeners_gone(old_audit, 't18-listener-legacy-old', 8)
    report.check('C10 legacy stock OLD listener drained and closed', legacy_gone && legacy.records.size >= old_done['base_samples'].to_i,
                 "records=#{legacy.records.size}")

    # --- Ask peer 3 (independent stock observer) to drain OLD and stop it. -
    CutoverLab.coord_set('drain_old', '1')
    CutoverLab.coord_wait('observer_old_stopped', :timeout => 40)
    observer_old_gone = wait_listeners_gone(old_audit, 't18-listener-observer-old', 8)
    report.check('C11 independent observer OLD listener closed', observer_old_gone)

    # --- Stop the bus OLD source and audit every OLD listener connection. --
    bus.stop_source!(:old)
    old_listeners_left = wait_listener_prefix(old_audit, 't18-listener-', 10)
    report.check('C12 all OLD listener connections are drained (bus/legacy/naive/observer)',
                 old_listeners_left.empty?,
                 "remaining=#{old_listeners_left.map { |r| "#{r[:application_name]}##{r[:pid]}" }.inspect}")

    # --- NEW side: drain, stop observer, collect its artifact, stop bus. ---
    CutoverLab.coord_set('stop_all', '1')
    CutoverLab.coord_wait('observer_done', :timeout => 60)
    observer = wait_artifact('observer-log.json', 10)
    report.check('C13 independent observer produced a log for both instances',
                  observer.is_a?(Hash) && observer['old'].is_a?(Array) && observer['new'].is_a?(Array) &&
                    observer['old'].size > 0 && observer['new'].size > 0,
                  observer.nil? ? 'missing observer-log.json' : "old=#{observer['old'].size} new=#{observer['new'].size}")
    bus.stop_source!(:new)
    new_listeners_left = wait_listener_prefix(new_audit, 't18-listener-', 10)
    old_listeners_final = listener_prefix_rows(old_audit, 't18-listener-')
    report.check('C14 all NEW listener connections are drained',
                 new_listeners_left.empty?,
                 "remaining=#{new_listeners_left.map { |r| "#{r[:application_name]}##{r[:pid]}" }.inspect}")
    report.check('C15 no OLD listener connection reappeared', old_listeners_final.empty?,
                 "remaining=#{old_listeners_final.inspect}")
    report.check('C16 bus listener threads all joined',
                  bus.report[:old][:thread_alive] == false && bus.report[:new][:thread_alive] == false)
    report.check('C17 bus had zero handler/receipt/listener errors',
                  bus.report.values.all? { |s|
                    s[:handler_errors].empty? &&
                      s[:stats][:receipt_errors].to_i == 0 &&
                      s[:stats][:listener_errors].to_i == 0 &&
                      s[:stats][:reconcile_errors].to_i == 0 &&
                      s[:stats][:row_fetch_errors].to_i == 0 &&
                      s[:stats][:log_row_missing].to_i == 0
                  },
                  bus.report.map { |k, s| [k, s[:stats], s[:handler_errors], s[:last_error]] }.inspect)

    # --- Reconciliation against the actual committed logs (unique numbers).
    old_table = old_audit[:state_events].order(:seq).all
    new_table = new_audit[:state_events].order(:seq).all
    bus_old_keys = bus.order(:old)
    bus_new_keys = bus.order(:new)
    old_table_keys = old_table.map { |r| r[:event_key] }
    new_table_keys = new_table.map { |r| r[:event_key] }

    report.check('C18 OLD bus stream matches committed log key-for-key (no gap/phantom)',
                 bus_old_keys.sort == old_table_keys.sort && bus_old_keys.size == old_table.size,
                 "bus=#{bus_old_keys.size} table=#{old_table_keys.size}")
    report.check('C19 NEW bus stream matches committed log key-for-key',
                 bus_new_keys.sort == new_table_keys.sort && bus_new_keys.size == new_table.size,
                 "bus=#{bus_new_keys.size} table=#{new_table_keys.size}")
    report.check('C20 unique seq/key per source in delivered stream',
                 bus.events(:old).map { |e| e.seq }.uniq.size == bus_old_keys.size &&
                   bus.events(:new).map { |e| e.seq }.uniq.size == bus_new_keys.size &&
                   bus_old_keys.uniq.size == bus_old_keys.size && bus_new_keys.uniq.size == bus_new_keys.size)

    rollback_old_rows = old_table_keys.grep(/rollback/)
    rollback_new_rows = new_table_keys.grep(/rollback/)
    rollback_bus = (bus_old_keys + bus_new_keys).grep(/rollback/)
    report.check('C21 rolled-back transactions never reached any subscription or the log',
                 rollback_old_rows.empty? && rollback_new_rows.empty? && rollback_bus.empty? &&
                   legacy_keys.grep(/rollback/).empty? &&
                   (observer.nil? || (observer['old'] + observer['new']).none? { |r| r['key'].to_s.include?('rollback') }),
                 "old_rb_rows=#{rollback_old_rows.size} new_rb_rows=#{rollback_new_rows.size} bus_rb=#{rollback_bus.size}")

    # --- Actual commit order alignment across independent subscriptions. ---
    report.check('C22 bus OLD notify order equals legacy stock listener order',
                 bus_old_keys == legacy_keys,
                 order_diff(bus_old_keys, legacy_keys))
    observer_old_keys = (observer && observer['old'] || []).map { |r| r['key'] }.compact
    observer_new_keys = (observer && observer['new'] || []).map { |r| r['key'] }.compact
    report.check('C23 bus OLD order equals independent observer OLD order',
                 bus_old_keys == observer_old_keys, order_diff(bus_old_keys, observer_old_keys))
    report.check('C24 bus NEW order equals independent observer NEW order',
                 bus_new_keys == observer_new_keys, order_diff(bus_new_keys, observer_new_keys))
    observer_old_all = (observer.nil? ? [] : observer['old'].map { |r| r['key'] } + observer['reconciled_old'])
      .compact.uniq.sort
    observer_new_all = (observer.nil? ? [] : observer['new'].map { |r| r['key'] } + observer['reconciled_new'])
      .compact.uniq.sort
    report.check('C24b stock observer notify+reconcile covers every committed row',
                 observer_old_all == old_table_keys.sort && observer_new_all == new_table_keys.sort,
                 "obs_old=#{observer_old_all.size}/#{old_table_keys.size} obs_new=#{observer_new_all.size}/#{new_table_keys.size}")

    tail_index = bus_old_keys.index('old-tail-boundary')
    report.check('C25 the delayed old tail is the final OLD event in commit/notify order',
                 tail_index == bus_old_keys.size - 1,
                 "tail_index=#{tail_index} total=#{bus_old_keys.size}")
    naive_keys = naive.notified_keys
    report.check('C26 the naive switch reproduced the reported gap (tail missing)',
                 naive_keys.include?('lat-base-000') && naive_keys.include?('old-load-0000') &&
                   !naive_keys.include?('old-tail-boundary'),
                 "naive_events=#{naive_keys.size} tail_seen=#{naive_keys.include?('old-tail-boundary')}")
    report.check('C27 naive listener stayed attached through the pre-cutover traffic',
                 naive_keys.size >= old_done['base_samples'].to_i + old_done['old_load'].to_i - 5,
                 "naive=#{naive_keys.size} expected~#{old_done['base_samples'].to_i + old_done['old_load'].to_i}")

    # --- Receipt coverage for boundary events and receipt counters. --------
    old_receipt_count = old_audit[:notification_receipts].where(:subscriber_id => 't18-coord-bus').count
    new_receipt_count = new_audit[:notification_receipts].where(:subscriber_id => 't18-coord-bus').count
    report.check('C28 every delivered event has a bus acknowledgement receipt',
                 old_receipt_count == old_table.size && new_receipt_count == new_table.size,
                 "old receipts=#{old_receipt_count}/#{old_table.size} new=#{new_receipt_count}/#{new_table.size}")

    # --- P99 arrival latency budget: post-switch NEW vs normal stock OLD. --
    bus_base_lat = bus.events(:old).select { |e| e.key.start_with?('lat-base-') }.map(&:latency_ms).compact
    bus_cut_lat = bus.events(:new).select { |e| e.key.start_with?('lat-new-') }.map(&:latency_ms).compact
    base_stats = CutoverLab.stats_block(legacy_latency)
    bus_base_stats = CutoverLab.stats_block(bus_base_lat)
    cut_stats = CutoverLab.stats_block(bus_cut_lat)
    latency_delta = if base_stats[:p99_ms] && cut_stats[:p99_ms]
                      (cut_stats[:p99_ms] - base_stats[:p99_ms]).round(3)
                    end
    puts "\n== LATENCY (commit-ish -> handler, ms) =="
    puts "normal stock OLD (lat-base): #{JSON.generate(base_stats)}"
    puts "normal bus   OLD (lat-base): #{JSON.generate(bus_base_stats)}"
    puts "cutover bus  NEW (lat-new) : #{JSON.generate(cut_stats)}"
    puts "P99 delta (cut NEW - normal stock OLD): #{latency_delta} ms (budget +150 ms)"
    $stdout.flush
    report.check('C29 post-switch P99 is at most normal P99 + 150ms',
                 cut_stats[:p99_ms] && base_stats[:p99_ms] && latency_delta <= 150.0,
                 "base_p99=#{base_stats[:p99_ms]} cut_p99=#{cut_stats[:p99_ms]} delta=#{latency_delta}")
    report.check('C30 latency samples are sane across containers (shared kernel clock)',
                 cut_stats[:samples] >= 100 && base_stats[:samples] >= 100 &&
                   (bus_cut_lat + legacy_latency).all? { |ms| ms >= -50 && ms < 5000 },
                 "cut_n=#{cut_stats[:samples]} base_n=#{base_stats[:samples]}")

    elapsed = (CutoverLab.mono - started).round(2)
    summary = {
      :tag => tag, :elapsed_s => elapsed,
      :old_committed => old_table.size, :new_committed => new_table.size,
      :old_delivered => bus_old_keys.size, :new_delivered => bus_new_keys.size,
      :latency => { :normal_stock_old => base_stats, :normal_bus_old => bus_base_stats, :cutover_bus_new => cut_stats, :p99_delta_ms => latency_delta },
      :checks_passed => report.checks.count { |c| c[:ok] }, :checks_total => report.checks.size,
      :failures => report.fail_names
    }
    CutoverLab.write_artifact('coordinator-report.json', report.to_h.merge(:summary => summary))
    CutoverLab.write_artifact('latency.json', summary[:latency])

    report.section('FINAL')
    puts JSON.pretty_generate(summary)
    verdict = report.passed?
    File.write(CutoverLab.artifact_path('REPORT.txt'), report.lines.join("\n") + "\n\n" + JSON.pretty_generate(summary) + "\n")
    begin
      File.write(File.expand_path('cutover_lab/REPORT.txt', Dir.pwd),
                 report.lines.join("\n") + "\n\n" + JSON.pretty_generate(summary) + "\n")
    rescue => e
      log "could not write package REPORT.txt: #{e.message}"
    end
    CutoverLab.coord_set('coordinator_finished', verdict ? 'pass' : 'fail')
    puts verdict ? "\nCUTOVER_VERIFY_PASS #{JSON.generate(summary)}" : "\nCUTOVER_VERIFY_FAIL #{report.fail_names.inspect}"
    old_audit.disconnect; new_audit.disconnect
    exit(verdict ? 0 : 1)
  rescue => e
    puts "COORDINATOR_ERROR #{e.class}: #{e.message}"
    puts e.backtrace.first(20).join("\n")
    CutoverLab.write_artifact('coordinator-error.json', { :error => "#{e.class}: #{e.message}", :backtrace => e.backtrace.first(25) })
    begin
      CutoverLab.coord_set('coordinator_finished', 'error')
    rescue StandardError
      nil
    end
    puts 'CUTOVER_VERIFY_FAIL coordinator exception'
    exit 1
  end

  def listener_prefix_rows(db, prefix)
    db.fetch(
      "SELECT pid, application_name, state FROM pg_stat_activity WHERE application_name LIKE ? ORDER BY pid",
      prefix + '%'
    ).all
  end

  def wait_listener_prefix(db, prefix, timeout)
    deadline = CutoverLab.mono + timeout
    rows = listener_prefix_rows(db, prefix)
    while !rows.empty? && CutoverLab.mono < deadline
      sleep 0.25
      rows = listener_prefix_rows(db, prefix)
    end
    rows
  end

  def wait_listeners_gone(db, app_name, timeout)
    wait_listener_prefix(db, app_name, timeout).empty?
  end

  def wait_artifact(name, timeout)
    deadline = CutoverLab.mono + timeout
    loop do
      obj = CutoverLab.read_artifact(name)
      return obj if obj
      return nil if CutoverLab.mono > deadline
      sleep 0.2
    end
  end

  def order_diff(expected, actual)
    return 'identical' if expected == actual
    first = expected.each_with_index.find { |k, i| actual[i] != k }
    "len expected=#{expected.size} actual=#{actual.size}; first diff at #{first&.last}: expected=#{first&.first} actual=#{actual[first&.last || 0].inspect}"
  end
end
