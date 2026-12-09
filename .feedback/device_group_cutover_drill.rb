# frozen-string-literal: true

# End-to-end device-group cutover / rollback drill for FB-20261209-SS-T18.
#
# Two independent PostgreSQL stores are configured as the :old and :new servers
# of one Sequel::Database (exactly the Ruby application's migration topology).
# Both stores generated their own numeric group numbers, so numeric id 1 on
# old and numeric id 1 on new are DIFFERENT business groups.  The drill keeps
# concurrent regroup/cleanup workers running on both stores, performs a real
# cutover and a real rollback, and replays the delayed old cleanup that in the
# incident deleted the new store's same-numbered association.
#
# The scenario is implemented as DeviceGroupCutoverDrill.run so the exact same
# orchestration can be exercised against two sharded SQLite databases in the
# repository spec (no external service).  The command-line entry builds the
# PostgreSQL sharded connection from LAB_OLD_*/LAB_NEW_* environment variables.
#
# Run in the Linux fixture (see .feedback/LAB.md):
#
#   python3 .feedback/lab.py --seconds 120 -- \
#     bash -lc 'cd /work && ruby -I lib .feedback/device_group_cutover_drill.rb'
#
# Exit 0 only when every acceptance check passes and the healthy write P99 is
# below P99_LIMIT_MS (80 ms).  A machine-readable report is printed as JSON.

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__)) unless
  $LOAD_PATH.include?(File.expand_path('../lib', __dir__))

require 'sequel'
require 'sequel/plugins/identity_cutover'
require 'json'
require 'securerandom'
require 'thread'

module DeviceGroupCutoverDrill
  IC = Sequel::Plugins::IdentityCutover

  P99_LIMIT_MS = 80.0
  SAMPLE_MIN_AT_CUTOVER = 32
  HEALTH_GROUPS_PER_SIDE = 16
  # Record one in every SAMPLE_EVERY healthy writes per worker so the latency
  # distribution covers the whole cutover/rollback window without inflating
  # memory on a fast endpoint; MAX_SAMPLES is a hard collector cap.
  SAMPLE_EVERY = 8
  MAX_SAMPLES = 20_000

  def self.monotonic_ms
    Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000.0
  end

  def self.timed_ms
    start = monotonic_ms
    yield
    monotonic_ms - start
  end

  # Nearest-rank percentile, the same definition used by the independent probes.
  def self.percentile_ms(samples, ratio)
    return 0.0 if samples.empty?
    sorted = samples.sort
    index = (sorted.length * ratio).ceil - 1
    sorted[[index, 0].max]
  end

  def self.p99(samples)
    percentile_ms(samples, 0.99)
  end

  # Collects PASS/FAIL checks and renders the terminal evidence.
  class Report
    attr_reader :checks, :failures

    def initialize(output = $stdout)
      @output = output
      @checks = {}
      @failures = []
      @mutex = Mutex.new
    end

    def record(name, condition, detail = nil)
      @checks[name] = !!condition
      if condition
        @output.puts "PASS #{name}#{detail ? " -- #{detail}" : ''}"
      else
        message = "#{name}#{detail ? " -- #{detail}" : ''}"
        @output.puts "FAIL #{message}"
        @failures << message
      end
    end

    def info(message)
      @output.puts "INFO #{message}"
    end

    def puts(*args)
      @output.puts(*args)
    end
  end

  # Run the complete cutover/rollback scenario against +db+, which must be a
  # Sequel database with :old and :new servers (sharded PostgreSQL in the
  # fixture, sharded SQLite in the spec).  Returns a result hash; never calls
  # exit so embedders (specs/probes) can assert on it.
  def self.run(db, load_seconds: 6.0,
               health_writers_per_side: 4,
               churn_threads_per_side: 2,
               output: $stdout)
    report = Report.new(output)
    deletion_audit = []
    audit_mutex = Mutex.new
    samples = []
    sample_mutex = Mutex.new
    worker_errors = []
    error_mutex = Mutex.new
    phase_counts = {}
    phase_mutex = Mutex.new

    add_sample = lambda do |ms, side, op|
      sample_mutex.synchronize do
        samples << {ms: ms, side: side.to_s, op: op} if samples.length < MAX_SAMPLES
      end
    end
    add_error = lambda do |side, error|
      error_mutex.synchronize do
        worker_errors << {side: side.to_s, class: error.class.name, message: error.message}
      end
    end
    audit_deletion = lambda do |entry|
      audit_mutex.synchronize { deletion_audit << entry }
    end
    sample_count = lambda { sample_mutex.synchronize { samples.length } }

    store = Sequel::Plugins::IdentityCutover::Store.new(db)

    # ---- schema + deterministic reset ------------------------------------
    [:old, :new].each do |side|
      store.ensure_schema!(side)
      %i[device_groups group_memberships devices drill_events group_tombstones cutover_state].each do |table|
        db[table].server(side).delete
      end
      # Deterministic low ids so the colliding group number is always id = 1
      # on each side.  On SQLite the PG sequence names do not exist; the error
      # is harmless because the spec relies on rowid assignment.
      %w[device_groups_id_seq group_memberships_id_seq devices_id_seq drill_events_id_seq].each do |sequence|
        db.execute("SELECT setval('#{sequence}', 1, false)", server: side)
      rescue Sequel::Error
        nil
      end
    end
    report.record('schema_ready_on_both_sides', true)

    # Model-plugin smoke against the routed topology: the same plugin the
    # application models load.
    group_model = Class.new(Sequel::Model(db[:device_groups])) do
      plugin :sharding
      plugin :identity_cutover, identity_column: :biz_key, fence_column: :epoch
    end

    # ---- seed the collision world ---------------------------------------
    #
    # Seeding the OLD half (side argument) and the NEW half (hard-coded :new)
    # in one deterministic layout.  Numeric ids come from insertion order after
    # the sequence reset: the first group on each side is id = 1.
    alpha_old = store.seed_group(:old, biz_key: 'grp-alpha',
                                 name: 'Old Alpha (local number 1)', epoch: 3, origin_side: 'old')
    retired_old = store.seed_group(:old, biz_key: 'grp-retired-old',
                                   name: 'Old confirmed-deleted group', epoch: 1, origin_side: 'old')
    cleanup_demo = store.seed_group(:old, biz_key: 'grp-cleanup-demo',
                                    name: 'Disposable fence-delete group', epoch: 5, origin_side: 'old')
    stale_verify = store.seed_group(:old, biz_key: 'grp-stale-verify',
                                    name: 'Post-rollback stale fence group', epoch: 2, origin_side: 'old')
    churn_a_old = store.seed_group(:old, biz_key: 'grp-churn-old-a', name: 'Churn A old', epoch: 1, origin_side: 'old')
    churn_b_old = store.seed_group(:old, biz_key: 'grp-churn-old-b', name: 'Churn B old', epoch: 1, origin_side: 'old')

    health_old = HEALTH_GROUPS_PER_SIDE.times.map do |i|
      store.seed_group(:old, biz_key: "grp-health-old-#{format('%02d', i)}",
                       name: "Health old #{i}", epoch: 1, origin_side: 'old')
    end

    store.seed_membership(:old, group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-1',
                          group_id: alpha_old[:id], epoch: 1, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-2',
                          group_id: alpha_old[:id], epoch: 2, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-9',
                          group_id: alpha_old[:id], epoch: 1, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-retired-old', device_serial: 'dev-retired-old-1',
                          group_id: retired_old[:id], epoch: 1, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-cleanup-demo', device_serial: 'dev-cleanup-demo',
                          group_id: cleanup_demo[:id], epoch: 5, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-stale-verify', device_serial: 'dev-stale-2',
                          group_id: stale_verify[:id], epoch: 2, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-churn-old-a', device_serial: 'dev-churn-old-0',
                          group_id: churn_a_old[:id], epoch: 1, created_side: 'old')
    store.seed_membership(:old, group_biz_key: 'grp-churn-old-a', device_serial: 'dev-churn-old-1',
                          group_id: churn_a_old[:id], epoch: 1, created_side: 'old')
    health_old.each_with_index do |group, i|
      store.seed_membership(:old, group_biz_key: group[:biz_key],
                            device_serial: "dev-health-old-#{format('%02d', i)}",
                            group_id: group[:id], epoch: 1, created_side: 'old')
    end

    # NEW store: numeric group 1 is a DIFFERENT business group grp-beta.
    beta_new = store.seed_group(:new, biz_key: 'grp-beta',
                                name: 'New Beta (local number 1, different identity)',
                                epoch: 1, origin_side: 'new')
    alpha_new = store.seed_group(:new, biz_key: 'grp-alpha',
                                 name: 'Alpha migrated with a new local number',
                                 epoch: 4, origin_side: 'new')
    retired_new = store.seed_group(:new, biz_key: 'grp-retired-new',
                                   name: 'New confirmed-deleted group', epoch: 1, origin_side: 'new')
    churn_a_new = store.seed_group(:new, biz_key: 'grp-churn-new-a', name: 'Churn A new', epoch: 1, origin_side: 'new')
    churn_b_new = store.seed_group(:new, biz_key: 'grp-churn-new-b', name: 'Churn B new', epoch: 1, origin_side: 'new')

    health_new = HEALTH_GROUPS_PER_SIDE.times.map do |i|
      store.seed_group(:new, biz_key: "grp-health-new-#{format('%02d', i)}",
                       name: "Health new #{i}", epoch: 1, origin_side: 'new')
    end

    # The same-numbered association of the new group that the late old cleanup
    # deletes in the incident (numeric group_id = 1 on the new store).
    victim = store.seed_membership(:new, group_biz_key: 'grp-beta', device_serial: 'dev-beta-1',
                                   group_id: beta_new[:id], epoch: 1, created_side: 'new')
    # Migrated copy of the old business group, now at a newer fence epoch.
    store.seed_membership(:new, group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-1',
                          group_id: alpha_new[:id], epoch: 4, created_side: 'new')
    # A brand-new association for the same business identity, re-created after
    # the old cleanup's fence was captured.
    store.seed_membership(:new, group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-9',
                          group_id: alpha_new[:id], epoch: 2, created_side: 'new')
    store.seed_membership(:new, group_biz_key: 'grp-retired-new', device_serial: 'dev-retired-new-1',
                          group_id: retired_new[:id], epoch: 1, created_side: 'new')
    store.seed_membership(:new, group_biz_key: 'grp-churn-new-a', device_serial: 'dev-churn-new-0',
                          group_id: churn_a_new[:id], epoch: 1, created_side: 'new')
    store.seed_membership(:new, group_biz_key: 'grp-churn-new-a', device_serial: 'dev-churn-new-1',
                          group_id: churn_a_new[:id], epoch: 1, created_side: 'new')
    health_new.each_with_index do |group, i|
      store.seed_membership(:new, group_biz_key: group[:biz_key],
                            device_serial: "dev-health-new-#{format('%02d', i)}",
                            group_id: group[:id], epoch: 1, created_side: 'new')
    end

    old_map = store.collision_map(:old)
    new_map = store.collision_map(:new)

    report.record('colliding_group_numbers_resolve_to_distinct_business_identities',
                  old_map[1] && old_map[1][:biz_key] == 'grp-alpha' &&
                  new_map[1] && new_map[1][:biz_key] == 'grp-beta' &&
                  old_map[1][:biz_key] != new_map[1][:biz_key],
                  "old#1=#{old_map[1] && old_map[1][:biz_key]} new#1=#{new_map[1] && new_map[1][:biz_key]}")

    victim_before = store.membership(:new, 'grp-beta', 'dev-beta-1')
    report.record('new_same_number_association_seeded',
                  victim_before && victim_before[:group_id] == new_map[1][:id] && victim_before[:epoch] == 1,
                  "association id=#{victim_before && victim_before[:id]} group_id=#{victim_before && victim_before[:group_id]}")

    beta_via_model = group_model.server(:new).where(biz_key: 'grp-beta').first
    report.record('model_plugin_identity_lookup_on_new_shard',
                  beta_via_model && beta_via_model[:id] == 1 && beta_via_model[:biz_key] == 'grp-beta',
                  'sharded Model dataset reads the new store by business identity')

    # ---- continuous concurrent load on both stores -----------------------
    stop_load = false
    load_threads = []
    load_started_at = monotonic_ms

    health_writers_per_side.times do |worker_index|
      [:old, :new].each do |side|
        load_threads << Thread.new do
          counter = 0
          owned = (0...HEALTH_GROUPS_PER_SIDE).select { |i| i % health_writers_per_side == worker_index }
          while !stop_load
            index = owned[counter % owned.length]
            biz_key = "grp-health-#{side}-#{format('%02d', index)}"
            begin
              ms = timed_ms do
                store.touch_group(side, biz_key: biz_key, name: "health-#{counter}-#{SecureRandom.hex(3)}")
              end
              add_sample.call(ms, side, 'healthy_group_update') if (counter % SAMPLE_EVERY).zero?
            rescue => e
              add_error.call(side, e)
            end
            counter += 1
          end
        end
      end
    end

    churn_threads_per_side.times do |worker_index|
      [:old, :new].each do |side|
        device_serial = "dev-churn-#{side}-#{worker_index}"
        load_threads << Thread.new do
          counter = 0
          while !stop_load
            target = counter.even? ? "grp-churn-#{side}-a" : "grp-churn-#{side}-b"
            begin
              ms = timed_ms { store.regroup(side, device_serial: device_serial, group_biz_key: target) }
              add_sample.call(ms, side, 'identity_regroup') if (counter % SAMPLE_EVERY).zero?
            rescue => e
              add_error.call(side, e)
            end
            counter += 1
          end
        end
      end
    end

    deadline = monotonic_ms + 10_000
    while sample_count.call < SAMPLE_MIN_AT_CUTOVER && monotonic_ms < deadline
      sleep 0.05
    end
    phase_mutex.synchronize { phase_counts[:samples_before_cutover] = sample_count.call }
    report.record('concurrent_load_running_before_cutover',
                  phase_counts[:samples_before_cutover] >= SAMPLE_MIN_AT_CUTOVER,
                  "samples=#{phase_counts[:samples_before_cutover]} threads=#{load_threads.length}")

    # ---- phase 1: confirmed deletion on OLD before the cutover -----------
    old_retired_tomb = store.delete_group!(:old, biz_key: 'grp-retired-old')
    audit_deletion.call(side: :old, kind: 'confirm_group_delete',
                        group_biz_key: 'grp-retired-old', affected: nil,
                        detail: 'delete_group! tombstone + identity cascade')
    store.record_event(:old, phase: 'baseline', actor: 'old-cleanup', action: 'delete_group',
                       group_biz_key: 'grp-retired-old')
    report.record('old_confirmed_group_deleted_with_tombstone',
                  old_retired_tomb && old_retired_tomb[:biz_key] == 'grp-retired-old' &&
                  store.tombstoned?(:old, 'grp-retired-old') &&
                  store.membership_rows(:old).none? { |m| m[:group_biz_key] == 'grp-retired-old' })

    synced_old_to_new = store.sync_tombstones(from: :old, to: :new)
    report.record('tombstone_propagated_old_to_new_before_cutover',
                  synced_old_to_new >= 1 && store.tombstoned?(:new, 'grp-retired-old'),
                  "copied=#{synced_old_to_new}")

    begin
      store.create_group_guarded(:old, biz_key: 'grp-retired-old', name: 'late old migration replay', id: 999)
      old_resurrect_blocked_old = false
    rescue IC::TombstonedGroupError
      old_resurrect_blocked_old = true
    end
    report.record('deleted_old_group_does_not_resurrect_on_old', old_resurrect_blocked_old)

    begin
      store.create_group_guarded(:new, biz_key: 'grp-retired-old', name: 'late migration into new', id: 998)
      old_resurrect_blocked_new = false
    rescue IC::TombstonedGroupError
      old_resurrect_blocked_new = true
    end
    report.record('deleted_old_group_does_not_resurrect_on_new_after_sync', old_resurrect_blocked_new)

    # ---- phase 2: CUTOVER to the new store -------------------------------
    cutover_state = store.switch_active_side(:new, epoch: 1)
    store.record_event(:new, phase: 'cutover', actor: 'ruby-app-router',
                       action: 'switch_active_side', detail: 'old -> new epoch=1')
    phase_mutex.synchronize { phase_counts[:samples_at_cutover_switch] = sample_count.call }
    report.record('cutover_switch_to_new_completed',
                  cutover_state && cutover_state[:active_side] == 'new' &&
                  cutover_state[:cutover_epoch] == 1,
                  "state=#{cutover_state && cutover_state[:active_side]}@#{cutover_state && cutover_state[:cutover_epoch]}")

    # The delayed old cleanup request, built from OLD coordinates at the time
    # the old group/membership was observed.  It reaches NEW just as the app
    # routes there.  The fixed path ignores numeric ids and uses business
    # identity + the observed fence epoch.
    late_alpha_cleanup = IC::CleanupRequest.new(
      group_biz_key: 'grp-alpha',
      device_serial: 'dev-alpha-1',
      fence_epoch: 1,
      legacy_group_id: 1,
      legacy_association_id: 101,
      origin: 'old-association-dependency-cleanup'
    )
    affected_a = store.apply_delayed_cleanup(:new, late_alpha_cleanup)
    audit_deletion.call(side: :new, kind: 'delayed_old_cleanup_fenced',
                        request: late_alpha_cleanup.describe, affected: affected_a,
                        result: affected_a == 0 ? 'neutralized' : 'DELETED')
    store.record_event(:new, phase: 'cutover', actor: 'late-old-cleanup',
                       action: 'fenced_cleanup', group_biz_key: 'grp-alpha',
                       device_serial: 'dev-alpha-1', fence: 1, affected: affected_a)

    victim_after = store.membership(:new, 'grp-beta', 'dev-beta-1')
    alpha_current_after = store.membership(:new, 'grp-alpha', 'dev-alpha-1')
    report.record(
      'delayed_old_cleanup_keeps_new_same_number_association',
      affected_a == 0 &&
      victim_after && victim_after[:id] == victim_before[:id] && victim_after[:epoch] == 1 &&
      alpha_current_after && alpha_current_after[:epoch] == 4,
      "affected=#{affected_a} victim_epoch=#{victim_after && victim_after[:epoch]} " \
      "alpha_new_epoch=#{alpha_current_after && alpha_current_after[:epoch]}"
    )

    # Same business identity, but the association was re-created at a newer
    # fence in NEW after the old cleanup captured epoch 1.
    late_readd_cleanup = IC::CleanupRequest.new(
      group_biz_key: 'grp-alpha', device_serial: 'dev-alpha-9', fence_epoch: 1,
      legacy_group_id: 1, legacy_association_id: 103, origin: 'old-regroup-cleanup'
    )
    affected_b = store.apply_delayed_cleanup(:new, late_readd_cleanup)
    readded_after = store.membership(:new, 'grp-alpha', 'dev-alpha-9')
    report.record('stale_fence_does_not_remove_recreated_new_association',
                  affected_b == 0 && readded_after && readded_after[:epoch] == 2,
                  "affected=#{affected_b} epoch=#{readded_after && readded_after[:epoch]}")
    audit_deletion.call(side: :new, kind: 'delayed_old_cleanup_stale_fence',
                        request: late_readd_cleanup.describe, affected: affected_b)

    # Negative control: the legacy numeric statement (DELETE ... WHERE
    # group_id=1) really would remove the new collision association.  Run it
    # inside a rolled-back transaction so durable state is unchanged.
    naive_deleted_in_control = nil
    db.transaction(server: :new) do
      naive_deleted_in_control = store.legacy_numeric_group_cleanup(:new, group_id: 1)
      raise Sequel::Rollback
    end
    victim_rolled_back = store.membership(:new, 'grp-beta', 'dev-beta-1')
    report.record('legacy_numeric_cleanup_hazard_demonstrated_and_rolled_back',
                  naive_deleted_in_control == 1 && victim_rolled_back &&
                  victim_rolled_back[:id] == victim_before[:id],
                  "naive_delete_would_affect=#{naive_deleted_in_control}; restored=#{!victim_rolled_back.nil?}")

    # ---- phase 3: confirmed deletion on NEW while live on the new store ---
    new_retired_tomb = store.delete_group!(:new, biz_key: 'grp-retired-new')
    audit_deletion.call(side: :new, kind: 'confirm_group_delete',
                        group_biz_key: 'grp-retired-new', affected: nil,
                        detail: 'delete_group! tombstone + identity cascade')
    store.record_event(:new, phase: 'new-authority', actor: 'new-regroup-worker',
                       action: 'delete_group', group_biz_key: 'grp-retired-new')
    report.record('new_confirmed_group_deleted_with_tombstone',
                  new_retired_tomb && store.tombstoned?(:new, 'grp-retired-new') &&
                  store.membership_rows(:new).none? { |m| m[:group_biz_key] == 'grp-retired-new' })

    synced_new_to_old = store.sync_tombstones(from: :new, to: :old)
    report.record('tombstone_propagated_new_to_old',
                  synced_new_to_old >= 1 && store.tombstoned?(:old, 'grp-retired-new'),
                  "copied=#{synced_new_to_old}")

    begin
      store.create_group_guarded(:new, biz_key: 'grp-retired-new', name: 'zombie new', id: 997)
      new_retired_resurrect_new = false
    rescue IC::TombstonedGroupError
      new_retired_resurrect_new = true
    end
    report.record('deleted_new_group_does_not_resurrect_on_new', new_retired_resurrect_new)

    begin
      store.regroup(:new, device_serial: 'dev-late-x', group_biz_key: 'grp-retired-old')
      regroup_tomb_blocked_new = false
    rescue IC::TombstonedGroupError
      regroup_tomb_blocked_new = true
    end
    report.record('regroup_into_tombstoned_group_rejected_on_new', regroup_tomb_blocked_new)

    begin
      store.create_group_guarded(:old, biz_key: 'grp-retired-new', name: 'zombie after rollback sync', id: 996)
      new_retired_resurrect_old = false
    rescue IC::TombstonedGroupError
      new_retired_resurrect_old = true
    end
    report.record('deleted_new_group_does_not_resurrect_on_old_after_sync', new_retired_resurrect_old)

    # ---- phase 4: ROLLBACK to the old store while load continues ---------
    rollback_state = store.switch_active_side(:old, epoch: 2)
    store.record_event(:old, phase: 'rollback', actor: 'ruby-app-router',
                       action: 'switch_active_side', detail: 'new -> old epoch=2')
    phase_mutex.synchronize { phase_counts[:samples_at_rollback] = sample_count.call }
    report.record('rollback_switch_to_old_completed',
                  rollback_state && rollback_state[:active_side] == 'old' &&
                  rollback_state[:cutover_epoch] == 2,
                  "state=#{rollback_state && rollback_state[:active_side]}@#{rollback_state && rollback_state[:cutover_epoch]}")

    # A stale cleanup reaching OLD after rollback carries an outdated fence
    # for a membership that has since advanced to epoch 2.
    post_rollback_stale = IC::CleanupRequest.new(
      group_biz_key: 'grp-stale-verify', device_serial: 'dev-stale-2', fence_epoch: 1,
      legacy_group_id: nil, legacy_association_id: 121, origin: 'delayed-cleanup-after-rollback'
    )
    affected_c = store.apply_delayed_cleanup(:old, post_rollback_stale)
    stale_after = store.membership(:old, 'grp-stale-verify', 'dev-stale-2')
    report.record('post_rollback_stale_cleanup_fenced_on_old',
                  affected_c == 0 && stale_after && stale_after[:epoch] == 2,
                  "affected=#{affected_c} epoch=#{stale_after && stale_after[:epoch]}")
    audit_deletion.call(side: :old, kind: 'post_rollback_stale_fence',
                        request: post_rollback_stale.describe, affected: affected_c)

    # A cleanup whose identity and fence still match must still delete exactly
    # the intended association (the fence is a safety gate, not a blanket
    # disable).
    valid_cleanup = IC::CleanupRequest.new(
      group_biz_key: 'grp-cleanup-demo', device_serial: 'dev-cleanup-demo', fence_epoch: 5,
      legacy_group_id: nil, legacy_association_id: 120, origin: 'current-cleanup'
    )
    affected_d = store.apply_delayed_cleanup(:old, valid_cleanup)
    valid_after = store.membership(:old, 'grp-cleanup-demo', 'dev-cleanup-demo')
    report.record('matching_identity_and_fence_cleanup_still_deletes',
                  affected_d == 1 && valid_after.nil?, "affected=#{affected_d}")
    audit_deletion.call(side: :old, kind: 'matching_fence_delete',
                        request: valid_cleanup.describe, affected: affected_d)

    # ---- final identity reconciliation -----------------------------------
    elapsed_load = monotonic_ms - load_started_at
    remaining = load_seconds * 1000.0 - elapsed_load
    sleep(remaining / 1000.0) if remaining.positive?

    stop_load = true
    load_threads.each { |thread| thread.join(20) }
    phase_mutex.synchronize { phase_counts[:samples_at_end] = sample_count.call }

    sample_rows = sample_mutex.synchronize { samples.dup }
    error_rows = error_mutex.synchronize { worker_errors.dup }

    report.record('load_continued_after_rollback',
                  phase_counts[:samples_at_end] - phase_counts[:samples_at_rollback] >= SAMPLE_MIN_AT_CUTOVER,
                  "at_rollback=#{phase_counts[:samples_at_rollback]} end=#{phase_counts[:samples_at_end]}")

    # Final ownership by business identity: every protected association is in
    # the expected state on its authoritative side.
    final_expectations = [
      [:new, 'grp-beta', 'dev-beta-1', 1],
      [:new, 'grp-alpha', 'dev-alpha-1', 4],
      [:new, 'grp-alpha', 'dev-alpha-9', 2],
      [:old, 'grp-alpha', 'dev-alpha-1', 1],
      [:old, 'grp-alpha', 'dev-alpha-2', 2],
      [:old, 'grp-stale-verify', 'dev-stale-2', 2]
    ]
    ownership_ok = final_expectations.all? do |side, biz, serial, epoch|
      row = store.membership(side, biz, serial)
      row && row[:epoch] == epoch && row[:state] == 'active'
    end
    report.record('final_membership_matches_business_identity_expectations', ownership_ok)

    tombstones_both = %w[grp-retired-old grp-retired-new].all? do |biz|
      store.tombstoned?(:old, biz) && store.tombstoned?(:new, biz)
    end
    report.record('confirmed_deleted_groups_tombstoned_on_both_stores', tombstones_both)

    no_assoc_for_tombstones = [:old, :new].all? do |side|
      store.membership_rows(side).none? do |member|
        %w[grp-retired-old grp-retired-new].include?(member[:group_biz_key])
      end
    end
    report.record('tombstoned_groups_have_no_surviving_associations', no_assoc_for_tombstones)

    # ---- metrics ----------------------------------------------------------
    all_ms = sample_rows.map { |sample| sample[:ms] }
    old_ms = sample_rows.select { |sample| sample[:side] == 'old' }.map { |sample| sample[:ms] }
    new_ms = sample_rows.select { |sample| sample[:side] == 'new' }.map { |sample| sample[:ms] }

    p99_all = p99(all_ms)
    p99_old = p99(old_ms)
    p99_new = p99(new_ms)
    p50_all = percentile_ms(all_ms, 0.50)
    max_all = all_ms.max.to_f

    report.record('healthy_group_writes_zero_failures', error_rows.empty?,
                  "samples=#{all_ms.length} errors=#{error_rows.length}" \
                  "#{error_rows.any? ? " first=#{error_rows.first}" : ''}")
    report.record('healthy_write_p99_under_80ms', p99_all < P99_LIMIT_MS,
                  "p99=#{p99_all.round(3)}ms p50=#{p50_all.round(3)}ms max=#{max_all.round(3)}ms n=#{all_ms.length}")
    report.record('healthy_write_p99_per_side_under_80ms',
                  p99_old < P99_LIMIT_MS && p99_new < P99_LIMIT_MS,
                  "old_p99=#{p99_old.round(3)}ms(n=#{old_ms.length}) " \
                  "new_p99=#{p99_new.round(3)}ms(n=#{new_ms.length})")

    # ---- terminal evidence: ownership rows vs actual deletion list --------
    report.puts
    report.puts '==== COLLISION MAP (local numeric id -> business identity) ===='
    report.puts JSON.pretty_generate(old: store.collision_map(:old), new: store.collision_map(:new))

    report.puts '==== FINAL MEMBERSHIP OWNERSHIP ROWS ===='
    [:old, :new].each do |side|
      report.puts "-- #{side} --"
      store.membership_rows(side).each do |row|
        report.puts format('  assoc_id=%-5<id>s group_id=%-5<group_id>s group_biz=%-22<group_biz_key>s ' \
                           'device=%-18<device_serial>s epoch=%<epoch>s state=%<state>s',
                           id: row[:id].to_s, group_id: row[:group_id].to_s,
                           group_biz_key: row[:group_biz_key], device_serial: row[:device_serial],
                           epoch: row[:epoch].to_s, state: row[:state])
      end
    end

    report.puts '==== ACTUAL DELETION / CLEANUP AUDIT ===='
    report.puts JSON.pretty_generate(deletion_audit)

    metrics = {
      samples: all_ms.length,
      errors: error_rows,
      p50_ms: p50_all.round(4),
      p99_ms: p99_all.round(4),
      p99_old_ms: p99_old.round(4),
      p99_new_ms: p99_new.round(4),
      max_ms: max_all.round(4),
      limit_ms: P99_LIMIT_MS,
      phase_counts: phase_counts
    }

    all_passed = report.checks.all? { |_name, passed| passed } && report.failures.empty?

    report.puts '==== DRILL REPORT ===='
    report.puts JSON.pretty_generate(checks: report.checks, failures: report.failures, metrics: metrics)

    {
      ok: all_passed,
      checks: report.checks,
      failures: report.failures,
      metrics: metrics,
      phase_counts: phase_counts,
      deletion_audit: deletion_audit,
      report: report
    }
  end
end

# ---- command-line entry: real two-PostgreSQL topology --------------------
if $PROGRAM_NAME == __FILE__ || $DEVICE_GROUP_DRILL_ALIAS
  begin
    old_host = ENV.fetch('LAB_OLD_HOST')
    old_port = Integer(ENV.fetch('LAB_OLD_PORT'))
    new_host = ENV.fetch('LAB_NEW_HOST')
    new_port = Integer(ENV.fetch('LAB_NEW_PORT'))

    db = Sequel.connect(
      adapter: :postgres,
      host: old_host,
      port: old_port,
      user: ENV.fetch('LAB_USER', 'lab'),
      password: ENV['LAB_PASSWORD'],
      database: ENV.fetch('LAB_DB', 'lab'),
      max_connections: 24,
      pool_timeout: 30,
      servers: {
        old: {host: old_host, port: old_port},
        new: {host: new_host, port: new_port}
      }
    )
    db.test_connection(server: :old)
    db.test_connection(server: :new)
    puts "connected old=#{old_host}:#{old_port} new=#{new_host}:#{new_port}"

    result = DeviceGroupCutoverDrill.run(
      db,
      load_seconds: Float(ENV['DRILL_LOAD_SECONDS'] || '6'),
      health_writers_per_side: Integer(ENV['DRILL_HEALTH_WRITERS'] || '4'),
      churn_threads_per_side: Integer(ENV['DRILL_CHURN_THREADS'] || '2')
    )
    db.disconnect
    puts result[:ok] ? 'GROUP_CUTOVER_DRILL_OK' : 'GROUP_CUTOVER_DRILL_FAILED'
    exit(result[:ok] ? 0 : 1)
  rescue => e
    warn "FATAL #{e.class}: #{e.message}"
    warn e.backtrace.first(20).join("\n")
    puts 'GROUP_CUTOVER_DRILL_FAILED'
    exit 1
  end
end
