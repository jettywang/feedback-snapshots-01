# frozen-string-literal: true

require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require 'stringio'
require_relative '../../lib/sequel'
require_relative '../../lib/sequel/plugins/identity_cutover'
require_relative '../../.feedback/device_group_cutover_drill'

module Sequel::Plugins::IdentityCutover
  class IdentityCutoverSpec < Minitest::Test
    IC = Sequel::Plugins::IdentityCutover

    def setup
      @db = Sequel.sqlite
      @store = IC::Store.new(@db)
      @store.ensure_schema!
    end

    def test_collision_map_carries_local_number_and_business_identity
      @store.seed_group(nil, biz_key: 'grp-alpha', name: 'old alpha', id: 1, epoch: 3)
      @store.seed_group(nil, biz_key: 'grp-beta', name: 'new beta', id: 2, epoch: 1)

      map = @store.collision_map(nil)
      assert_equal({id: 1, biz_key: 'grp-alpha', state: 'active', epoch: 3}, map[1])
      assert_equal 'grp-beta', map[2][:biz_key]
    end

    def test_fenced_cleanup_with_stale_epoch_deletes_nothing_and_keeps_colliding_row
      # Two independent stores simulated as two databases sharing the same
      # numeric numbering but different business identities.
      old_db = Sequel.sqlite
      new_db = Sequel.sqlite
      old = IC::Store.new(old_db)
      new = IC::Store.new(new_db)
      old.ensure_schema!
      new.ensure_schema!

      old.seed_group(nil, biz_key: 'grp-alpha', name: 'old', id: 1, epoch: 3)
      new.seed_group(nil, biz_key: 'grp-beta', name: 'new', id: 1, epoch: 1)
      new.seed_group(nil, biz_key: 'grp-alpha', name: 'migrated', id: 7, epoch: 4)
      old.seed_membership(nil, group_biz_key: 'grp-alpha', device_serial: 'dev-1',
                          group_id: 1, epoch: 1)
      new.seed_membership(nil, group_biz_key: 'grp-beta', device_serial: 'dev-2',
                          group_id: 1, epoch: 1)
      new.seed_membership(nil, group_biz_key: 'grp-alpha', device_serial: 'dev-1',
                          group_id: 7, epoch: 4)

      request = IC::CleanupRequest.new(
        group_biz_key: 'grp-alpha', device_serial: 'dev-1', fence_epoch: 1,
        legacy_group_id: 1, legacy_association_id: 101, origin: 'late-old-cleanup')

      affected = new.apply_delayed_cleanup(nil, request)
      assert_equal 0, affected
      assert_equal 1, new.membership(nil, 'grp-beta', 'dev-2')[:epoch]
      assert_equal 4, new.membership(nil, 'grp-alpha', 'dev-1')[:epoch]
      # The legacy numeric statement would have removed the colliding row.
      assert_equal 1, new.legacy_numeric_group_cleanup(nil, group_id: 1)
      assert_nil new.membership(nil, 'grp-beta', 'dev-2')
    end

    def test_matching_identity_and_fence_deletes_intended_association
      @store.seed_group(nil, biz_key: 'grp-x', name: 'x', id: 9)
      @store.seed_membership(nil, group_biz_key: 'grp-x', device_serial: 'd',
                             group_id: 9, epoch: 5)
      assert_equal 1, @store.remove_membership_fenced(
        nil, group_biz_key: 'grp-x', device_serial: 'd', expected_epoch: 5)
      assert_nil @store.membership(nil, 'grp-x', 'd')
      # A repeated/stale cleanup affects zero rows.
      assert_equal 0, @store.remove_membership_fenced(
        nil, group_biz_key: 'grp-x', device_serial: 'd', expected_epoch: 5)
    end

    def test_confirmed_group_deletion_tombstone_cascades_and_blocks_resurrection
      @store.seed_group(nil, biz_key: 'grp-retired', name: 'r', id: 2, epoch: 1)
      @store.seed_membership(nil, group_biz_key: 'grp-retired', device_serial: 'd-r',
                             group_id: 2, epoch: 1)

      tombstone = @store.delete_group!(nil, biz_key: 'grp-retired')
      assert_equal 'grp-retired', tombstone[:biz_key]
      assert @store.tombstoned?(nil, 'grp-retired')
      assert_equal 'deleted', @store.group_by_biz_key(nil, 'grp-retired')[:state]
      assert_empty @store.membership_rows(nil).select { |m| m[:group_biz_key] == 'grp-retired' }

      assert_raises(IC::TombstonedGroupError) do
        @store.create_group_guarded(nil, biz_key: 'grp-retired', name: 'zombie', id: 999)
      end
      assert_raises(IC::TombstonedGroupError) do
        @store.regroup(nil, device_serial: 'd-new', group_biz_key: 'grp-retired')
      end
      # The guard never inserted a resurrecting group row.
      assert_equal 'deleted', @store.group_by_biz_key(nil, 'grp-retired')[:state]
    end

    def test_regroup_moves_device_by_business_identity_and_advances_fence
      @store.seed_group(nil, biz_key: 'g1', name: 'G1', id: 1)
      @store.seed_group(nil, biz_key: 'g2', name: 'G2', id: 2)
      @store.seed_membership(nil, group_biz_key: 'g1', device_serial: 'dev-a',
                             group_id: 1, epoch: 1)

      moved = @store.regroup(nil, device_serial: 'dev-a', group_biz_key: 'g2')
      assert_equal 'g2', moved[:group_biz_key]
      assert_equal 2, moved[:group_id]
      assert_nil @store.membership(nil, 'g1', 'dev-a')
    end

    def test_model_plugin_scopes_destroy_by_identity_and_fence
      model = Class.new(Sequel::Model(@db[:device_groups])) do
        plugin :identity_cutover, identity_column: :biz_key, fence_column: :epoch
      end
      assert_equal :biz_key, model.identity_cutover_config[:identity_column]

      @store.seed_group(nil, biz_key: 'g3', name: 'G3', id: 3, epoch: 7)
      row = model.find_by_business_identity('g3')
      assert_equal 7, row[:epoch]
      row.destroy
      assert_nil @store.group_by_biz_key(nil, 'g3')

      @store.seed_group(nil, biz_key: 'g4', name: 'G4', id: 4, epoch: 0)
      bare = model.find_by_business_identity('g4')
      bare[:epoch] = nil
      assert_raises(Sequel::NoExistingObject) { bare.destroy }
    end

    def test_percentile_nearest_rank
      assert_equal 0.0, DeviceGroupCutoverDrill.p99([])
      samples = (1..100).map(&:to_f)
      assert_in_delta 99.0, DeviceGroupCutoverDrill.p99(samples), 0.001
    end

    def test_full_cutover_drill_scenario_passes_on_sharded_sqlite
      Dir.mktmpdir('identity-cutover-spec-') do |dir|
        old_path = File.join(dir, 'old.db')
        new_path = File.join(dir, 'new.db')
        db = Sequel.connect(
          adapter: :sqlite,
          database: old_path,
          timeout: 30_000,
          max_connections: 1,
          pool_timeout: 120,
          servers: {old: {database: old_path}, new: {database: new_path}}
        )
        begin
          result = DeviceGroupCutoverDrill.run(
            db,
            load_seconds: 0.5,
            health_writers_per_side: 2,
            churn_threads_per_side: 1,
            output: StringIO.new
          )

          # The full drill script is the acceptance gate for the live two-PostgreSQL
          # run (cutover/rollback timing window and per-shard P99).  Here the same
          # scenario is exercised on serialized SQLite shards; assert every
          # behavioral/safety check and the aggregate latency budget.
          behavioral_checks = %w[
            schema_ready_on_both_sides
            colliding_group_numbers_resolve_to_distinct_business_identities
            new_same_number_association_seeded
            model_plugin_identity_lookup_on_new_shard
            concurrent_load_running_before_cutover
            old_confirmed_group_deleted_with_tombstone
            tombstone_propagated_old_to_new_before_cutover
            deleted_old_group_does_not_resurrect_on_old
            deleted_old_group_does_not_resurrect_on_new_after_sync
            cutover_switch_to_new_completed
            delayed_old_cleanup_keeps_new_same_number_association
            stale_fence_does_not_remove_recreated_new_association
            legacy_numeric_cleanup_hazard_demonstrated_and_rolled_back
            new_confirmed_group_deleted_with_tombstone
            tombstone_propagated_new_to_old
            deleted_new_group_does_not_resurrect_on_new
            regroup_into_tombstoned_group_rejected_on_new
            deleted_new_group_does_not_resurrect_on_old_after_sync
            rollback_switch_to_old_completed
            post_rollback_stale_cleanup_fenced_on_old
            matching_identity_and_fence_cleanup_still_deletes
            final_membership_matches_business_identity_expectations
            confirmed_deleted_groups_tombstoned_on_both_stores
            tombstoned_groups_have_no_surviving_associations
            healthy_group_writes_zero_failures
            healthy_write_p99_under_80ms
          ]
          behavioral_checks.each do |name|
            assert result[:checks][name], "expected drill check #{name} to pass: #{result[:failures].join(' | ')}"
          end
          assert result[:metrics][:errors].empty?
          assert_operator result[:metrics][:p99_ms], :<, 80.0
        ensure
          db.disconnect
        end
      end
    end
  end
end
