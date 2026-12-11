# frozen_string_literal: true

require_relative 'test_helper'

module Que
  module DualWrite
    class DualWriteSpec < Minitest::Test
      include TestHelper

      TEST_TIMEOUT = 45

      def run
        Timeout.timeout(TEST_TIMEOUT) { super }
      rescue Timeout::Error
        flunk "test timed out after #{TEST_TIMEOUT}s (possible hang)"
      end

      def setup
        skip 'lab Postgres not configured' unless TestHelper.lab_available?
        build_cluster
      end

      def teardown
        teardown_cluster
      end

      # --- Identity ---------------------------------------------------------

      def test_identity_codec_embeds_origin_and_is_invertible
        [[1, 1], [1, 42], [2, 1], [2, 99_999], [Identity::MAX_NODE, 1]].each do |node, local|
          gid = Identity.encode(node, local)
          assert_equal node, Identity.origin_of(gid)
          assert_equal local, Identity.local_of(gid)
          assert(gid <= 9_223_372_036_854_775_807, 'must fit in signed bigint')
          assert(gid >= 0)
        end
      end

      def test_equal_local_sequences_on_two_nodes_never_collide
        old_gid = Identity.encode(1, 1)
        new_gid = Identity.encode(2, 1)
        refute_equal old_gid, new_gid
        assert_equal 1, Identity.local_of(old_gid)
        assert_equal 1, Identity.local_of(new_gid)
      end

      def test_identity_rejects_out_of_range
        assert_raises(ArgumentError) { Identity.encode(0, 1) }
        assert_raises(ArgumentError) { Identity.encode(1, Identity::MAX_LOCAL_SEQ + 1) }
      end

      # --- Dual write -------------------------------------------------------

      def test_enqueue_replicates_same_global_id_to_both_nodes
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'a')
        [@old, @new].each do |node|
          row = Status.job_on(node, gid)
          refute_nil row, "job must be present on #{node.name}"
          assert_equal gid, row['global_id']
        end
        assert_equal 0, Status.pending_replication(@old) + Status.pending_replication(@new)
      end

      def test_enqueue_is_idempotent_on_idem_key
        first = @producer.enqueue(job_class: 'DemoJob', idem_key: 'dup')
        second = @producer.enqueue(job_class: 'DemoJob', idem_key: 'dup')
        assert_equal first, second
        [@old, @new].each do |node|
          assert_equal 1, Status.jobs_on(node).count { |j| j['idem_key'] == 'dup' }
        end
      end

      # --- Exactly once across both active sides ----------------------------

      def test_each_job_runs_exactly_once_under_dual_write
        gids = 20.times.map { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "j#{i}") }
        handler, invocations, = build_handler
        workers = [@old, @new].map { |n| worker_for(n, handler) }
        drain(workers)

        seen = []
        seen << invocations.pop until invocations.empty?
        assert_equal gids.sort, seen.sort
        assert_equal gids.size, seen.uniq.size, 'no global id processed twice'
        assert_equal gids.size, total_outputs, 'one business output per logical job'
      end

      def test_finished_state_propagates_to_peer_replica
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'sync', primary: @old)
        worker = worker_for(@old, build_handler.first)
        worker.tick
        TerminalSync.reconcile_terminals!(@cluster)
        assert_equal 'succeeded', Status.job_on(@old, gid)['status']
        assert_equal 'succeeded', Status.job_on(@new, gid)['status'],
                     'peer replica must not remain an executable ready row'
      end

      def test_handler_raise_after_output_keeps_success_and_does_not_retry
        gid = @producer.enqueue(job_class: 'RaiseAfterWrite', idem_key: 'raw', primary: @old)
        attempts = Queue.new
        handler = proc do |_job, write_output|
          attempts.push(:ran)
          write_output.call
          raise 'boom after effect'
        end
        worker = worker_for(@old, handler)
        worker.tick
        worker.tick
        assert_equal 1, attempts.size, 'a succeeded job must not be retried'
        assert_equal 'succeeded', Status.job_on(@old, gid)['status']
        assert_equal 1, Status.output_count(@old)
      end

      def test_handler_raise_before_output_requeues_and_succeeds_on_retry
        gid = @producer.enqueue(job_class: 'FlakyJob', idem_key: 'flaky', primary: @old)
        tries = 0
        handler = proc do |_job, write_output|
          tries += 1
          raise 'transient' if tries == 1
          write_output.call
        end
        worker = worker_for(@old, handler)
        worker.tick # first attempt fails and requeues
        assert_equal 'ready', Status.job_on(@old, gid)['status']
        assert_equal 0, Status.output_count(@old)
        worker.tick # retry succeeds
        assert_equal 'succeeded', Status.job_on(@old, gid)['status']
        assert_equal 1, Status.output_count(@old)
        assert_equal 2, tries
      end

      def test_takeover_never_runs_already_completed_work
        gids = 10.times.map do |i|
          @producer.enqueue(job_class: 'DemoJob', idem_key: "done#{i}", primary: @old)
        end
        worker = worker_for(@old, build_handler.first)
        5.times { worker.tick }
        assert(gids.all? { |g| Status.job_on(@old, g)['status'] == 'succeeded' })
        TerminalSync.reconcile_terminals!(@cluster)

        @cluster.takeover_to_new
        new_worker = worker_for(@new, build_handler.first)
        assert_equal 0, new_worker.tick, 'new owner has no finished job left to run'
        assert_equal gids.size, total_outputs
        assert_equal 0, Status.pending_on(@old).size + Status.pending_on(@new).size
      end

      def test_takeover_preserves_exactly_once_under_continuous_work
        gids = 12.times.map { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "c#{i}") }
        handler, = build_handler
        workers = [@old, @new].map { |n| worker_for(n, handler) }
        workers.each(&:start)
        sleep(0.15)
        @cluster.takeover_to_new
        @cluster.rollback_to_old
        deadline = Time.now + 10
        sleep(0.05) while Time.now < deadline &&
                         (@cluster.nodes.sum { |n| Status.pending_on(n).size }.positive?)
        workers.each(&:stop)
        TerminalSync.reconcile_terminals!(@cluster)
        assert_equal gids.size, total_outputs
        assert_equal gids.size, [@old, @new].sum { |n| Status.jobs_on(n, status: 'succeeded').size } / 2
      end

      def test_replay_does_not_duplicate_output
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'r')
        handler, = build_handler
        worker = worker_for(@old, handler)
        # Drive two ticks; the second must find nothing left to do.
        worker.tick
        worker.tick
        assert_equal 1, total_outputs
        # Manually re-insert a delivery attempt against the same global id and
        # confirm the output ledger still refuses a duplicate.
        @old.with do |c|
          assert_equal 0, c.exec_params(
            'INSERT INTO que_ha.ha_outputs (global_id, idem_key) VALUES ($1,$2) ' \
            'ON CONFLICT (global_id) DO NOTHING', [gid, 'r']
          ).cmd_tuples
        end
        assert_equal 1, total_outputs
      end

      # --- Takeover / rollback ---------------------------------------------

      def test_takeover_rehomes_open_jobs_and_advances_fence
        3.times { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "t#{i}") }
        before = @cluster.current_epoch(@new)
        epochs = @cluster.takeover_to_new
        assert_equal :new_active, @cluster.mode
        # Both independent databases advance their own epoch by one.
        [@old, @new].each { |n| assert_equal before + 1, epochs[n.name] }

        Status.pending_on(@new).each do |job|
          assert_equal @new.node_id, job['owner_node']
        end
        Status.pending_on(@old).each do |job|
          assert_equal @new.node_id, job['owner_node']
        end
      end

      def test_only_new_node_processes_after_takeover
        5.times { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "to#{i}") }
        @cluster.takeover_to_new
        handler, = build_handler
        old_worker = worker_for(@old, handler)
        new_worker = worker_for(@new, handler)
        assert_equal 0, old_worker.tick, 'standby old node must not claim anything'
        assert_equal 5, new_worker.tick, 'new node drains all open jobs'
        assert_equal 5, Status.output_count(@new)
        assert_equal 0, Status.output_count(@old)
      end

      def test_rollback_rehomes_back_to_old
        4.times { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "rb#{i}") }
        @cluster.takeover_to_new
        epoch_after_to = @cluster.current_epoch(@old)
        rolled = @cluster.rollback_to_old
        assert_equal :old_active, @cluster.mode
        # Each database keeps its own epoch counter; rollback bumps both.
        [@old, @new].each { |n| assert_equal epoch_after_to + 1, rolled[n.name] }
        handler, = build_handler
        old_worker = worker_for(@old, handler)
        new_worker = worker_for(@new, handler)
        assert_equal 0, new_worker.tick, 'new is now standby'
        assert_equal 4, old_worker.tick
        assert_equal 4, Status.output_count(@old)
      end

      def test_open_jobs_remain_queryable_throughout_topology_changes
        gids = 6.times.map { |i| @producer.enqueue(job_class: 'DemoJob', idem_key: "q#{i}") }
        @cluster.takeover_to_new
        @cluster.rollback_to_old
        gids.each do |gid|
          [@old, @new].each do |node|
            row = Status.job_on(node, gid)
            refute_nil row
            assert_includes %w[ready leased succeeded failed], row['status']
          end
        end
        assert_equal gids.size, Status.pending_on(@old).size
      end

      # --- Fencing: stale owner cannot commit after takeover ---------------

      def test_fenced_worker_cannot_commit_after_takeover
        gid = @producer.enqueue(job_class: 'SlowJob', idem_key: 'fence', primary: @old)
        assert_equal @old.node_id, Identity.origin_of(gid)
        handler, = build_handler
        worker = worker_for(@old, handler, lease_seconds: 60)

        # Simulate a worker that claimed the job on old and is mid-flight.
        @old.with do |c|
          c.exec_params(
            "UPDATE que_ha.ha_jobs SET status='leased', leased_by='w-old', " \
            'leased_at=now(), lease_expires=now()+interval \'10 minutes\' WHERE global_id=$1',
            [gid]
          )
        end
        leased = Status.job_on(@old, gid)
        assert_equal 'leased', leased['status']

        # Takeover durably re-homes the open row to new (on the old database the
        # replicated copy is re-homed too, via the same ha_takeover semantics).
        @cluster.takeover_to_new
        rehomed = Status.job_on(@old, gid)
        assert_equal @new.node_id, rehomed['owner_node']

        # The old worker still holds its captured job/fence and attempts its
        # write-back. The conditional UPDATE must match nothing and raise.
        writer = worker.send(:output_writer, leased, leased['fence_epoch'])
        assert_raises(Que::DualWrite::FencedOut) { writer.call }
        assert_equal 0, Status.output_count(@old), 'no output from the fenced owner'
        refute_equal 'succeeded', Status.job_on(@old, gid)['status']
      end

      # --- Lease expiry: no loss, no double execution ----------------------

      def test_expired_lease_is_reclaimed_but_not_duplicated
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'lease', primary: @old)
        # Simulate a dead worker: mark leased with an already-expired lease.
        @old.with do |c|
          c.exec_params(
            "UPDATE que_ha.ha_jobs SET status='leased', leased_by='zombie', " \
            'leased_at=now()-interval \'2 minutes\', lease_expires=now()-interval \'1 minute\' ' \
            'WHERE global_id=$1', [gid]
          )
        end
        handler, invocations, = build_handler
        worker = worker_for(@old, handler)
        assert_equal 1, worker.tick, 'expired lease is reclaimed'
        assert_equal 1, total_outputs
        assert_equal [gid], drain_queue(invocations)
      end

      def test_valid_lease_blocks_second_worker
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'validlease', primary: @old)
        @old.with do |c|
          c.exec_params(
            "UPDATE que_ha.ha_jobs SET status='leased', leased_by='busy', " \
            'lease_expires=now()+interval \'10 minutes\' WHERE global_id=$1', [gid]
          )
        end
        handler, = build_handler
        worker = worker_for(@old, handler)
        assert_equal 0, worker.tick, 'a live lease cannot be stolen'
        assert_equal 0, total_outputs
      end

      # --- Late NOTIFY is only a hint --------------------------------------

      def test_late_notify_with_colliding_local_id_is_harmless
        # Two jobs share local_seq = 1 but originate on different nodes - the
        # exact collision in the brief. Both are processed, never twice.
        old_gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'late-old', primary: @old)
        assert_equal 1, Identity.local_of(old_gid)
        # Force the second onto the new node with the same local sequence.
        new_gid = Identity.encode(2, 1)
        @new.with do |c|
          c.exec_params(
            'INSERT INTO que_ha.ha_jobs (global_id, origin_node, local_seq, owner_node, idem_key, job_class) ' \
            'VALUES ($1,2,1,2,$2,$3)',
            [new_gid, 'late-new', 'DemoJob']
          )
        end
        assert_equal Identity.local_of(old_gid), Identity.local_of(new_gid)

        handler, = build_handler
        workers = [@old, @new].map { |n| worker_for(n, handler) }
        drain(workers)
        # A stale/late notification only wakes the loop; the authoritative rows
        # decide. Nothing is executed twice and outputs stay correct.
        assert_equal 2, total_outputs
        assert_equal 'succeeded', Status.job_on(@old, old_gid)['status']
        assert_equal 'succeeded', Status.job_on(@new, new_gid)['status']
      end

      def test_notify_payload_carries_global_identity_not_bare_local_id
        @old.with do |c|
          c.exec("LISTEN que_ha_wakeup")
          @producer.enqueue(job_class: 'DemoJob', idem_key: 'payload')
          payload = nil
          c.wait_for_notify(2) { |_ch, _pid, raw| payload = JSON.parse(raw) }
          refute_nil payload
          assert payload.key?('global_id')
          assert payload.key?('origin_node')
          assert_equal 'job_available', payload['message_type']
        end
      end

      # --- Latency ----------------------------------------------------------

      def test_healthy_job_picked_up_under_500ms
        handler, = build_handler
        workers = [@old, @new].map { |n| worker_for(n, handler) }
        workers.each(&:start)
        sleep(0.2) # let listeners attach
        started = Time.now
        gid = @producer.enqueue(job_class: 'DemoJob', idem_key: 'latency')
        deadline = Time.now + 2
        node = @cluster.node_by_id(Identity.origin_of(gid))
        loop do
          break if Status.job_on(node, gid)['status'] == 'succeeded'
          flunk 'job not processed in time' if Time.now > deadline
          sleep(0.01)
        end
        elapsed = Time.now - started
        workers.each(&:stop)
        assert elapsed < 0.5, "expected <500ms, got #{(elapsed * 1000).round}ms"
      end

      private

      def drain_queue(queue)
        items = []
        items << queue.pop until queue.empty?
        items
      end
    end
  end
end
