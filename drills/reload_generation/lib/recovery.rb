# frozen_string_literal: true

require_relative "fake_client"

module ReloadDrill
  # Read-only diagnostics over the real ConnectionPool / TimedStack internals.
  # The drill uses the public API for all state changes; these readers only make
  # the internal gate state observable in the log.
  module PoolDiagnostics
    module_function

    def stack(pool)
      pool.instance_variable_get(:@available)
    end

    def shutdown_block_present?(pool)
      !stack(pool).instance_variable_get(:@shutdown_block).nil?
    end

    def created_count(pool)
      stack(pool).instance_variable_get(:@created)
    end

    def queued_entries(pool)
      stack(pool).instance_variable_get(:@que)
    end

    def idle_client_ids(pool)
      queued_entries(pool).map { |entry| entry.first.id }
    end

    def idle_generations(pool)
      queued_entries(pool).map { |entry| entry.first.generation }
    end
  end

  # Fault plan for the FIRST reload round: the callback succeeds for the first
  # +raise_on_call - 1+ idle objects and raises on invocation +raise_on_call+,
  # before touching that object's close (simulating a crashing cleanup hook).
  class CleanupFault
    attr_reader :raise_on_call, :message, :calls

    def initialize(raise_on_call:, message:)
      @raise_on_call = raise_on_call
      @message = message
      @calls = 0
      @mutex = Mutex.new
    end

    def next_call_no
      @mutex.synchronize { @calls += 1 }
    end
  end

  # The exact cleanup block the on-call passes to +ConnectionPool#reload+.
  class RoundOneCleanup
    def initialize(fault:, log:, scenario:)
      @fault = fault
      @log = log
      @scenario = scenario
    end

    def call(conn)
      call_no = @fault.next_call_no
      @log.event("CLEANUP_INVOKE", scenario: @scenario, round: 1,
                call_no: call_no, client_id: conn.id, gen: conn.generation)

      if call_no == @fault.raise_on_call
        @log.event("CLEANUP_FAULT_RAISED", scenario: @scenario, round: 1,
                  call_no: call_no, client_id: conn.id,
                  fault: "injected-callback-crash-before-close",
                  error_class: CleanupCallbackError.name, message: @fault.message)
        raise CleanupCallbackError, @fault.message
      end

      conn.close!(reason: "first-round reload cleanup", source: "oncall-reload-block")
      @log.event("CLEANUP_CALLBACK_CLOSED", scenario: @scenario, round: 1,
                call_no: call_no, client_id: conn.id)
    end
  end

  # At every checkout for new jobs, verify the client's adopted config
  # generation equals the currently opened generation. A mismatch is refused
  # and handed to quarantine (discard + idempotent finalize), never to the job.
  class GenerationGuard
    def initialize(config:, log:)
      @config = config
      @log = log
    end

    def check!(conn, scenario:, job_id:)
      expected = @config.current.generation
      if conn.generation == expected
        @log.event("GENERATION_GUARD_OK", scenario: scenario, job: job_id,
                  client_id: conn.id, gen: conn.generation, expected_gen: expected)
        conn
      else
        @log.event("GENERATION_GUARD_REFUSE", scenario: scenario, job: job_id,
                  client_id: conn.id, gen: conn.generation,
                  expected_gen: expected, action: "refuse-and-quarantine")
        raise GenerationMismatch,
              "refuse #{conn.id} (gen#{conn.generation}) for job #{job_id} expecting gen#{expected}"
      end
    end
  end

  # Executes the documented recovery runbook against the real pool.
  class RecoveryCoordinator
    attr_reader :pool, :config, :ledger, :leases, :log, :scenario

    def initialize(pool:, config:, ledger:, leases:, log:, scenario:)
      @pool = pool
      @config = config
      @ledger = ledger
      @leases = leases
      @log = log
      @scenario = scenario
      @step_no = 0
    end

    # R1: record the failed first round instead of letting the exception vanish.
    def diagnose_failure(error, fault)
      step("R1_capture_failed_round", status: "recorded",
           error_class: error&.class&.name, message: error&.message,
           cleanup_invocations: fault.calls,
           gate_block_stuck: PoolDiagnostics.shutdown_block_present?(@pool))
    end

    # R2: reconcile the ledger into the three recovery classes.
    def inventory(old_generation)
      old_clients = ledger.by_generation(old_generation)
      active_leases = leases.active_entries
      leased_ids = active_leases.keys

      already_cleaned = old_clients.select(&:closed?).map(&:id).sort
      leased_crossing = active_leases.map { |client_id, thread| { client_id: client_id, thread: thread } }
      finalizable_idle = old_clients
        .select { |client| client.open? && !leased_ids.include?(client.id) }
        .map(&:id).sort
      must_not_issue = old_clients.map(&:id).sort

      classification = {
        old_generation: old_generation,
        already_cleaned: already_cleaned,
        finalizable_idle: finalizable_idle,
        leased_crossing: leased_crossing,
        must_not_issue: must_not_issue
      }

      log.event("INVENTORY_CLASSIFICATION", scenario: scenario,
                old_generation: old_generation,
                already_cleaned: already_cleaned,
                finalizable_idle: finalizable_idle,
                leased_crossing: leased_crossing,
                must_not_issue: must_not_issue)
      step("R2_classify_old_resources", status: "classified",
           already_cleaned_size: already_cleaned.size,
           finalizable_idle_size: finalizable_idle.size,
           leased_crossing_size: leased_crossing.size,
           must_not_issue_size: must_not_issue.size)
      classification
    end

    # R3: finish the interrupted cleanup for every open old object that is not
    # held by a thread. Ledger idempotency makes this safe to repeat.
    def finalize_idle_old(classification)
      classification[:finalizable_idle].each do |client_id|
        client = ledger[client_id]
        ledger.finalize!(client,
                         reason: "recovery closes object whose round-1 callback crashed",
                         source: "recovery-ledger-sweep-R3")
      end
      step("R3_finalize_remaining_idle_old", status: "done",
           finalized_ids: classification[:finalizable_idle])
    end

    # R3b: re-run the sweep over every non-leased old object (including the
    # two already closed in round 1). At-least-once recovery retries must be
    # safe: the ledger/FakeClient idempotency guard must report no new close.
    def verify_idempotent_retry!(classification)
      retry_ids = (classification[:already_cleaned] + classification[:finalizable_idle]).uniq.sort
      results = retry_ids.map do |client_id|
        performed = ledger.finalize!(ledger[client_id],
                                      reason: "recovery retry probe (at-least-once sweep)",
                                      source: "recovery-retry-idempotency-probe-R3b")
        { client_id: client_id, close_performed: performed }
      end
      double_close = results.select { |result| result[:close_performed] }
      step("R3b_idempotent_retry_probe", status: double_close.empty? ? "safe" : "DOUBLE_CLOSE",
           retried_ids: retry_ids, double_close_ids: double_close.map { |r| r[:client_id] })
      raise InvariantViolation, "idempotency probe performed a second close: #{double_close}" unless double_close.empty?

      results
    end

    # R4: drive the real pool through a completing reload with a safe,
    # idempotent cleanup block. In the shipped gem a raising reload callback
    # leaves TimedStack#@shutdown_block installed (reload reset is skipped);
    # this call replaces/drains it and clears the checkout gate. It also drains
    # anything still sitting in the idle stack.
    def clear_reload_gate!
      before = PoolDiagnostics.shutdown_block_present?(@pool)
      step("R4_clear_reload_gate", status: "start", shutdown_block_present_before: before)

      drained = 0
      @pool.reload do |conn|
        drained += 1
        ledger.finalize!(conn,
                         reason: "recovery reload drain: idempotent close",
                         source: "recovery-reload-drain-R4")
      end

      after = PoolDiagnostics.shutdown_block_present?(@pool)
      log.event("RECOVERY_RELOAD_DRAIN", scenario: scenario, drained_from_stack: drained)
      step("R4_clear_reload_gate", status: after ? "still-blocked" : "cleared",
           shutdown_block_present_after: after, drained_from_stack: drained)
      raise InvariantViolation, "recovery reload did not clear the shutdown gate" if after

      true
    end

    # R5 action invoked on the old lease holder thread via
    # +pool.discard_current_connection+; the lease is finalized exactly once
    # and never pushed back into the stack.
    def finalize_crossing_lease(client)
      leases.release(client)
      ledger.finalize!(client,
                       reason: "last old lease returned: discard and close, never requeue",
                       source: "old-lease-discard-return-R5")
    end

    # Final audit of the invariants the drill exists to prove. Only use events
    # after +cutover_seq+ (the CONFIG_ADVANCE event) count toward the
    # "no old generation serves new jobs" check; pre-cutover work on the
    # crossing lease and warm-up connections is expected and logged.
    def audit!(expected_generation, cutover_seq: 0)
      checks = []
      add_check = lambda do |name, passed, detail|
        checks << { name: name, passed: ! !passed, detail: detail }
        log.event("INVARIANT_CHECK", scenario: scenario, check: name,
                  passed: ! !passed, detail: detail)
      end

      old_clients = ledger.by_generation(1)
      add_check.call("all_gen1_clients_closed", old_clients.all?(&:closed?),
                     old_clients.map { |c| "#{c.id}:#{c.closed? ? 'closed' : 'OPEN'}" })
      add_check.call("no_double_cleanup_on_gen1", old_clients.all? { |c| c.close_count == 1 },
                     old_clients.map { |c| "#{c.id}=>close_count=#{c.close_count}" })

      queued_gens = PoolDiagnostics.idle_generations(@pool)
      add_check.call("idle_queue_contains_only_current_generation",
                     queued_gens.all? { |gen| gen == expected_generation },
                     queued_gens.map { |gen| "gen#{gen}" })

      post_cutover_old_uses = log.events_named("CLIENT_USE", scenario: scenario)
                                 .select { |ev| ev[:seq] > cutover_seq && ev[:gen] != expected_generation }
      add_check.call("no_old_generation_use_after_cutover", post_cutover_old_uses.empty?,
                     post_cutover_old_uses.map { |ev| "#{ev[:client_id]}@seq#{ev[:seq]}" })

      active = leases.active_entries
      add_check.call("no_lease_left_registered", active.empty?, active)

      failed = checks.reject { |check| check[:passed] }
      raise InvariantViolation, "invariant audit failed: #{failed.map { |c| c[:name] }.join(', ')}" unless failed.empty?

      checks
    end

    private

    def step(name, status:, **detail)
      @step_no += 1
      log.event("RECOVERY_STEP", scenario: scenario, step_no: @step_no,
                step: name, status: status, **detail)
    end
  end

  # Performs a real checkout for a new job with generation guarding. If the
  # guard rejects an old-generation connection, the connection is routed through
  # the pool's supported discard path (closed once via the ledger) and the
  # borrow is retried.
  class GuardedBorrow
    MAX_ATTEMPTS = 8

    def initialize(pool:, guard:, ledger:, log:, scenario:)
      @pool = pool
      @guard = guard
      @ledger = ledger
      @log = log
      @scenario = scenario
    end

    def call(job_id:, action:)
      attempts = 0
      loop do
        attempts += 1
        raise InvariantViolation, "guard retry exhausted for #{job_id}" if attempts > MAX_ATTEMPTS

        conn = @pool.checkout
        @log.event("BORROW", scenario: @scenario, job: job_id,
                  client_id: conn.id, gen: conn.generation, attempt: attempts,
                  route: "checkout")

        begin
          @guard.check!(conn, scenario: @scenario, job_id: job_id)
        rescue GenerationMismatch
          @pool.discard_current_connection do |bad|
            @ledger.finalize!(bad,
                             reason: "generation guard refused old connection",
                             source: "generation-guard-quarantine")
          end
          @pool.checkin
          @log.event("GUARD_QUARANTINE_CHECKIN", scenario: @scenario, job: job_id,
                    client_id: conn.id, gen: conn.generation, attempt: attempts,
                    route: "discard")
          next
        end

        result = conn.query(action)
        @log.event("NEW_JOB_WORK", scenario: @scenario, job: job_id,
                  client_id: conn.id, gen: conn.generation, result: result)
        @pool.checkin
        @log.event("RETURN", scenario: @scenario, job: job_id,
                  client_id: conn.id, gen: conn.generation, route: "queue")
        return { client: conn, result: result, attempts: attempts }
      end
    end
  end
end
