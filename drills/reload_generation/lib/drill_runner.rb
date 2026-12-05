# frozen_string_literal: true

require_relative "recovery"

module ReloadDrill
  # One isolated failure-and-recovery world: its own pool, config switch,
  # ledger and event scenario tag.
  class Scenario
    OLD_GENERATION = 1
    NEW_GENERATION = 2

    attr_reader :name, :ordering, :log, :config, :ledger, :leases, :pool,
                :coordinator, :guard, :borrow, :checks, :cutover_seq

    def initialize(name:, ordering:, log:, size: 4, id_prefix: nil)
      @name = name
      @ordering = ordering
      @log = log
      @size = size
      @config = ConfigSwitch.new
      @ledger = ClientLedger.new(log: log, id_prefix: id_prefix || name.split("-").first.upcase,
                                 scenario: name)
      @leases = LeaseRegistry.new(log: log, scenario: name)
      @pool = ConnectionPool.new(size: size, timeout: 2,
                                 auto_reload_after_fork: false,
                                 name: "drill-#{name}") do
        current = config.current
        ledger.register(generation: current.generation, endpoint: current.endpoint)
      end
      @coordinator = RecoveryCoordinator.new(pool: @pool, config: @config,
                                            ledger: @ledger, leases: @leases,
                                            log: log, scenario: name)
      @guard = GenerationGuard.new(config: @config, log: log)
      @borrow = GuardedBorrow.new(pool: @pool, guard: @guard, ledger: @ledger,
                                 log: log, scenario: name)
      @checks = []
      @holder_thread = nil
      @holder_release = nil
      @holder_done = nil
      @holder_info = nil
      @round1_error = nil
      @fault = nil
      @gate_stuck_after_failure = nil
      @post_failure_refusal = nil
    end

    # Builds the required topology with deterministic handshakes:
    #   * one dedicated thread checks out OLD-001 first and keeps the lease
    #     across the generation change (the "crossing lease");
    #   * three warm threads concurrently create OLD-002..OLD-004, hold them
    #     until all three are checked out, then return them as idle old conns.
    def build_initial_topology!
      @holder_release = Queue.new
      @holder_done = Queue.new
      holder_ready = Queue.new

      @holder_thread = Thread.new do
        Thread.current.name = "#{@name}/old-lease-holder"
        begin
          conn = @pool.checkout
          @holder_conn = conn
          @leases.acquire(conn, Thread.current.name)
          @log.event("BORROW", scenario: @name, job: "cross-generation-lease",
                    client_id: conn.id, gen: conn.generation, route: "checkout",
                    holder: true)
          conn.query("in-flight-old-job-before-reload")
          holder_ready << { client_id: conn.id, gen: conn.generation }

          wait_for_signal(@holder_release, "holder release")

          # Recovery policy R5: mark this crossing lease for discard so the
          # real checkin path closes it via the ledger instead of re-queuing.
          @pool.discard_current_connection do |discarded|
            @coordinator.finalize_crossing_lease(discarded)
          end
          @pool.checkin
          @log.event("RETURN", scenario: @name, job: "cross-generation-lease",
                    client_id: conn.id, gen: conn.generation,
                    route: "discard", close_count: conn.close_count,
                    closed: conn.closed?)
          @holder_done << { client_id: conn.id, close_count: conn.close_count,
                            closed: conn.closed? }
        rescue => e
          @holder_done << { error: "#{e.class}: #{e.message}",
                            backtrace: e.backtrace&.first(4) }
        end
      end

      @holder_info = pop!(holder_ready, "holder ready")
      @log.event("TOPOLOGY_HOLDER_READY", scenario: @name,
                holder_client: @holder_info[:client_id], gen: @holder_info[:gen])

      ready_queues = []
      release_queues = []
      done_queues = []
      warm_threads = 3.times.map do |index|
        ready = Queue.new
        release = Queue.new
        done = Queue.new
        ready_queues << ready
        release_queues << release
        done_queues << done
        Thread.new do
          Thread.current.name = "#{@name}/warm-idle-#{index + 1}"
          conn = @pool.checkout
          @log.event("BORROW", scenario: @name, job: "warmup-#{index + 1}",
                    client_id: conn.id, gen: conn.generation, route: "checkout")
          conn.query("warmup-before-reload-#{index + 1}")
          ready << conn.id
          wait_for_signal(release, "warm release #{index + 1}")
          @pool.checkin
          @log.event("RETURN", scenario: @name, job: "warmup-#{index + 1}",
                    client_id: conn.id, gen: conn.generation, route: "queue")
          done << conn.id
        end
      end

      warm_checked_out = ready_queues.map { |queue| pop!(queue, "warm ready") }
      @log.event("TOPOLOGY_WARM_ALL_CHECKED_OUT", scenario: @name,
                warm_client_ids: warm_checked_out.sort)

      release_queues.each { |queue| queue << :go }
      warm_returned = done_queues.map { |queue| pop!(queue, "warm done") }
      warm_threads.each(&:join)

      @log.event("TOPOLOGY_READY", scenario: @name,
                idle_client_ids: PoolDiagnostics.idle_client_ids(@pool).sort,
                leased_client_id: @holder_info[:client_id],
                created_count: PoolDiagnostics.created_count(@pool),
                pool_idle: @pool.idle, pool_available: @pool.available)
      { warm_returned: warm_returned }
    end

    # The on-call action: real ConnectionPool#reload with the faulty callback.
    def run_first_round!
      @fault = CleanupFault.new(
        raise_on_call: 3,
        message: "injected cleanup callback failure after two idle objects closed"
      )
      cleanup = RoundOneCleanup.new(fault: @fault, log: @log, scenario: @name)
      @log.event("RELOAD_CALL_START", scenario: @name, method: "ConnectionPool#reload",
                pool_size: @pool.size, cleanup: "on-call close callback + injected fault")

      begin
        @pool.reload { |conn| cleanup.call(conn) }
      rescue CleanupCallbackError => e
        @round1_error = e
      end

      @log.event("RELOAD_CALL_FAILED", scenario: @name,
                error_class: @round1_error&.class&.name,
                message: @round1_error&.message,
                backtrace: @round1_error&.backtrace&.first(4))
      @log.event("GATE_DIAGNOSTIC_AFTER_FAILURE", scenario: @name,
                shutdown_block_present: PoolDiagnostics.shutdown_block_present?(@pool),
                idle: @pool.idle, available: @pool.available,
                created_count: PoolDiagnostics.created_count(@pool))
      @gate_stuck_after_failure = PoolDiagnostics.shutdown_block_present?(@pool)

      @post_failure_refusal = nil
      begin
        @pool.checkout(timeout: 0)
      rescue => e
        @post_failure_refusal = e
        @log.event("POST_FAILURE_BORROW_REFUSED", scenario: @name,
                  error_class: e.class.name, message: e.message)
      end

      record_check("round1_cleanup_raised_after_some_idle_closed",
                   @round1_error.is_a?(CleanupCallbackError) && @fault.calls == 3,
                   "error=#{@round1_error&.class&.name} cleanup_invocations=#{@fault.calls}")
      record_check("stock_reload_gate_left_stuck_after_raising_callback",
                   @gate_stuck_after_failure == true,
                   "shutdown_block_present=#{@gate_stuck_after_failure}")
      record_check("new_borrow_refused_while_gate_stuck",
                   @post_failure_refusal.is_a?(ConnectionPool::PoolShuttingDownError),
                   @post_failure_refusal&.class&.name)
    end

    # Recovery R1-R4 shared by both orderings. The crossing lease (R5) is
    # released by the scenario at the point that ordering requires.
    def recover_idle_and_gate!
      coordinator.diagnose_failure(@round1_error, @fault)
      classification = coordinator.inventory(OLD_GENERATION)
      coordinator.finalize_idle_old(classification)
      retry_results = coordinator.verify_idempotent_retry!(classification)
      retried_ids = classification[:already_cleaned] + classification[:finalizable_idle]
      record_check("recovery_sweep_retry_is_idempotent",
                  retry_results.none? { |result| result[:close_performed] } &&
                    retried_ids.all? { |id| ledger[id].close_count == 1 },
                  retried_ids.map { |id| "#{id}=>close_count=#{ledger[id].close_count}" })
      coordinator.clear_reload_gate!
      classification
    end

    # Ordering A: recovery reconciles idle old resources, new config is opened
    # and the FIRST post-recovery borrow is served on gen2 while the last old
    # lease is still held; the lease returns afterwards.
    def run_borrow_first!
      build_initial_topology!
      run_first_round!
      recover_idle_and_gate!

      gate_note = "service-gate: idle old reconciled + crossing lease bound to discard; first borrow precedes last old lease return"
      open_new_config!(gate_note)

      first_job = borrow.call(job_id: "new-job-1", action: "ordering-A-first-borrow-after-recovery")
      record_check("A_first_borrow_adopts_gen2", first_job[:client].generation == NEW_GENERATION,
                   "#{first_job[:client].id} gen#{first_job[:client].generation}")
      second_job = borrow.call(job_id: "new-job-2", action: "ordering-A-reuse-gen2-idle")
      record_check("A_second_borrow_reuses_gen2", second_job[:client].generation == NEW_GENERATION,
                   "#{second_job[:client].id} gen#{second_job[:client].generation}")

      release_last_old_lease!
      assert_holder_result!(expected_client_id: @holder_info[:client_id])

      checks.concat(coordinator.audit!(NEW_GENERATION, cutover_seq: @cutover_seq))
      markers = ordering_markers
      record_ordering_check(markers, expected: :borrow_before_return)
      finalize_world!
      build_report(ordering: "borrow_after_recovery_before_last_old_return",
                   markers: markers)
    end

    # Ordering B: after the failed round and idle reconciliation, the LAST old
    # lease is returned and finalized first; only then is the new config opened
    # and the first post-recovery borrow served.
    def run_return_first!
      build_initial_topology!
      run_first_round!
      recover_idle_and_gate!

      release_last_old_lease!
      assert_holder_result!(expected_client_id: @holder_info[:client_id])
      @log.event("LAST_OLD_LEASE_TERMINAL_BEFORE_CUTOVER", scenario: @name,
                client_id: @holder_info[:client_id])

      gate_note = "reclamation-gate: every gen1 object closed; last old lease returned before first borrow"
      open_new_config!(gate_note)

      first_job = borrow.call(job_id: "new-job-1", action: "ordering-B-first-borrow-after-recovery")
      record_check("B_first_borrow_adopts_gen2", first_job[:client].generation == NEW_GENERATION,
                   "#{first_job[:client].id} gen#{first_job[:client].generation}")
      second_job = borrow.call(job_id: "new-job-2", action: "ordering-B-reuse-gen2-idle")
      record_check("B_second_borrow_reuses_gen2", second_job[:client].generation == NEW_GENERATION,
                   "#{second_job[:client].id} gen#{second_job[:client].generation}")

      checks.concat(coordinator.audit!(NEW_GENERATION, cutover_seq: @cutover_seq))
      markers = ordering_markers
      record_ordering_check(markers, expected: :return_before_borrow)
      finalize_world!
      build_report(ordering: "last_old_lease_return_before_first_borrow",
                   markers: markers)
    end

    # Guard self-test: inject a live gen1 client into the idle stack after
    # cutover (the failure mode a naive late-return would cause) and prove the
    # generation guard refuses + quarantines it before any job touches it.
    def run_guard_self_test!
      @log.event("SCENARIO_GUARD_START", scenario: @name,
                purpose: "poisoned idle old connection must be refused and quarantined")

      poisoned = ledger.register(generation: OLD_GENERATION, endpoint: config.current.endpoint)
      PoolDiagnostics.stack(pool).push(poisoned)
      @log.event("POISON_OLD_INJECTED", scenario: @name, client_id: poisoned.id,
                gen: poisoned.generation, note: "simulates an old lease wrongly re-queued after cutover")

      open_new_config!("guard-self-test: generation guard must reject any queued gen1")

      job = borrow.call(job_id: "guard-self-test-job", action: "must-not-receive-old-generation")

      refuse_ev = log.events_named("GENERATION_GUARD_REFUSE", scenario: name).last
      quarantine_ev = log.events_named("GUARD_QUARANTINE_CHECKIN", scenario: name).last
      record_check("C_guard_refused_poisoned_old", !refuse_ev.nil? && refuse_ev[:client_id] == poisoned.id,
                   refuse_ev ? "#{refuse_ev[:client_id]} gen#{refuse_ev[:gen]} refused" : "no refuse event")
      record_check("C_poisoned_quarantined_via_discard", !quarantine_ev.nil? && quarantine_ev[:client_id] == poisoned.id,
                   quarantine_ev ? "quarantined #{quarantine_ev[:client_id]}" : "no quarantine event")
      record_check("C_poisoned_closed_exactly_once", poisoned.closed? && poisoned.close_count == 1,
                   "#{poisoned.id} closed=#{poisoned.closed?} close_count=#{poisoned.close_count}")
      record_check("C_job_ran_on_new_generation", job[:client].generation == NEW_GENERATION && job[:client].id != poisoned.id,
                   "job client=#{job[:client].id} gen#{job[:client].generation} attempts=#{job[:attempts]}")
      queued_gens = PoolDiagnostics.idle_generations(pool)
      record_check("C_queue_only_gen2", queued_gens.all? { |gen| gen == NEW_GENERATION },
                   queued_gens.map { |gen| "gen#{gen}" })

      checks.concat(coordinator.audit!(NEW_GENERATION, cutover_seq: @cutover_seq))

      finalize_world!
      markers = {
        poison_refuse_seq: refuse_ev&.dig(:seq),
        quarantine_seq: quarantine_ev&.dig(:seq),
        gen2_job_borrow_seq: log.events_named("BORROW", scenario: name)
                              .select { |ev| ev[:gen] == NEW_GENERATION }.first&.dig(:seq)
      }
      build_report(ordering: "generation-guard-quarantine-self-test", markers: markers)
    end

    private

    def open_new_config!(gate_note)
      config.advance!(generation: NEW_GENERATION, version: "cfg-v2-new",
                     endpoint: "new-config-db.local:5432", log: log, gate: gate_note,
                     scenario: name)
      @cutover_seq = log.first_seq("CONFIG_ADVANCE", scenario: name)
      log.event("SAFETY_GATE_EVALUATED", scenario: name, gate_seq: @cutover_seq,
                new_config_generation: NEW_GENERATION, open: true, basis: gate_note)
    end

    def release_last_old_lease!
      log.event("OLD_LEASE_RELEASE_SIGNAL", scenario: name,
                client_id: @holder_info[:client_id])
      @holder_release << :release
    end

    def assert_holder_result!(expected_client_id:)
      result = pop!(@holder_done, "holder done")
      if result[:error]
        raise InvariantViolation, "holder thread failed: #{result[:error]} (#{result[:backtrace]&.join(' | ')})"
      end
      record_check("holder_returned_expected_old_client", result[:client_id] == expected_client_id,
                   "returned=#{result[:client_id]} expected=#{expected_client_id}")
      record_check("last_old_lease_closed_exactly_once", result[:closed] && result[:close_count] == 1,
                   "#{result[:client_id]} closed=#{result[:closed]} close_count=#{result[:close_count]}")
      @holder_thread.join(5)
      raise InvariantViolation, "holder thread did not exit" if @holder_thread&.alive?
    end

    def ordering_markers
      first_new_borrow = log.events.find do |ev|
        ev[:event] == "BORROW" && ev[:scenario] == name && ev[:job] == "new-job-1"
      end
      last_old_return = log.events.find do |ev|
        ev[:event] == "RETURN" && ev[:scenario] == name && ev[:job] == "cross-generation-lease"
      end
      {
        first_new_borrow_seq: first_new_borrow&.dig(:seq),
        first_new_borrow_client: first_new_borrow&.dig(:client_id),
        first_new_borrow_gen: first_new_borrow&.dig(:gen),
        last_old_return_seq: last_old_return&.dig(:seq),
        last_old_return_client: last_old_return&.dig(:client_id),
        config_advance_seq: @cutover_seq
      }
    end

    def record_ordering_check(markers, expected:)
      borrow_seq = markers[:first_new_borrow_seq]
      return_seq = markers[:last_old_return_seq]
      ok = if expected == :borrow_before_return
             borrow_seq && return_seq && borrow_seq < return_seq
           else
             borrow_seq && return_seq && return_seq < borrow_seq
           end
      label = expected == :borrow_before_return ? "ordering_A_borrow_precedes_last_return" : "ordering_B_last_return_precedes_borrow"
      record_check(label, ok, "borrow_seq=#{borrow_seq} return_seq=#{return_seq}")
    end

    def record_check(name, passed, detail)
      check = { name: name, passed: ! !passed, detail: detail.to_s }
      @checks << check
      log.event("DRILL_ASSERTION", scenario: @name, check: name,
                passed: ! !passed, detail: detail.to_s)
      raise InvariantViolation, "assertion failed: #{name} (#{detail})" unless passed
    end

    def finalize_world!
      @pool.shutdown do |conn|
        ledger.finalize!(conn, reason: "drill teardown: close remaining (new-gen idle) connections",
                         source: "teardown-shutdown")
      end
      log.event("SCENARIO_TEARDOWN_COMPLETE", scenario: name)
    rescue => e
      log.event("TEARDOWN_ERROR", scenario: name, error_class: e.class.name, message: e.message)
    end

    def build_report(ordering:, markers:)
      failed = @checks.reject { |check| check[:passed] }
      {
        name: name,
        ordering: ordering,
        passed: failed.empty?,
        markers: markers,
        checks: @checks,
        ledger_clients: ledger.all.map { |client|
          { id: client.id, generation: client.generation,
            closed: client.closed?, close_count: client.close_count,
            use_count: client.use_count }
        }
      }
    end

    def pop!(queue, what)
      value = queue.pop(timeout: 20)
      raise InvariantViolation, "timed out waiting for #{what}" if value.nil?
      value
    end

    def wait_for_signal(queue, what)
      value = queue.pop(timeout: 20)
      raise InvariantViolation, "timed out waiting for signal: #{what}" if value.nil?
      value
    end
  end

  # Runs all three drill scenarios against fresh worlds and writes the report.
  class Runner
    def initialize(log_dir:, echo: true)
      @log = EventLog.new(log_dir: log_dir, echo: echo)
    end

    def run!
      Thread.current.name = "runner-main"
      @log.event("RUN_START", run_id: @log.run_id, ruby: RUBY_VERSION,
                platform: RUBY_PLATFORM, gem: "connection_pool #{ConnectionPool::VERSION}",
                scenarios: %w[A-borrow-first B-return-first C-guard-self-test])

      results = []
      results << run_scenario("A-borrow-first", "borrow_after_recovery_before_last_old_return") do
        Scenario.new(name: "A-borrow-first", ordering: :borrow_first, log: @log).run_borrow_first!
      end
      results << run_scenario("B-return-first", "last_old_lease_return_before_first_borrow") do
        Scenario.new(name: "B-return-first", ordering: :return_first, log: @log).run_return_first!
      end
      results << run_scenario("C-guard-self-test", "generation-guard-quarantine") do
        Scenario.new(name: "C-guard-self-test", ordering: :guard, log: @log,
                    size: 2, id_prefix: "G").run_guard_self_test!
      end

      all_passed = results.all? { |result| result[:passed] }
      report = {
        run_id: @log.run_id,
        finished_at: Time.now.iso8601(3),
        ruby: RUBY_VERSION,
        platform: RUBY_PLATFORM,
        connection_pool_version: ConnectionPool::VERSION,
        all_passed: all_passed,
        safety_gate_conclusion: safety_conclusion(results),
        scenarios: results
      }
      @log.write_result(report)
      write_summary(report)
      @log.event("RUN_FINISH", all_passed: all_passed,
                passed_scenarios: results.count { |r| r[:passed] },
                total_scenarios: results.size,
                result_json: @log.result_path)
      @log.close
      report
    ensure
      @log&.close
    end

    private

    def run_scenario(name, ordering)
      @log.event("SCENARIO_START", scenario: name, ordering: ordering)
      scenario = nil
      report = nil
      begin
        scenario = yield
        report = scenario if scenario.is_a?(Hash)
      rescue => e
        @log.event("SCENARIO_ERROR", scenario: name, error_class: e.class.name,
                  message: e.message, backtrace: e.backtrace&.first(8))
        report = { name: name, ordering: ordering, passed: false,
                   error: "#{e.class}: #{e.message}",
                   backtrace: e.backtrace&.first(8), checks: [] }
      end
      @log.event("SCENARIO_VERDICT", scenario: name, passed: report[:passed],
                checks_total: report[:checks]&.size,
                checks_failed: report[:checks]&.count { |c| !c[:passed] })
      report
    end

    def safety_conclusion(results)
      a = results.find { |r| r[:name] == "A-borrow-first" }
      b = results.find { |r| r[:name] == "B-return-first" }
      c = results.find { |r| r[:name] == "C-guard-self-test" }
      return "drill failed; see drill-result.json" unless a&.dig(:passed) && b&.dig(:passed) && c&.dig(:passed)

      <<~TEXT.strip
        新配置(gen2)可安全开放的判据：(1) 第一轮清理异常已捕获并记录；
        (2) 台账把 gen1 对象分为已清理/待收尾/跨代租约三类且全部有终态处置；
        (3) 恢复 reload 成功清除 TimedStack 残留的 shutdown 闸门；
        (4) 配置代数指针推进到 gen2，所有新借用经 GenerationGuard 校验；
        (5) 跨代旧租约走 discard 归还路径，绝不重新入队。
        顺序 A 证明：空闲旧对象对账完成、最后一个旧租约仍在其他线程持有期间，
        即可对新作业开放 gen2（服务闸门），旧租约归还时恰好关闭一次；
        顺序 B 证明：若策略要求全部旧资源回收后再切流，则在最后一个旧租约归还并
        关闭后开放（回收闸门），首次借用仍只拿到 gen2。顺序 C 证明任何绕过归还
        策略而误入空闲栈的旧连接都会被守卫拒绝并隔离，不会发给新作业。
      TEXT
    end

    def write_summary(report)
      path = File.join(File.dirname(@log.result_path), "SUMMARY.txt")
      lines = []
      lines << "连接池换代失败与恢复演练 — 裁决摘要"
      lines << "run_id: #{report[:run_id]}  ruby: #{report[:ruby]}  connection_pool: #{report[:connection_pool_version]}"
      lines << "总体结论: #{report[:all_passed] ? "PASS（全部不变量成立）" : "FAIL（见 drill-result.json）"}"
      lines << ""
      report[:scenarios].each do |scenario|
        lines << "[#{scenario[:passed] ? "PASS" : "FAIL"}] #{scenario[:name]} (#{scenario[:ordering]})"
        scenario[:checks].each do |check|
          lines << "   - #{check[:passed] ? "OK  " : "BAD "} #{check[:name]} :: #{check[:detail]}"
        end
        if scenario[:markers]
          lines << "   markers: #{JSON.generate(scenario[:markers])}"
        end
        lines << ""
      end
      lines << report[:safety_gate_conclusion]
      File.write(path, lines.join("\n") + "\n")
    end
  end
end
