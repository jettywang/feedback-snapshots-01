# frozen_string_literal: true

require_relative "workflows"

module PoolLab
  # Timing-controlled drills for the two-pool circular-wait runbook.
  #
  # D0    single pool normal call (baseline, identity reuse)
  # D1a   opposite order pair crossing with safe `with` nesting -> pool timeouts
  # D1b   same crossing with raw manual borrow -> leaked first leases -> orphan recovery
  # D2    live cycle -> evidence-based victim cancel -> cleanup -> survivor succeeds
  # D2b   prompt cancel at a workflow boundary inside the held block
  # D3    unified source->write ordering for both call classes -> full success
  module Drills
    module_function

    KEY_EVENTS = %i[
      lab_start scenario_note lease_acquired checkout_timeout lease_released
      task_finished recovery_decision recovery_action recovery_reclaim
    ].freeze

    def run_all(output_root:)
      FileUtils.rm_rf(File.join(output_root, "traces"))
      FileUtils.rm_rf(File.join(output_root, "decisions"))
      FileUtils.mkdir_p(File.join(output_root, "traces"))
      FileUtils.mkdir_p(File.join(output_root, "decisions"))
      results = {}
      results["D0"]    = drill_d0(output_root)
      results["D1a"]   = drill_d1a(output_root)
      results["D1b"]   = drill_d1b(output_root)
      results["D2"]    = drill_d2(output_root)
      results["D2b"]   = drill_d2b(output_root)
      results["D3"]    = drill_d3(output_root)

      results.each do |_key, result|
        File.write(File.join(output_root, "decisions", "#{result[:id]}.json"),
                   JSON.pretty_generate(result[:decision_artifacts] || { result: result[:summary] }))
      end
      Report.write_markdown(results, output_root)
      results
    end

    def new_ledger(id, output_root)
      Ledger.new(drill: id, output_root: output_root)
    end

    def pool_desc(pool)
      { name: pool.name, role: pool.role, size: pool.size, default_timeout_s: pool.default_timeout }
    end

    def make_pools(ledger, source_timeout: 1.0, write_timeout: 1.0, size: 1)
      source = LabPool.new(name: "source-pool", role: "source", size: size,
                           timeout: source_timeout, ledger: ledger)
      write = LabPool.new(name: "write-pool", role: "write", size: size,
                          timeout: write_timeout, ledger: ledger)
      ledger.record(:lab_start, pools: [pool_desc(source), pool_desc(write)])
      [source, write]
    end

    def spawn_task(ledger, task, &block)
      ledger.record(:thread_start, task: task)
      queue = Queue.new
      thread = Thread.new do
        begin
          block.call
          queue << { outcome: :ok }
        rescue Exception => error # rubocop:disable Lint/RescueException - drill must capture cancellation
          queue << { outcome: :failed, error_class: error.class.name,
                     message: error.message,
                     producing_pool: error.respond_to?(:producing_pool) ? error.producing_pool : nil }
        end
      end
      thread.name = task if thread.respond_to?(:name=)
      { thread: thread, queue: queue, task: task }
    end

    def finish_task(ledger, handle, wait_timeout: 10)
      result = handle[:queue].pop(timeout: wait_timeout)
      if result.nil?
        handle[:thread].kill
        result = { outcome: :join_timeout, error_class: "DrillJoinTimeout",
                   message: "task #{handle[:task]} did not finish within #{wait_timeout}s" }
      end
      ledger.record(:task_finished, task: handle[:task], **result)
      result
    end

    def wait_for_event(ledger, timeout: 3.0, &predicate)
      gate = Gate.new
      ledger.on_event { |event| gate.open! if predicate.call(event) }
      gate.wait(timeout: timeout)
    end

    def attempt_latch(ledger, task, pool)
      gate = Gate.new
      ledger.on_event do |event|
        gate.open! if event[:event] == :checkout_attempt && event[:task] == task && event[:pool] == pool
      end
      gate
    end

    def timeline_rows(ledger)
      ledger.events.select { |event| KEY_EVENTS.include?(event[:event]) }.map do |event|
        { seq: event[:seq], t: event[:t], task: event[:task], event: event[:event],
          pool: event[:pool], object_id: event[:object_id], reason: event[:reason],
          outcome: event[:outcome], error_class: event[:error_class],
          raised_by_pool: event[:raised_by_pool], message: event[:message] }
      end
    end

    def check(name, ok, expected, actual)
      { name: name, ok: !!ok, expected: expected, actual: actual }
    end

    def finalize(id, title, goal, ledger, checks, metrics:, decision_artifacts:, extra: {})
      ledger.record(:lab_end)
      ledger.close
      passed = checks.all? { |c| c[:ok] }
      { id: id, title: title, goal: goal, trace_path: ledger.path,
        timeline: timeline_rows(ledger), checks: checks, metrics: metrics,
        decision_artifacts: decision_artifacts.merge(passed: passed), passed: passed,
        summary: { id: id, title: title, passed: passed,
                   checks_total: checks.size, checks_passed: checks.count { |c| c[:ok] } }
        .merge(extra) }
    end

    def busy_metrics(ledger)
      source_iv = RecoveryAnalyzer.busy_intervals(ledger.events, "source-pool")
      write_iv = RecoveryAnalyzer.busy_intervals(ledger.events, "write-pool")
      { source_busy_intervals: source_iv, write_busy_intervals: write_iv,
        both_pools_busy_overlap_s: RecoveryAnalyzer.overlap_seconds(source_iv, write_iv) }
    end

    # D0 -----------------------------------------------------------------------
    def drill_d0(output_root)
      id = "D0_single_pool_ok"
      ledger = new_ledger(id, output_root)
      source = LabPool.new(name: "source-pool", role: "source", size: 1, timeout: 1.0, ledger: ledger)
      ledger.record(:scenario_note, scenario: "single pool normal call, sequential reuse")
      reused_ids = []

      handle1 = spawn_task(ledger, "D0-call-1") do
        source.borrow(task: "D0-call-1") do |connection|
          reused_ids << connection.id
          Workflows.step(ledger, "D0-call-1", source, connection, :source_read, "slice-1")
          connection.query("slice-1")
        end
      end
      outcome1 = finish_task(ledger, handle1)

      handle2 = spawn_task(ledger, "D0-call-2") do
        source.borrow(task: "D0-call-2") do |connection|
          reused_ids << connection.id
          Workflows.step(ledger, "D0-call-2", source, connection, :source_read, "slice-2")
          connection.query("slice-2")
        end
      end
      outcome2 = finish_task(ledger, handle2)

      decision = RecoveryAnalyzer.decide(ledger.events)
      cap = source.cap_snapshot
      checks = [
        check("两次单池调用均成功", outcome1[:outcome] == :ok && outcome2[:outcome] == :ok, "ok/ok",
              [outcome1[:outcome], outcome2[:outcome]]),
        check("归还后同一对象身份被复用", reused_ids == ["SOURCE-01", "SOURCE-01"], "SOURCE-01 x2", reused_ids),
        check("结束后剩余容量恢复为 1", cap[:available] == 1, { available: 1 }, cap),
        check("全程无超时", ledger.events.none? { |e| e[:event] == :checkout_timeout }, "0 timeouts",
              ledger.events.count { |e| e[:event] == :checkout_timeout }),
        check("分析器判定无残留", decision[:decision] == "none", "none", decision[:decision])
      ]
      finalize(id, "D0 单池正常调用（基线）", "保留单池正常调用路径，验证借用-使用-归还与身份复用",
               ledger, checks, metrics: busy_metrics(ledger),
               decision_artifacts: { final_decision: decision, outcomes: [outcome1, outcome2], reused_ids: reused_ids })
    end

    # D1a ----------------------------------------------------------------------
    def drill_d1a(output_root)
      id = "D1a_cross_safe_nested"
      ledger = new_ledger(id, output_root)
      source, write = make_pools(ledger, source_timeout: 1.0, write_timeout: 1.0)
      ledger.record(:scenario_note, scenario: "opposite orders cross; safe with-nesting; second borrow timeout 0.25s")

      a_first = Gate.new
      a_go = Gate.new
      b_first = Gate.new
      b_go = Gate.new
      a_waiting = attempt_latch(ledger, "RW-A", "write-pool")
      b_waiting = attempt_latch(ledger, "WR-B", "source-pool")

      handle_a = spawn_task(ledger, "RW-A") do
        Workflows.source_first_safe(task: "RW-A", source: source, write: write, ledger: ledger,
                                    hooks: { after_first: a_first, before_second: a_go },
                                    second_timeout: 0.25)
      end
      a_first.wait(timeout: 3.0)

      handle_b = spawn_task(ledger, "WR-B") do
        Workflows.write_first_safe(task: "WR-B", source: source, write: write, ledger: ledger,
                                   hooks: { after_first: b_first, before_second: b_go },
                                   second_timeout: 0.25)
      end
      b_first.wait(timeout: 3.0)

      parked_decision = RecoveryAnalyzer.decide(ledger.events)
      a_go.open!
      b_go.open!
      a_waiting.wait(timeout: 3.0)
      b_waiting.wait(timeout: 3.0)
      sleep 0.08

      peak_decision = RecoveryAnalyzer.decide(ledger.events)
      ledger.record(:recovery_decision, phase: "cycle-peak-observe", decision: peak_decision, applied: false)

      outcome_a = finish_task(ledger, handle_a, wait_timeout: 5)
      outcome_b = finish_task(ledger, handle_b, wait_timeout: 5)
      final_decision = RecoveryAnalyzer.decide(ledger.events)
      metrics = busy_metrics(ledger)

      timeout_events = ledger.events.select { |e| e[:event] == :checkout_timeout }
      timeout_attributions = timeout_events.map do |event|
        { task: event[:task], waited_pool: event[:pool], raised_by_pool: event[:raised_by_pool],
          message: event[:message] }
      end
      safe_acquires = ledger.events.count { |e| e[:event] == :lease_acquired && e[:style] == :with }
      safe_releases = ledger.events.count { |e| e[:event] == :lease_released }
      failed_cleanup = [["RW-A", outcome_a], ["WR-B", outcome_b]]
                       .select { |_, outcome| outcome[:outcome] == :failed }
                       .map do |task, _|
        { task: task,
          release_reasons: ledger.events.select { |e| e[:event] == :lease_released && e[:task] == task }
                                 .map { |e| e[:reason] } }
      end

      checks = [
        check("峰值台账重建出二元环 RW-A<->WR-B",
              peak_decision[:decision] == "cancel_victim" && peak_decision[:cycle].include?("RW-A") &&
                peak_decision[:cycle].include?("WR-B"),
              "cancel_victim cycle含 RW-A/WR-B", peak_decision[:decision]),
        check("峰值环证据绑定对象身份与实际取用时间",
              peak_decision[:evidence_edges].any? { |e| e[:object_id] == "SOURCE-01" } &&
                peak_decision[:evidence_edges].any? { |e| e[:object_id] == "WRITE-01" },
              "证据边含 SOURCE-01 与 WRITE-01",
              peak_decision[:evidence_edges].map { |e| [e[:from], e[:to], e[:object_id], e[:acquired_t]] }),
        check("超时事件均由被等待的池产生且消息含剩余容量",
              timeout_events.any? && timeout_events.all? do |event|
                event[:raised_by_pool] == event[:pool] &&
                  event[:error_class] == "ConnectionPool::TimeoutError" &&
                  event[:message].to_s.match?(/Waited [\d.]+ sec, \d+\/1 available/)
              end,
              "raised_by_pool==pool，消息形如 Waited 0.25 sec, 0/1 available", timeout_attributions),
        check("安全嵌套下所有 with 租约最终都被 ensure 归还（无泄漏）",
              safe_acquires == safe_releases && final_decision[:decision] == "none",
              "acquires==releases", { acquires: safe_acquires, releases: safe_releases,
                                     decision: final_decision[:decision] }),
        check("超时失败方的先取得租约以 exception 原因归还",
              failed_cleanup.all? { |entry| entry[:release_reasons].any? { |reason| reason.to_s.start_with?("exception:") } },
              "每个失败方至少一条 exception:* 归还记录", failed_cleanup),
        check("两个池剩余容量均恢复为 1",
              source.cap_snapshot[:available] == 1 && write.cap_snapshot[:available] == 1,
              "source=1 write=1", { source: source.cap_snapshot[:available], write: write.cap_snapshot[:available] }),
        check("结束后无环无孤儿", final_decision[:decision] == "none", "none", final_decision[:decision]),
        check("双池同时占用窗口被超时上限封死（<0.6s）",
              metrics[:both_pools_busy_overlap_s] < 0.6, "<0.6s", metrics[:both_pools_busy_overlap_s])
      ]
      annotated_outcomes = [{ task: "RW-A", **outcome_a }, { task: "WR-B", **outcome_b }]
      finalize(id, "D1a 一对反向顺序请求交叉（安全嵌套）",
               "受控交叉形成真实等待环；等长超时存在先到期一方释放首租约、唤醒对端的竞态，" \
               "断言以台账不变量为准而非固定哪一方失败",
               ledger, checks, metrics: metrics.merge(timeout_attributions: timeout_attributions,
                                                          outcomes: annotated_outcomes),
               decision_artifacts: { parked_decision: parked_decision, peak_decision: peak_decision,
                                     final_decision: final_decision, outcomes: annotated_outcomes })
    end

    # D1b ----------------------------------------------------------------------
    def drill_d1b(output_root)
      id = "D1b_cross_manual_leak"
      ledger = new_ledger(id, output_root)
      source, write = make_pools(ledger, source_timeout: 1.0, write_timeout: 1.0)
      ledger.record(:scenario_note, scenario: "opposite orders with RAW manual checkout (no ensure); leak + evidence recovery")

      a_first = Gate.new
      a_go = Gate.new
      b_first = Gate.new
      b_go = Gate.new
      a_waiting = attempt_latch(ledger, "MAN-A", "write-pool")
      b_waiting = attempt_latch(ledger, "MAN-B", "source-pool")

      handle_a = spawn_task(ledger, "MAN-A") do
        Workflows.opposite_manual(task: "MAN-A", first_pool: source, second_pool: write, ledger: ledger,
                                  hooks: { after_first: a_first, before_second: a_go }, second_timeout: 0.25)
      end
      a_first.wait(timeout: 3.0)
      handle_b = spawn_task(ledger, "MAN-B") do
        Workflows.opposite_manual(task: "MAN-B", first_pool: write, second_pool: source, ledger: ledger,
                                  hooks: { after_first: b_first, before_second: b_go }, second_timeout: 0.25)
      end
      b_first.wait(timeout: 3.0)
      a_go.open!
      b_go.open!
      a_waiting.wait(timeout: 3.0)
      b_waiting.wait(timeout: 3.0)

      outcome_a = finish_task(ledger, handle_a, wait_timeout: 5)
      outcome_b = finish_task(ledger, handle_b, wait_timeout: 5)

      before = RecoveryAnalyzer.decide(ledger.events)
      ledger.record(:recovery_decision, phase: "after-abort", decision: before, applied: false)

      recovery_actions = []
      if before[:decision] == "force_release_orphan"
        pool_by_name = { "source-pool" => source, "write-pool" => write }
        before[:orphans].each do |orphan|
          pool = pool_by_name[orphan[:pool]]
          reclaimed = pool.admin_reclaim(orphan[:object_id],
                                         reason: "recovery-decision:#{before[:rule]}")
          action = { action: "admin_force_return", pool: orphan[:pool], object_id: orphan[:object_id],
                     holder_task: orphan[:holder_task], returned_object: reclaimed.id,
                     cap_after: pool.cap_snapshot }
          recovery_actions << action
          ledger.record(:recovery_action, **action)
        end
      end

      after = RecoveryAnalyzer.decide(ledger.events)
      ledger.record(:recovery_decision, phase: "after-recovery", decision: after, applied: true)

      probe_source = source.probe_borrow(task: "RECOVERY-PROBE-S")
      probe_write = write.probe_borrow(task: "RECOVERY-PROBE-W")

      # File-only reproduction: reload JSONL and analyze the prefix ending at the
      # second task_finished (the exact evidence set available before recovery).
      snapshot_seq = ledger.events.count { |e| e[:event] == :task_finished }
      finish_seqs = ledger.events.select { |e| e[:event] == :task_finished }.map { |e| e[:seq] }
      pre_recovery_seq = finish_seqs.max
      replayed = RecoveryAnalyzer.decide(Ledger.load_jsonl(ledger.path).events,
                                          snapshot_seq: pre_recovery_seq)

      timeout_attrib = ledger.events.select { |event| event[:event] == :checkout_timeout }
                              .map { |event| [event[:task], event[:pool], event[:raised_by_pool]] }

      checks = [
        check("两个裸借任务均在第二个池超时失败",
              outcome_a[:outcome] == :failed && outcome_b[:outcome] == :failed,
              "failed/failed", [outcome_a[:error_class], outcome_b[:error_class]]),
        check("两个池各自产生超时且归属正确（超时方=被等待池，不是持有首对象的池）",
              timeout_attrib.include?(["MAN-A", "write-pool", "write-pool"]) &&
                timeout_attrib.include?(["MAN-B", "source-pool", "source-pool"]),
              "MAN-A→write-pool；MAN-B→source-pool", timeout_attrib),
        check("恢复决定按台账识别出两个孤儿租约（身份+时间+持有者）",
              before[:decision] == "force_release_orphan" &&
                before[:orphans].any? { |o| o[:object_id] == "SOURCE-01" && o[:holder_task] == "MAN-A" } &&
                before[:orphans].any? { |o| o[:object_id] == "WRITE-01" && o[:holder_task] == "MAN-B" },
              "SOURCE-01/MAN-A + WRITE-01/MAN-B", before[:decision]),
        check("恢复前两池剩余容量均为 0",
              before[:capacity_now].dig("source-pool", :available) == 0 &&
                before[:capacity_now].dig("write-pool", :available) == 0,
              "0/0", before[:capacity_now]),
        check("按决定执行强制回收后分析器判定 none", after[:decision] == "none", "none", after[:decision]),
        check("回收后两池容量恢复为 1",
              source.cap_snapshot[:available] == 1 && write.cap_snapshot[:available] == 1,
              "1/1", { source: source.cap_snapshot[:available], write: write.cap_snapshot[:available] }),
        check("探针借用取回原对象身份（复演恢复有效）",
              probe_source == "SOURCE-01" && probe_write == "WRITE-01",
              "SOURCE-01/WRITE-01", [probe_source, probe_write]),
        check("仅凭 JSONL 文件前缀可复演出同一孤儿决定",
              replayed[:decision] == "force_release_orphan" && replayed[:orphans].size == 2,
              "force_release_orphan x2", replayed[:decision])
      ]
      finalize(id, "D1b 反向交叉 + 裸借泄漏 + 证据驱动恢复",
               "证明无 ensure 时块异常不归还先取得对象，并按台账决定回收复演",
               ledger, checks, metrics: busy_metrics(ledger),
               decision_artifacts: { before_decision: before, after_decision: after,
                                     recovery_actions: recovery_actions, replay_decision: replayed,
                                     outcomes: [outcome_a, outcome_b] })
    end

    # D2 -----------------------------------------------------------------------
    def drill_d2(output_root)
      id = "D2_early_cancel_recovery"
      ledger = new_ledger(id, output_root)
      source, write = make_pools(ledger, source_timeout: 5.0, write_timeout: 5.0)
      ledger.record(:scenario_note,
                    scenario: "live cycle; recoverer cancels youngest victim WR-B; " \
                              "victim second-borrow timeout 0.6s bounds deferred cancel delivery; " \
                              "survivor RW-A timeout 3.0s")

      a_first = Gate.new
      a_go = Gate.new
      b_first = Gate.new
      b_go = Gate.new
      a_waiting = attempt_latch(ledger, "RW-A", "write-pool")
      b_waiting = attempt_latch(ledger, "WR-B", "source-pool")

      handle_a = spawn_task(ledger, "RW-A") do
        Workflows.source_first_safe(task: "RW-A", source: source, write: write, ledger: ledger,
                                    hooks: { after_first: a_first, before_second: a_go },
                                    second_timeout: 3.0, work_delay: 0.02)
      end
      a_first.wait(timeout: 3.0)
      handle_b = spawn_task(ledger, "WR-B") do
        Workflows.write_first_safe(task: "WR-B", source: source, write: write, ledger: ledger,
                                  hooks: { after_first: b_first, before_second: b_go },
                                  second_timeout: 0.6)
      end
      b_first.wait(timeout: 3.0)
      a_go.open!
      b_go.open!
      a_waiting.wait(timeout: 3.0)
      b_waiting.wait(timeout: 3.0)
      sleep 0.08

      decision = RecoveryAnalyzer.decide(ledger.events)
      ledger.record(:recovery_decision, phase: "cycle-detected", decision: decision, applied: true)

      cancel_event = ledger.record(:recovery_action, action: "cancel_victim", target_task: "WR-B",
                                   method: "Thread#raise(PoolLab::JobCancelled)",
                                   rule: decision[:rule], victim_task: decision[:victim_task])
      handle_b[:thread].raise(PoolLab::JobCancelled.new("recovery: abort youngest cycle victim")) if handle_b[:thread].alive?

      outcome_b = finish_task(ledger, handle_b, wait_timeout: 3.0)
      outcome_a = finish_task(ledger, handle_a, wait_timeout: 5.0)

      final_decision = RecoveryAnalyzer.decide(ledger.events)

      b_write_release = ledger.events.find do |e|
        e[:event] == :lease_released && e[:task] == "WR-B" && e[:pool] == "write-pool"
      end
      a_write_acquire = ledger.events.find do |e|
        e[:event] == :lease_acquired && e[:task] == "RW-A" && e[:pool] == "write-pool"
      end
      a_source_release = ledger.events.find do |e|
        e[:event] == :lease_released && e[:task] == "RW-A" && e[:pool] == "source-pool"
      end
      b_finished = ledger.events.find { |e| e[:event] == :task_finished && e[:task] == "WR-B" }
      a_finished = ledger.events.find { |e| e[:event] == :task_finished && e[:task] == "RW-A" }

      cancel_to_release = b_write_release ? (b_write_release[:t] - cancel_event[:t]).round(4) : nil
      cycle_broken_order = b_write_release && a_write_acquire ? a_write_acquire[:t] >= b_write_release[:t] : false

      checks = [
        check("分析器选定最年轻持有者 WR-B 为取消受害者",
              decision[:decision] == "cancel_victim" && decision[:victim_task] == "WR-B",
              "victim=WR-B", decision[:victim_task]),
        check("决定证据包含双方对象身份与实际取用时间",
              decision[:evidence_edges].any? { |e| e[:object_id] == "SOURCE-01" && e[:holder_task] == "RW-A" } &&
                decision[:evidence_edges].any? { |e| e[:object_id] == "WRITE-01" && e[:holder_task] == "WR-B" },
              "SOURCE-01@RW-A + WRITE-01@WR-B", decision[:evidence_edges]),
        check("受害者 WR-B 退出后归还先取得的 WRITE-01",
              b_write_release && b_write_release[:object_id] == "WRITE-01",
              "lease_released WRITE-01", b_write_release && { reason: b_write_release[:reason], t: b_write_release[:t] }),
        check("取消请求到首租约归还的延迟受被等待池超时封顶（<1.5s）",
              cancel_to_release && cancel_to_release < 1.5, "<1.5s", "#{cancel_to_release}s"),
        check("环破后幸存者 RW-A 成功取得 WRITE-01（且在 WR-B 归还之后）",
              outcome_a[:outcome] == :ok && a_write_acquire && cycle_broken_order,
              "RW-A ok; write acquire after B release",
              { outcome: outcome_a[:outcome], a_write_t: a_write_acquire&.dig(:t),
                b_release_t: b_write_release&.dig(:t) }),
        check("RW-A 最终归还 SOURCE-01 与 WRITE-01",
              a_source_release && a_source_release[:reason] == "normal_block_exit" &&
                ledger.events.any? { |e| e[:event] == :lease_released && e[:task] == "RW-A" && e[:pool] == "write-pool" },
              "both released normal", true),
        check("恢复后分析器判定 none 且两池容量为 1",
              final_decision[:decision] == "none" &&
                source.cap_snapshot[:available] == 1 && write.cap_snapshot[:available] == 1,
              "none / 1 / 1", { decision: final_decision[:decision],
                                source: source.cap_snapshot[:available], write: write.cap_snapshot[:available] }),
        check("受害者任务确已终止（取消或超时收尾）",
              %w[PoolLab::JobCancelled PoolLab::PoolBorrowTimeout].include?(outcome_b[:error_class]),
              "JobCancelled or PoolBorrowTimeout", outcome_b[:error_class])
      ]

      metrics = busy_metrics(ledger).merge(
        cancel_requested_t: cancel_event[:t], victim_finished_t: b_finished&.dig(:t),
        victim_first_lease_released_t: b_write_release&.dig(:t),
        survivor_second_acquired_t: a_write_acquire&.dig(:t), survivor_finished_t: a_finished&.dig(:t),
        cancel_to_victim_release_s: cancel_to_release
      )
      finalize(id, "D2 检测循环等待并提前取消受害者（闭环恢复）",
               "按台账证据选受害者、取消、验证首租约归还、幸存请求继续完成",
               ledger, checks, metrics: metrics,
               decision_artifacts: { cycle_decision: decision, final_decision: final_decision,
                                     outcomes: [outcome_a, outcome_b],
                                     cancel_t: cancel_event[:t] })
    end

    # D2b ----------------------------------------------------------------------
    def drill_d2b(output_root)
      id = "D2b_prompt_cancel_boundary"
      ledger = new_ledger(id, output_root)
      source = LabPool.new(name: "source-pool", role: "source", size: 1, timeout: 1.0, ledger: ledger)
      ledger.record(:lab_start, pools: [pool_desc(source)])
      ledger.record(:scenario_note, scenario: "prompt Thread#raise while task parks inside the held block (immediate interrupt region)")

      held = Gate.new
      park = Gate.new
      handle = spawn_task(ledger, "CANCEL-V") do
        Workflows.cancel_at_boundary(task: "CANCEL-V", source: source, ledger: ledger,
                                     held_hook: held, park_gate: park)
      end
      held.wait(timeout: 3.0)
      sleep 0.1

      cancel_event = ledger.record(:recovery_action, action: "thread_raise_cancel", target_task: "CANCEL-V",
                                   method: "Thread#raise(PoolLab::JobCancelled) at workflow boundary")
      handle[:thread].raise(PoolLab::JobCancelled.new("operator cancel at boundary")) if handle[:thread].alive?
      outcome = finish_task(ledger, handle, wait_timeout: 3.0)

      release = ledger.events.find { |e| e[:event] == :lease_released && e[:task] == "CANCEL-V" }
      latency = release ? (release[:t] - cancel_event[:t]).round(4) : nil
      reused = source.probe_borrow(task: "D2B-PROBE")
      decision = RecoveryAnalyzer.decide(ledger.events)

      checks = [
        check("任务以 JobCancelled 终止", outcome[:error_class] == "PoolLab::JobCancelled",
              "PoolLab::JobCancelled", outcome[:error_class]),
        check("取消后真实池 ensure 立即归还 SOURCE-01",
              release && release[:object_id] == "SOURCE-01" && release[:reason].to_s.include?("JobCancelled"),
              "release SOURCE-01 reason=exception:PoolLab::JobCancelled", release && release[:reason]),
        check("取消投递到归还的延迟是毫秒级（<0.2s）", latency && latency < 0.2, "<0.2s", "#{latency}s"),
        check("容量恢复且对象身份可复用", source.cap_snapshot[:available] == 1 && reused == "SOURCE-01",
              "available=1, SOURCE-01", { available: source.cap_snapshot[:available], reused: reused }),
        check("分析器判定无残留", decision[:decision] == "none", "none", decision[:decision])
      ]
      finalize(id, "D2b 块边界即时取消（推荐取消点对照）",
               "证明在持租约块内的取消异常会被 with 的 ensure 归还首对象且立即生效",
               ledger, checks, metrics: busy_metrics(ledger).merge(cancel_to_release_s: latency),
               decision_artifacts: { final_decision: decision, outcome: outcome, cancel_to_release_s: latency })
    end

    # D3 -----------------------------------------------------------------------
    def drill_d3(output_root)
      id = "D3_ordered_convention_success"
      ledger = new_ledger(id, output_root)
      source, write = make_pools(ledger, source_timeout: 2.0, write_timeout: 2.0)
      ledger.record(:scenario_note,
                    scenario: "BOTH call classes enforce global order source->write; same crossing gates")

      a_first = Gate.new
      a_go = Gate.new
      b_first = Gate.new
      b_go = Gate.new
      b_source_waiting = attempt_latch(ledger, "ORDER-B", "source-pool")

      handle_a = spawn_task(ledger, "ORDER-A") do
        Workflows.ordered_source_first(task: "ORDER-A", source: source, write: write, ledger: ledger,
                                       hooks: { after_first: a_first, before_second: a_go },
                                       second_timeout: 2.0, work_delay: 0.05)
      end
      a_first.wait(timeout: 3.0)

      handle_b = spawn_task(ledger, "ORDER-B") do
        Workflows.ordered_source_first(task: "ORDER-B", source: source, write: write, ledger: ledger,
                                       hooks: { after_first: b_first, before_second: b_go },
                                       second_timeout: 2.0, work_delay: 0.05)
      end
      b_source_waiting.wait(timeout: 3.0)
      sleep 0.08

      peak_decision = RecoveryAnalyzer.decide(ledger.events)
      ledger.record(:recovery_decision, phase: "ordered-peak", decision: peak_decision, applied: false)

      a_go.open!
      b_first.wait(timeout: 3.0) # B can only reach its first-lease hook after A releases SOURCE-01
      b_go.open!

      outcome_a = finish_task(ledger, handle_a, wait_timeout: 5)
      outcome_b = finish_task(ledger, handle_b, wait_timeout: 5)
      final_decision = RecoveryAnalyzer.decide(ledger.events)
      metrics = busy_metrics(ledger)

      a_acquires = ledger.events.select { |e| e[:event] == :lease_acquired && e[:task] == "ORDER-A" }
      b_acquires = ledger.events.select { |e| e[:event] == :lease_acquired && e[:task] == "ORDER-B" }
      a_source_release = ledger.events.find { |e| e[:event] == :lease_released && e[:task] == "ORDER-A" && e[:pool] == "source-pool" }
      b_source_acquire = ledger.events.find { |e| e[:event] == :lease_acquired && e[:task] == "ORDER-B" && e[:pool] == "source-pool" }
      time_order = a_source_release && b_source_acquire ? b_source_acquire[:seq] > a_source_release[:seq] : false
      timeout_count = ledger.events.count { |e| e[:event] == :checkout_timeout }
      normal_releases = ledger.events.count do |e|
        e[:event] == :lease_released && e[:reason] == "normal_block_exit"
      end

      checks = [
        check("两个请求在统一顺序约定下均完全成功",
              outcome_a[:outcome] == :ok && outcome_b[:outcome] == :ok, "ok/ok",
              [outcome_a[:outcome], outcome_b[:outcome]]),
        check("交叉峰值台账中不存在等待环（B 等源时不持有任何对象）",
              peak_decision[:decision] == "none" && peak_decision[:active_waits].any? { |w| w[:task] == "ORDER-B" },
              "none 且 ORDER-B 有源池等待", peak_decision[:decision]),
        check("全程零超时", timeout_count == 0, "0", timeout_count),
        check("四个租约均走正常块退出归还", normal_releases == 4, "4 normal releases", normal_releases),
        check("串行化顺序可复演：A 归还 SOURCE-01 后 B 才取得",
              time_order, "B acquire seq > A release seq",
              { a_release_seq: a_source_release&.dig(:seq), b_acquire_seq: b_source_acquire&.dig(:seq) }),
        check("双方复用同一对象身份 SOURCE-01 / WRITE-01",
              a_acquires.map { |e| e[:object_id] }.sort == %w[SOURCE-01 WRITE-01] &&
                b_acquires.map { |e| e[:object_id] }.sort == %w[SOURCE-01 WRITE-01],
              "both use SOURCE-01+WRITE-01",
              [a_acquires.map { |e| e[:object_id] }, b_acquires.map { |e| e[:object_id] }]),
        check("结束后容量 1/1 且分析器 none",
              source.cap_snapshot[:available] == 1 && write.cap_snapshot[:available] == 1 &&
                final_decision[:decision] == "none",
              "1/1/none", { source: source.cap_snapshot[:available], write: write.cap_snapshot[:available],
                           decision: final_decision[:decision] }),
        check("双池同时占用仅来自同任务短嵌套，窗口远小于反向交叉",
              metrics[:both_pools_busy_overlap_s] < 0.4, "<0.4s", metrics[:both_pools_busy_overlap_s])
      ]
      finalize(id, "D3 统一借用顺序下一对请求完全成功",
               "所有调用类按 source->write 全局顺序借池，验证无环、串行完成、容量全恢复",
               ledger, checks, metrics: metrics,
               decision_artifacts: { peak_decision: peak_decision, final_decision: final_decision,
                                     outcomes: [outcome_a, outcome_b] })
    end
  end
end
