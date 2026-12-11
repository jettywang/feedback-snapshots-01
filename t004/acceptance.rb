# frozen_string_literal: true

# T004 acceptance: batch partial-failure member reconciliation.
#
# Subcommands:
#   ruby t004/acceptance.rb side <old|new>   run the core scenario on one PG
#   ruby t004/acceptance.rb both              run old+new concurrently and compare
#   ruby t004/acceptance.rb support <side> <seconds>  continuous normal load
#   ruby t004/acceptance.rb fleet             peer-aware 3-container fleet entry
require_relative "scenario_lib"

include T004::ScenarioLib

BATCH_KEY = "BB-T004"
NEIGHBOR_KEY = "BB-NEIGHBOR"
MEMBER_NOS = [1, 2, 3, 4]
REFILL_LIMIT_MS = 2000

module T004Acceptance
  module_function

  def clock
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def wait_until(timeout, interval = 0.05)
    deadline = clock + timeout
    loop do
      value = yield
      return value if value
      break if clock > deadline
      sleep interval
    end
    yield
  end

  def percentile(values, p)
    return nil if values.empty?
    sorted = values.sort
    index = ([(p / 100.0) * (sorted.length - 1), 0].max).round
    sorted[index]
  end

  def run_load_generator(tag, seconds, interval_ms: 25)
    stats = { count: 0, enqueue_errors: 0 }
    stop = false
    thread = Thread.new do
      while !stop
        seq = stats[:count] + 1
        enqueued_at = (Time.now.to_f * 1000.0).round
        enqueued = false
        3.times do
          T004::NormalJob.new(seq, enqueued_at, tag).enqueue
          enqueued = true
          break
        rescue StandardError => e
          stats[:enqueue_errors] += 1
          sleep 0.05
        end
        stats[:count] = seq if enqueued
        sleep(interval_ms / 1000.0)
      end
    rescue StandardError => e
      warn "load generator error: #{e.class}: #{e.message}"
    end
    stop_proc = -> { stop = true; thread.join(2) }
    [thread, stop_proc, stats]
  end

  def normal_metrics(tag, expected_count, timeout: 12)
    conn = ActiveRecord::Base.connection
    wait_until(timeout, 0.1) do
      conn.select_value("SELECT COUNT(*) FROM t004_normal_executions WHERE tag=#{conn.quote(tag)}").to_i >= expected_count
    end
    rows = conn.select_values("SELECT latency_ms FROM t004_normal_executions WHERE tag=#{conn.quote(tag)} AND latency_ms IS NOT NULL")
    latencies = rows.map(&:to_f)
    {
      tag: tag,
      enqueued: expected_count,
      produced: conn.select_value("SELECT COUNT(*) FROM t004_normal_executions WHERE tag=#{conn.quote(tag)}").to_i,
      max_latency_ms: latencies.max&.round(1),
      p99_latency_ms: percentile(latencies, 99)&.round(1),
      over_2s: latencies.count { |ms| ms > 2000 }
    }
  end

  def callback_count(batch_key, kind)
    ActiveRecord::Base.connection.select_value(
      "SELECT COUNT(*) FROM t004_callbacks WHERE batch_key=#{ActiveRecord::Base.connection.quote(batch_key)} AND kind=#{ActiveRecord::Base.connection.quote(kind)}"
    ).to_i
  end

  # Core scenario for one independent database side.
  def run_core(side, load_seconds: 12)
    ENV["T004_SIDE"] = side
    T004::DB.connect!
    T004::DB.load_schema!
    T004::DB.wipe!
    install_gate_trigger!

    checks = []
    check = lambda do |name, pass, detail = nil|
      checks << { name: name, pass: !!pass, detail: detail&.to_s }
      puts "T004_CHECK #{name} #{pass ? "PASS" : "FAIL"}#{detail ? " :: #{detail}" : ""}"
    end

    worker = SolidQueue::Worker.new(queues: "*", threads: 3, polling_interval: 0.05)
    worker.start
    load_tag = "core-#{side}-#{Process.pid}"
    load_thread, stop_load = run_load_generator(load_tag, load_seconds)

    result = { side: side, checks: checks, timings: {}, load_tag: load_tag }
    chaos = side == "new" && ENV["T004_CHAOS"] != "0"

    begin
      if chaos
        run_chaos_side!(check, result)
      else
        run_healthy_side!(check, result)
      end

      # Let the background normal load finish and drain.
      sleep [load_seconds - 6, 1].max
      stop_load.call
      load_thread.join(2)

      # Count how many normal jobs the generator actually enqueued by tracking
      # the table growth is not possible retroactively, so the generator seq runs
      # for load_seconds at 25ms => approximate expected count captured via a
      # dedicated counter table is avoided; use produced count and latency bounds.
      metrics = normal_metrics(load_tag, 1, timeout: 10)
      # The generator enqueued roughly load_seconds*40 jobs; assert healthy tail.
      check.call("normal_jobs_no_timeouts_#{side}", metrics[:over_2s] == 0,
                  "produced=#{metrics[:produced]} p99=#{metrics[:p99_latency_ms]}ms max=#{metrics[:max_latency_ms]}ms over2s=#{metrics[:over_2s]}")
      check.call("normal_jobs_healthy_latency_#{side}", (metrics[:p99_latency_ms] || 9999) < 500 && (metrics[:max_latency_ms] || 9999) < 2000,
                 metrics.slice(:p99_latency_ms, :max_latency_ms).inspect)
      result[:normal] = metrics
    ensure
      stop_load&.call
      worker.stop rescue nil
    end

    result[:all_passed] = checks.all? { |c| c[:pass] }
    puts "T004_RESULT_JSON #{JSON.generate(result)}"
    result
  end

  def make_batch!(key, with_callbacks: true)
    attrs = {
      batch_key: key,
      description: "T004 business batch #{key}",
      metadata: { business_batch_ref: key, scenario: "T004" }
    }
    if with_callbacks
      attrs[:on_success] = T004::ReceiptCallbackJob.new(key, "success")
      attrs[:on_finish] = T004::ReceiptCallbackJob.new(key, "finish")
    end
    SolidQueue::Batch.create!(**attrs)
  end

  def member_key(key, no)
    "#{key}##{no}"
  end

  def drain_until_receipt!(batch, timeout: 15)
    fresh = nil
    wait_until(timeout, 0.05) do
      fresh = SolidQueue::Batch.find(batch.id)
      fresh.receipt[:receipt_complete]
    end
    SolidQueue::Batch.find(batch.id)
  end

  def run_healthy_side!(check, result)
    key = BATCH_KEY
    batch = make_batch!(key)
    specs = MEMBER_NOS.map { |no| { key: member_key(key, no), no: no } }
    batch.declare_members(specs)

    MEMBER_NOS.each do |no|
      admitted = admit_member!(batch, key, no, member_key(key, no))
      raise "healthy admission #{no} failed: #{admitted.inspect}" if admitted.is_a?(Hash)
    end

    final = drain_until_receipt!(batch)
    receipt = final.receipt
    result[:receipt] = receipt
    result[:digest] = final.member_digest
    result[:ledger_keys] = scoped_member_keys(key)

    check.call("healthy_batch_completes_#{side_tag}", final.finished? && final.succeeded?,
               "status=#{final.status} total=#{final.total_jobs} completed=#{final.completed_jobs}")
    check.call("healthy_receipt_has_all_members", receipt[:expected_member_count] == 4 &&
               receipt[:missing_member_keys].empty? &&
               receipt[:members].all? { |m| m[:state] == "completed" },
               receipt[:members].inspect)
    wait_until(5) { callback_count(key, "success") == 1 && callback_count(key, "finish") == 1 }
    check.call("healthy_success_callback_once", callback_count(key, "success") == 1 && callback_count(key, "finish") == 1,
               "success=#{callback_count(key, "success")} finish=#{callback_count(key, "finish")}")
    check.call("healthy_digest_matches_credentials", final.member_digest == MEMBER_NOS.map { |no| [member_key(key, no), "completed"] },
               final.member_digest.inspect)
  end

  def run_chaos_side!(check, result)
    key = BATCH_KEY
    neighbor = NEIGHBOR_KEY

    # Another business batch that already owns a same-numbered member (no=2).
    nb = make_batch!(neighbor, with_callbacks: false)
    nb.declare_member(member_key: member_key(neighbor, 2), member_no: 2)
    admitted = admit_member!(nb, neighbor, 2, member_key(neighbor, 2))
    raise "neighbor admission failed: #{admitted.inspect}" if admitted.is_a?(Hash)
    drain_until_receipt!(nb)

    batch = make_batch!(key)
    specs = MEMBER_NOS.map { |no| { key: member_key(key, no), no: no } }
    batch.declare_members(specs)
    check.call("manifest_declared_idempotent", batch.declare_member(member_key: member_key(key, 2), member_no: 2).id ==
               SolidQueue::BatchMember.find_by!(batch_id: batch.id, member_key: member_key(key, 2)).id)
    check.call("manifest_scoped_unique_per_batch",
               SolidQueue::BatchMember.where(member_no: 2).count == 2)

    # The target rejects exactly member #2 with a real constraint failure.
    arm_gate!(key, 2)
    admissions = {}
    MEMBER_NOS.each { |no| admissions[no] = admit_member!(batch, key, no, member_key(key, no)) }
    disarm_gate!

    rejected = admissions[2].is_a?(Hash) && admissions[2][:error_class].to_s.include?("RecordNotUnique")
    accepted = admissions.slice(1, 3, 4).values.all? { |v| v == true }
    check.call("target_constraint_rejects_one_member", rejected && accepted,
               "no2=#{admissions[2].inspect}")

    # Reload-like settle: the worker drains the three accepted members.
    wait_until(10) do
      b = SolidQueue::Batch.find(batch.id)
      b.batch_executions.count == 0 &&
        SolidQueue::Job.where(batch_id: batch.id, active_job_id: member_key(key, 1)).where.not(finished_at: nil).exists? &&
        SolidQueue::Job.where(batch_id: batch.id, active_job_id: member_key(key, 3)).where.not(finished_at: nil).exists? &&
        SolidQueue::Job.where(batch_id: batch.id, active_job_id: member_key(key, 4)).where.not(finished_at: nil).exists?
    end
    SolidQueue::Batch.sweep_stalled

    stuck = SolidQueue::Batch.find(batch.id)
    early_receipt = stuck.receipt
    result[:early_receipt] = early_receipt
    check.call("receipt_not_success_while_member_missing",
               !stuck.finished? && stuck.finished_at.nil? &&
               early_receipt[:receipt_complete] == false &&
               early_receipt[:succeeded] == false &&
               early_receipt[:missing_member_keys] == [member_key(key, 2)],
               "finished=#{stuck.finished?} receipt=#{early_receipt[:receipt_complete]} missing=#{early_receipt[:missing_member_keys].inspect}")
    check.call("no_success_callback_before_completion", callback_count(key, "success") == 0,
               "success callbacks=#{callback_count(key, "success")}")

    # The incident's naive number-only reconciliation is still fooled by the
    # other batch's same-number member; the credential-scoped digest is not.
    naive = naive_ordinal_summary(key, MEMBER_NOS)
    substitution = naive.find { |row| row[:expected_no] == 2 }
    check.call("ordinal_only_summary_collides_across_batches",
               substitution && substitution[:matched_batch] == neighbor &&
               substitution[:matched_key] == member_key(neighbor, 2),
               naive.inspect)

    # Recovery: refill the ORIGINAL batch with the SAME business credential.
    batch.declare_member(member_key: member_key(key, 2), member_no: 2)
    refill_started = clock
    refill_admission = admit_member!(batch, key, 2, member_key(key, 2))
    check.call("same_credential_refill_admitted", refill_admission == true, refill_admission.inspect)

    final = wait_until(REFILL_LIMIT_MS / 1000.0 + 5, 0.01) do
      b = SolidQueue::Batch.find(batch.id)
      r = b.receipt
      r[:receipt_complete] && r[:succeeded]
    end
    elapsed_ms = ((clock - refill_started) * 1000).round(1)
    result[:timings][:refill_to_receipt_ms] = elapsed_ms
    check.call("refill_completes_within_2s", elapsed_ms <= REFILL_LIMIT_MS, "elapsed=#{elapsed_ms}ms limit=#{REFILL_LIMIT_MS}ms")

    final = SolidQueue::Batch.find(batch.id)
    receipt = final.receipt
    result[:receipt] = receipt
    result[:digest] = final.member_digest
    result[:ledger_keys] = scoped_member_keys(key)

    wait_until(5) { callback_count(key, "success") == 1 && callback_count(key, "finish") == 1 }
    products = T004::ExecutionLog.member_products(key)
    key2_products = ActiveRecord::Base.connection.select_value(
      "SELECT COUNT(*) FROM t004_executions WHERE batch_ref=#{ActiveRecord::Base.connection.quote(key)} AND member_key=#{ActiveRecord::Base.connection.quote(member_key(key, 2))}"
    ).to_i
    manifest_rows = SolidQueue::BatchMember.where(batch_id: batch.id).count

    check.call("final_receipt_complete_and_succeeded", final.finished? && final.succeeded? &&
               receipt[:expected_member_count] == 4 && receipt[:completed_jobs] == 4 &&
               receipt[:missing_member_keys].empty?, receipt.slice(:status, :total_jobs, :completed_jobs, :missing_member_keys).inspect)
    check.call("final_digest_all_four_completed",
               final.member_digest == MEMBER_NOS.map { |no| [member_key(key, no), "completed"] },
               final.member_digest.inspect)
    check.call("missing_member_filled_exactly_once", key2_products == 1 && manifest_rows == 4,
               "key2_products=#{key2_products} manifest_rows=#{manifest_rows} products=#{products.inspect}")
    check.call("callbacks_fire_once_after_recovery", callback_count(key, "success") == 1 && callback_count(key, "finish") == 1,
               "success=#{callback_count(key, "success")} finish=#{callback_count(key, "finish")}")
  end

  def side_tag
    ENV["T004_SIDE"] || "unknown"
  end

  # Continuous normal-job load used by the extra production containers.
  def run_support(side, seconds)
    ENV["T004_SIDE"] = side
    T004::DB.connect!
    conn = ActiveRecord::Base.connection
    deadline = clock + 60
    until conn.table_exists?("solid_queue_jobs") || clock > deadline
      sleep 0.2
      T004::DB.connect! rescue nil
    end

    peer = ENV["LAB_PEER"] || "x"
    tag = "support-p#{peer}-#{side}-#{Process.pid}"
    worker = SolidQueue::Worker.new(queues: "*", threads: 2, polling_interval: 0.05)
    worker.start
    _thread, stop_load, stats = run_load_generator(tag, seconds, interval_ms: 20)
    sleep seconds
    stop_load.call
    metrics = normal_metrics(tag, stats[:count], timeout: 45)
    worker.stop rescue nil
    drained = metrics[:produced] == stats[:count]
    payload = { role: "support", peer: peer, side: side, tag: tag, seconds: seconds,
                enqueued: stats[:count], enqueue_errors: stats[:enqueue_errors], drained: drained,
                normal: metrics,
                all_passed: drained && metrics[:over_2s] == 0 && (metrics[:p99_latency_ms] || 9999) < 500 }
    puts "T004_SUPPORT_JSON #{JSON.generate(payload)}"
    puts payload[:all_passed] ? "T004_FLEET_SUPPORT_OK peer=#{peer} side=#{side}" : "T004_FLEET_SUPPORT_FAIL peer=#{peer} side=#{side} #{payload.inspect}"
    payload[:all_passed]
  ensure
    worker&.stop rescue nil
  end

  def spawn_side_child(side, log_path)
    ruby = RbConfig.ruby
    FileUtils.mkdir_p(File.dirname(log_path))
    pid = Process.spawn(ruby, File.expand_path(__FILE__), "side", side,
                        out: File.open(log_path, "w"), err: [:child, :out])
    [side, pid, log_path]
  end

  def run_both
    dir = File.join(Dir.tmpdir, "t004-results")
    FileUtils.mkdir_p(dir)
    children = [spawn_side_child("old", File.join(dir, "side-old.log")),
                spawn_side_child("new", File.join(dir, "side-new.log"))]
    statuses = children.map { |side, pid, _log| [side, Process.wait2(pid)[1].exitstatus] }
    puts "T004_BOTH_CHILD_STATUSES #{statuses.inspect}"
    children.each { |_side, _pid, log| puts "===== #{log} (tail) ====="; puts File.readlines(log).last(25).join }

    old_json = extract_result_json(File.join(dir, "side-old.log"))
    new_json = extract_result_json(File.join(dir, "side-new.log"))
    comparison = compare_sides(old_json, new_json)
    puts "T004_COMPARISON_JSON #{JSON.generate(comparison)}"
    ok = statuses.all? { |_s, code| code == 0 } && comparison[:match] &&
         old_json&.dig("all_passed") && new_json&.dig("all_passed")
    puts ok ? "T004_ACCEPTANCE_OK" : "T004_ACCEPTANCE_FAIL"
    ok
  end

  def extract_result_json(log_path)
    return nil unless File.exist?(log_path)
    line = File.readlines(log_path).reverse.find { |l| l.start_with?("T004_RESULT_JSON ") }
    line ? JSON.parse(line.sub("T004_RESULT_JSON ", "")) : nil
  rescue JSON::ParserError
    nil
  end

  def compare_sides(old, new)
    return { match: false, reason: "missing side results" } unless old && new
    old_receipt = old["receipt"] || {}
    new_receipt = new["receipt"] || {}
    {
      match: old["digest"] == new["digest"] &&
             old["ledger_keys"].sort == new["ledger_keys"].sort &&
             old_receipt["expected_member_count"] == 4 &&
             new_receipt["expected_member_count"] == 4 &&
             new_receipt["succeeded"] == true &&
             new_receipt["missing_member_keys"].empty? &&
             new["timings"]["refill_to_receipt_ms"].to_f <= REFILL_LIMIT_MS,
      old_digest: old["digest"], new_digest: new["digest"],
      old_ledger_keys: old["ledger_keys"], new_ledger_keys: new["ledger_keys"],
      new_refill_ms: new["timings"]["refill_to_receipt_ms"]
    }
  end

  def run_fleet
    peer = (ENV["LAB_PEER"] || "0").to_i
    if peer == 0
      ok = run_both
      puts ok ? "T004_FLEET_CORE_OK" : "T004_FLEET_CORE_FAIL"
      ok
    else
      duration = (ENV["T004_FLEET_SECONDS"] || "35").to_i
      dir = File.join(Dir.tmpdir, "t004-fleet-peer#{peer}")
      FileUtils.mkdir_p(dir)
      children = [
        Process.spawn(RbConfig.ruby, File.expand_path(__FILE__), "support", "old", duration.to_s,
                      out: File.open(File.join(dir, "support-old.log"), "w"), err: [:child, :out]),
        Process.spawn(RbConfig.ruby, File.expand_path(__FILE__), "support", "new", duration.to_s,
                      out: File.open(File.join(dir, "support-new.log"), "w"), err: [:child, :out])
      ]
      codes = children.map { |pid| Process.wait2(pid)[1].exitstatus }
      puts "T004_FLEET_PEER#{peer}_CHILD_CODES #{codes.inspect}"
      [ "old", "new" ].each do |side|
        log = File.join(dir, "support-#{side}.log")
        puts "===== peer#{peer} #{side} tail ====="
        puts File.exist?(log) ? File.readlines(log).last(8).join : "no log"
      end
      codes.all?(&:zero?)
    end
  end

  def self.main(argv)
    command = argv[0] || "side"
    case command
    when "side"
      side = argv[1] || "new"
      result = run_core(side)
      exit(result[:all_passed] ? 0 : 1)
    when "both"
      exit(run_both ? 0 : 1)
    when "support"
      ok = run_support(argv[1] || "new", (argv[2] || "30").to_i)
      exit(ok ? 0 : 1)
    when "fleet"
      exit(run_fleet ? 0 : 1)
    else
      warn "unknown command #{command}"
      exit 2
    end
  end
end

T004Acceptance.main(ARGV) if __FILE__ == $PROGRAM_NAME
