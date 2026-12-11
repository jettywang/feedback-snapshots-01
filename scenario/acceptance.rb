# frozen_string_literal: true

# End-to-end acceptance for cross-broker migration cancellation safety.
#
# Fleet mode (lab --peers 4): peers 0..2 are the three external production
# containers continuously dual-writing and consuming the normal load queue on
# BOTH Faktory brokers; peer 3 is the operations/verification operator that
# stages the same-number cancellation cases and adjudicates the verdict.
#
# Solo mode (lab --peers 1 ruby scenario/acceptance.rb solo): one process runs
# three in-process producer groups plus the operator, for fast iteration.
#
# The script prints CHECK/metric lines and a final VERDICT_LINE JSON object;
# it exits non-zero when any acceptance check fails.

require "json"
require "fileutils"
require "open3"
require "securerandom"
require "thread"

WORK = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(WORK, "lib")) unless $LOAD_PATH.include?(File.join(WORK, "lib"))
require "faktory"

MODE = ARGV[0] || "fleet"
PEER = ENV["LAB_PEER"].to_i
PEERS = ENV["LAB_PEERS"].to_i
TAG = ENV["LAB_EXPERIMENT"] || ("local-" + Process.pid.to_s)
OLD_HOST = ENV.fetch("LAB_OLD_HOST") { "127.0.0.1" }
NEW_HOST = ENV.fetch("LAB_NEW_HOST") { "127.0.0.1" }
PORT = (ENV["LAB_OLD_PORT"] || "7419").to_i
RUN_DIR = File.join(WORK, "scenario", "runs", TAG)
FileUtils.mkdir_p(RUN_DIR)
File.write(File.join(WORK, "scenario", "runs", "latest"), TAG) if File.directory?(File.join(WORK, "scenario", "runs"))

LOAD_QUEUE = "migration-load"
CANCEL_QUEUES = %w[cancel-A cancel-B cancel-C].freeze
FLEET_LOAD_SECONDS = 95
SOLO_LOAD_SECONDS = 35
DISPOSITION_LIMIT_MS = 2000
P99_DELTA_LIMIT_MS = 40

def mono_ms
  (Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000).round(3)
end

def broker_url(host)
  "tcp://#{host}:#{PORT}"
end

def log_line(message)
  puts "[#{Time.now.utc.strftime("%H:%M:%S")} peer=#{ENV["LAB_PEER"] || "solo"}] #{message}"
  $stdout.flush
end

def wait_for_file(path, timeout)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  until File.exist?(path)
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    sleep 0.2
  end
  true
end

class JsonlLog
  def initialize(path)
    @mutex = Mutex.new
    @io = File.open(path, "a")
  end

  def write(record)
    line = JSON.generate(record) + "\n"
    @mutex.synchronize do
      @io.write(line)
      @io.flush
    end
  end

  def close
    @io.close rescue nil
  end
end

# One external production container role: dual-writes the normal load to both
# brokers and runs consumer threads on both brokers.  Every pushed work item is
# reconciled against its completion record by the operator.
class Producer
  def initialize(role, run_dir, old_host, new_host)
    @role = role.to_s
    @run_dir = run_dir
    @old_host = old_host
    @new_host = new_host
    @running = true
    @threads = []
    @log = JsonlLog.new(File.join(run_dir, "producer-#{@role}.jsonl"))
    @counters = { pushes: 0, push_errors: 0, completions: 0, failures: 0 }
    @counter_mutex = Mutex.new
  end

  attr_reader :counters

  def event(record)
    @log.write(record.merge(peer: @role, at: Time.now.utc.iso8601(3)))
  end

  def stop
    @running = false
  end

  def run(hard_seconds, barrier:)
    File.write(File.join(@run_dir, "boot-#{@role}"), Time.now.utc.iso8601(3))
    if barrier
      unless wait_for_file(File.join(@run_dir, "go"), 90)
        raise "producer #{@role} timed out waiting for go barrier"
      end
    end
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    [["old", @old_host], ["new", @new_host]].each do |broker, host|
      5.times { @threads << Thread.new { consume(broker, host) } }
      @threads << Thread.new { produce(broker, host) }
    end

    while @running
      break if File.exist?(File.join(@run_dir, "stop"))
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) - start > hard_seconds
      sleep 0.2
    end
    @running = false
    @threads.each { |thread| thread.join(10) }
    File.write(File.join(@run_dir, "done-#{@role}"), JSON.generate(
      role: @role,
      counters: @counters,
      ran_seconds: (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start).round(1),
      at: Time.now.utc.iso8601(3)
    ))
    @log.close
    log_line("producer #{@role} done #{@counters.inspect}")
  rescue StandardError => error
    event(kind: "producer_error", error: "#{error.class}: #{error.message}", backtrace: error.backtrace.first(5))
    raise
  end

  private

  def consume(broker, host)
    client = Faktory::Client.new(url: broker_url(host), timeout: 10)
    while @running
      job = client.fetch(LOAD_QUEUE)
      if job.nil?
        sleep 0.02
        next
      end
      work_id = job.dig("args", 0, "work_id") || job["jid"]
      began = mono_ms
      begin
        sleep(0.001 + rand * 0.002)
        client.ack(job["jid"])
        @counter_mutex.synchronize { @counters[:completions] += 1 }
        event(kind: "complete", outcome: "ok", broker: broker, work_id: work_id,
              jid: job["jid"], work_ms: (mono_ms - began).round(3))
      rescue StandardError => error
        @counter_mutex.synchronize { @counters[:failures] += 1 }
        begin
          client.fail(job["jid"], error)
        rescue StandardError
          nil
        end
        event(kind: "complete", outcome: "failed", broker: broker, work_id: work_id,
              jid: job["jid"], error: "#{error.class}: #{error.message}")
      end
    end
    client.close rescue nil
  rescue StandardError => error
    event(kind: "consumer_error", broker: broker, error: "#{error.class}: #{error.message}")
  end

  def produce(broker, host)
    client = Faktory::Client.new(url: broker_url(host), timeout: 10)
    seq = 0
    while @running
      seq += 1
      work_id = "W-#{@role}-#{broker}-#{seq}"
      payload = {
        "jid" => SecureRandom.hex(12),
        "jobtype" => "MigrationLoadJob",
        "queue" => LOAD_QUEUE,
        "args" => [{ "work_id" => work_id, "seq" => seq, "born" => Time.now.to_f }],
        "custom" => { "work_id" => work_id, "stream" => "dual-write" },
        "retry" => 5
      }
      began = mono_ms
      begin
        jid = client.push(payload)
        push_ms = mono_ms - began
        @counter_mutex.synchronize { @counters[:pushes] += 1 }
        event(kind: "push", ok: true, broker: broker, work_id: work_id,
              jid: jid, push_ms: push_ms.round(3))
      rescue StandardError => error
        @counter_mutex.synchronize { @counters[:push_errors] += 1 }
        event(kind: "push", ok: false, broker: broker, work_id: work_id,
              error: "#{error.class}: #{error.message}")
      end
      sleep 0.035
    end
    client.close rescue nil
  rescue StandardError => error
    event(kind: "producer_writer_error", broker: broker, error: "#{error.class}: #{error.message}")
  end
end

class Operator
  def initialize(run_dir)
    @run_dir = run_dir
    @summaries = JsonlLog.new(File.join(run_dir, "summaries.jsonl"))
    @checks = []
    @metrics = {}
    @summary_threads = []
  end

  attr_reader :checks, :metrics

  def check(name, ok, detail = nil)
    ok = !!ok
    @checks << { name: name, ok: ok, detail: detail ? JSON.parse(JSON.generate(detail)) : nil }
    log_line("CHECK #{ok ? "PASS" : "FAIL"} #{name}#{detail ? " :: #{JSON.generate(detail)[0, 400]}" : ""}")
    ok
  end

  def execute(mode, load_seconds, producer_threads = [])
    oldc = Faktory::Client.new(url: broker_url(OLD_HOST), timeout: 10)
    newc = Faktory::Client.new(url: broker_url(NEW_HOST), timeout: 10)
    File.write(File.join(@run_dir, "boot-op"), Time.now.utc.iso8601(3))

    if mode == "fleet"
      %w[0 1 2].each do |role|
        unless wait_for_file(File.join(@run_dir, "boot-#{role}"), 90)
          raise "missing producer boot-#{role}"
        end
      end
      File.write(File.join(@run_dir, "go"), Time.now.utc.iso8601(3))
      log_line("barrier released; three production containers warming up")
      sleep 12
    else
      sleep 2
    end

    go_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    stop_writer = Thread.new do
      sleep load_seconds
      File.write(File.join(@run_dir, "stop"), Time.now.utc.iso8601(3))
    end

    biz_a = "SUMMARY-#{TAG}-A"
    biz_b = "SUMMARY-#{TAG}-B"
    biz_c = "SUMMARY-#{TAG}-C"

    jid_a_old, jid_a_new = stage_same_number_pair(oldc, newc, biz_a)
    jid_b, holder_b = stage_running_case(oldc, biz_b)
    jid_c = stage_retry_case(oldc, biz_c)

    start_summary_consumers(go_at + 165)

    # Case A: the safe cancellation is bound to the OLD broker and the exact OLD jid.
    cancel_started = mono_ms
    result_a = oldc.cancel_job(jid_a_old, business_key: biz_a)
    cancel_a_ms = mono_ms - cancel_started
    state_a_old_after = oldc.job_state(jid_a_old)
    state_a_new = newc.job_state(jid_a_new)
    @metrics[:cancel_a_ms] = cancel_a_ms.round(2)

    check("A1 old pending-retry exact JID cancel => canceled", result_a.status == :canceled, result_a.to_h)
    check("A2 cancellation disposition returned within 2s", cancel_a_ms < DISPOSITION_LIMIT_MS, { ms: cancel_a_ms.round(2) })
    check("A3 old broker no longer holds the canceled JID", state_a_old_after.location == :none, state_a_old_after.to_h)
    check("A4 new broker same-number twin untouched in retries",
          state_a_new.location == :retries && state_a_new.jid == jid_a_new, state_a_new.to_h)
    check("A5 result names the old broker endpoint", result_a.broker == "#{OLD_HOST}:#{PORT}", result_a.broker)

    # Case C: business identity guard refuses a mismatched key, then exact cancel succeeds.
    wrong = oldc.cancel_job(jid_c, business_key: "SUMMARY-WRONG-#{TAG}")
    state_c_still = oldc.job_state(jid_c)
    check("C1 mismatched business key aborts without mutation", wrong.status == :identity_mismatch, wrong.to_h)
    check("C2 guard left the C retry entry in place", state_c_still.location == :retries, state_c_still.to_h)
    result_c = oldc.cancel_job(jid_c, business_key: biz_c)
    check("C3 correct identity + exact JID cancels C", result_c.status == :canceled, result_c.to_h)

    # Case B: already started => explicit, non-destructive clear result; holder completes it.
    result_b = oldc.cancel_job(jid_b, business_key: biz_b)
    check("B1 already-running job gets :running disposition", result_b.status == :running, result_b.to_h)
    holder_b.ack(jid_b)
    @summaries.write(broker: "old", biz: biz_b, jid: jid_b, jobtype: "SummaryAggregateJob",
                    outcome: "produced", note: "completed by the held worker after clear running result",
                    at: Time.now.utc.iso8601(3))
    holder_b.close rescue nil

    # Case D: unknown JID => clear not-found.
    jid_d = "missing-jid-" + SecureRandom.hex(10)
    result_d = oldc.cancel_job(jid_d)
    check("D1 unknown JID reports not_found", result_d.status == :not_found, result_d.to_h)

    # Disposition query latency: repeated real state reads of the surviving twin.
    query_ms = []
    20.times do
      began = mono_ms
      newc.job_state(jid_a_new)
      query_ms << mono_ms - began
    end
    query_max = query_ms.max.round(2)
    query_p99 = query_ms.sort[(query_ms.length * 0.99).ceil - 1].round(2)
    @metrics[:state_query_max_ms] = query_max
    @metrics[:state_query_p99_ms] = query_p99
    check("Q1 every disposition query answers within 2s", query_max < DISPOSITION_LIMIT_MS,
          { max_ms: query_max, p99_ms: query_p99, samples: query_ms.size })

    # Wait for the NEW same-number twin's retry to fire and its summary to be produced once.
    produced_a = wait_for_summary(jid_a_new, 120)
    check("A6 new twin retry delivered exactly one valid summary on new broker",
          produced_a && produced_a["broker"] == "new" && produced_a["outcome"] == "produced", produced_a)

    # Let the load window finish and collect producer evidence.
    if mode == "fleet"
      %w[0 1 2].each do |role|
        unless wait_for_file(File.join(@run_dir, "done-#{role}"), 120)
          raise "producer #{role} did not finish"
        end
      end
    else
      producer_threads.each { |thread| thread.join(120) }
    end
    stop_writer.join(5)

    reconcile_load
    reconcile_summaries(biz_a, jid_a_old, jid_a_new, biz_b, jid_b, biz_c)
    run_latency_benchmarks(oldc)

    oldc.close rescue nil
    newc.close rescue nil
    @summary_threads.each { |thread| thread.join(5) }
    @summaries.close
    write_verdict(mode)
  rescue StandardError => error
    log_line("OPERATOR FATAL #{error.class}: #{error.message}")
    log_line(error.backtrace.first(12).join("\n"))
    @checks << { name: "operator_exception", ok: false, detail: "#{error.class}: #{error.message}" }
    write_verdict(mode, fatal: "#{error.class}: #{error.message}")
    exit 1
  end

  private

  def push_summary(client, side, biz, case_id, queue)
    jid = "sum-#{case_id}-#{side}-" + SecureRandom.hex(8)
    payload = {
      "jid" => jid,
      "jobtype" => "SummaryAggregateJob",
      "queue" => queue,
      "args" => [{ "summary_no" => biz, "case" => case_id, "side" => side }],
      "custom" => { "business_key" => biz, "case" => case_id, "side" => side },
      "retry" => 25
    }
    returned = client.push(payload)
    raise "push returned #{returned.inspect} for #{jid}" unless returned == jid
    payload
  end

  def fail_enqueued_once(client, queue, expected_jid)
    job = client.fetch(queue)
    raise "expected fetch of #{expected_jid}, got #{job&.dig("jid")}" unless job && job["jid"] == expected_jid
    client.fail(expected_jid, RuntimeError.new("simulated upstream summary failure before retry"))
  end

  def stage_same_number_pair(oldc, newc, biz)
    old_payload = push_summary(oldc, "old", biz, "A", "cancel-A")
    new_payload = push_summary(newc, "new", biz, "A", "cancel-A")
    fail_enqueued_once(oldc, "cancel-A", old_payload["jid"])
    fail_enqueued_once(newc, "cancel-A", new_payload["jid"])
    wait_location(oldc, old_payload["jid"], :retries, 8)
    wait_location(newc, new_payload["jid"], :retries, 8)
    log_line("staged same-number pair biz=#{biz} old=#{old_payload["jid"]} new=#{new_payload["jid"]}")
    [old_payload["jid"], new_payload["jid"]]
  end

  def stage_running_case(oldc, biz)
    payload = push_summary(oldc, "old", biz, "B", "cancel-B")
    holder = Faktory::Client.new(url: broker_url(OLD_HOST), timeout: 10)
    job = holder.fetch("cancel-B")
    raise "holder expected #{payload["jid"]}, got #{job&.dig("jid")}" unless job && job["jid"] == payload["jid"]
    wait_location(oldc, payload["jid"], :busy, 8)
    log_line("staged already-running case biz=#{biz} jid=#{payload["jid"]} held by operator worker")
    [payload["jid"], holder]
  end

  def stage_retry_case(oldc, biz)
    payload = push_summary(oldc, "old", biz, "C", "cancel-C")
    fail_enqueued_once(oldc, "cancel-C", payload["jid"])
    wait_location(oldc, payload["jid"], :retries, 8)
    payload["jid"]
  end

  def wait_location(client, jid, expected, timeout)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    state = client.job_state(jid)
    while state.location != expected && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      sleep 0.25
      state = client.job_state(jid)
    end
    state
  end

  def start_summary_consumers(deadline_monotonic)
    @summary_threads = [["old", OLD_HOST], ["new", NEW_HOST]].map do |broker, host|
      Thread.new do
        client = Faktory::Client.new(url: broker_url(host), timeout: 10)
        while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline_monotonic
          job = client.fetch(*CANCEL_QUEUES)
          if job
            biz = job.dig("custom", "business_key") || job.dig("args", 0, "summary_no")
            sleep 0.002
            @summaries.write(broker: broker, biz: biz, jid: job["jid"],
                            jobtype: job["jobtype"], outcome: "produced",
                            at: Time.now.utc.iso8601(3))
            client.ack(job["jid"])
          else
            sleep 0.05
          end
        end
        client.close rescue nil
      rescue StandardError => error
        log_line("summary consumer #{broker} error: #{error.class}: #{error.message}")
      end
    end
  end

  def wait_for_summary(jid, timeout)
    path = File.join(@run_dir, "summaries.jsonl")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      if File.exist?(path)
        File.readlines(path).reverse.each do |line|
          record = JSON.parse(line) rescue next
          return record if record["jid"] == jid && record["outcome"] == "produced"
        end
      end
      sleep 0.5
    end
    nil
  end

  def producer_records
    records = []
    Dir.glob(File.join(@run_dir, "producer-*.jsonl")).each do |path|
      File.readlines(path).each do |line|
        records << (JSON.parse(line) rescue nil)
      end
    end
    records.compact
  end

  def reconcile_load
    records = producer_records
    pushes = Hash.new(0)
    completions = Hash.new(0)
    push_errors = []
    failures = []
    push_latencies = []
    per_broker_p99 = {}

    records.each do |record|
      case record["kind"]
      when "push"
        if record["ok"]
          key = [record["broker"], record["work_id"]]
          pushes[key] += 1
          push_latencies << record["push_ms"] if record["push_ms"]
          (per_broker_p99[record["broker"]] ||= []) << record["push_ms"]
        else
          push_errors << record
        end
      when "complete"
        if record["outcome"] == "ok"
          completions[[record["broker"], record["work_id"]]] += 1
        else
          failures << record
        end
      end
    end

    mismatched = pushes.keys.reject { |key| completions[key] == pushes[key] }
    duplicate_completions = completions.select { |key, count| count > pushes[key] }.to_h
    total_pushes = pushes.values.sum
    total_completions = completions.values.sum
    p99 = percentile(push_latencies, 99)
    p50 = percentile(push_latencies, 50)
    broker_p99 = per_broker_p99.transform_values { |values| percentile(values.sort, 99) }

    @metrics[:load] = {
      pushes: total_pushes,
      completions: total_completions,
      push_errors: push_errors.size,
      consumer_failures: failures.size,
      mismatched_work_items: mismatched.size,
      duplicate_completion_keys: duplicate_completions.size,
      push_p50_ms: p50.round(3),
      push_p99_ms: p99.round(3),
      push_p99_by_broker_ms: broker_p99.transform_values { |v| v.round(3) },
      producer_files: Dir.glob(File.join(@run_dir, "producer-*.jsonl")).size
    }

    check("L1 all dual-write pushes succeeded (zero push failures)", push_errors.empty?, push_errors.first(3))
    check("L2 all legitimate jobs consumed without handler failure", failures.empty?, failures.first(3))
    check("L3 every pushed work item has exactly one completion",
          mismatched.empty? && duplicate_completions.empty?,
          { mismatched: mismatched.first(5), duplicates: duplicate_completions.first(5) })
    check("L4 sustained load volume observed", total_pushes >= (MODE == "solo" ? 300 : 3000),
          { pushes: total_pushes, completions: total_completions })
    check("L5 under-load enqueue P99 below 40ms absolute bound", p99 < P99_DELTA_LIMIT_MS,
          { p99_ms: p99.round(3), by_broker: broker_p99 })
  end

  def reconcile_summaries(biz_a, jid_a_old, jid_a_new, biz_b, jid_b, biz_c)
    records = []
    path = File.join(@run_dir, "summaries.jsonl")
    records = File.readlines(path).map { |line| JSON.parse(line) rescue nil }.compact if File.exist?(path)

    a_records = records.select { |r| r["biz"] == biz_a }
    a_new = a_records.find { |r| r["jid"] == jid_a_new && r["broker"] == "new" }
    a_old = a_records.select { |r| r["broker"] == "old" }
    b_records = records.select { |r| r["biz"] == biz_b }
    c_records = records.select { |r| r["biz"] == biz_c }

    check("S1 same-number case yields exactly one valid summary (new side)",
          a_records.size == 1 && a_new && a_new["outcome"] == "produced", a_records)
    check("S2 canceled old operation produced no summary", a_old.empty?, a_old)
    check("S3 already-started case completed once with clear outcome",
          b_records.size == 1 && b_records.first["jid"] == jid_b, b_records)
    check("S4 identity-guarded/canceled C produced no summary", c_records.empty?, c_records)
  end

  def run_latency_benchmarks(_oldc)
    seed_lib = File.join(WORK, "scenario", "seed-lib", "lib")
    fixed = run_bench("fixed", File.join(WORK, "lib"), OLD_HOST, 400)
    @metrics[:bench_fixed] = fixed
    if File.directory?(seed_lib)
      seed = run_bench("seed", seed_lib, OLD_HOST, 400)
      @metrics[:bench_seed] = seed
      delta = fixed["p99_ms"] - seed["p99_ms"]
      @metrics[:p99_delta_ms] = delta.round(4)
      check("P1 enqueue P99 regression vs seed code under 40ms", delta < P99_DELTA_LIMIT_MS,
            { fixed_p99_ms: fixed["p99_ms"], seed_p99_ms: seed["p99_ms"], delta_ms: delta.round(4) })
    else
      @metrics[:p99_delta_ms] = nil
      log_line("P1 seed library absent; A/B P99 delta skipped (under-load P99 recorded from producer stream)")
    end
    check("P2 benchmark pushes had no errors", fixed["errors"] == 0, fixed)
  end

  def run_bench(label, rubylib, host, samples)
    env = ENV.to_h.merge("RUBYLIB" => rubylib)
    output, status = Open3.capture2e(
      env, "ruby", File.join(WORK, "scenario", "push_bench.rb"),
      label, host, samples.to_s, "bench-ab", chdir: WORK
    )
    raise "bench #{label} failed (#{status.exitstatus}): #{output.last(800)}" unless status.success?
    line = output.lines.map(&:strip).reverse.find { |candidate| candidate.start_with?("{") }
    JSON.parse(line)
  end

  def percentile(values, percent)
    return 0.0 if values.empty?
    sorted = values.sort
    index = (sorted.length * percent / 100.0).ceil - 1
    sorted[[index, 0].max]
  end

  def write_verdict(mode, fatal: nil)
    all_ok = @checks.all? { |check| check[:ok] }
    verdict = {
      question: "feedback-20261210-system-storage-400-T020",
      title: "跨库回退后手工撤销待重试定位错件",
      tag: TAG,
      mode: mode,
      peers: PEERS,
      old_host: OLD_HOST,
      new_host: NEW_HOST,
      all_ok: all_ok && fatal.nil?,
      fatal: fatal,
      checks: @checks,
      metrics: @metrics,
      at: Time.now.utc.iso8601(3)
    }
    File.write(File.join(@run_dir, "verdict.json"), JSON.pretty_generate(verdict))
    File.write(File.join(WORK, "scenario", "runs", "verdict-latest.json"), JSON.pretty_generate(verdict)) if File.directory?(File.join(WORK, "scenario", "runs"))
    puts "VERDICT_LINE #{JSON.generate(verdict)}"
    log_line("verdict all_ok=#{verdict[:all_ok]} checks=#{@checks.size} failed=#{@checks.count { |c| !c[:ok] }}")
    exit(verdict[:all_ok] ? 0 : 1)
  end
end

def run_solo
  producer_threads = %w[s0 s1 s2].map do |role|
    producer = Producer.new(role, RUN_DIR, OLD_HOST, NEW_HOST)
    Thread.new { producer.run(SOLO_LOAD_SECONDS + 60, barrier: false) }
  end
  Operator.new(RUN_DIR).execute("solo", SOLO_LOAD_SECONDS, producer_threads)
end

if MODE == "solo" || PEERS == 1
  run_solo
elsif PEER < 3
  Producer.new(PEER, RUN_DIR, OLD_HOST, NEW_HOST).run(175, barrier: true)
else
  Operator.new(RUN_DIR).execute("fleet", FLEET_LOAD_SECONDS)
end
