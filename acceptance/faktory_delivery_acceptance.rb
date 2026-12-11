#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end acceptance for T024: business-identity idempotent enqueue around
# a Faktory broker cutover with one late acknowledgement.
#
# Run inside the isolated lab (two real Faktory brokers + 3 peer containers):
#   python3 .lab/lab.py --peers 3 --seconds 240 -- \
#     ruby acceptance/faktory_delivery_acceptance.rb
#
# Fast local self-check with an in-process fake broker:
#   ACCEPT_LOCAL=1 ruby -Ilib -I.venv/gems/gems/connection_pool-3.0.3/lib \
#     acceptance/faktory_delivery_acceptance.rb
#
# Peer 0 drives the cutover/late-reply scenario and aggregates the three
# production-style health peers; peers 1 and 2 only run continuous health
# commits against both brokers.  Evidence:
#   acceptance/acceptance-result.json
#   acceptance/run-records.jsonl
require "json"
require "socket"
require "thread"
require "fileutils"
require "time"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__)) unless $LOAD_PATH.include?(File.expand_path("../lib", __dir__))
require "faktory"

ACCEPT_DIR = __dir__
RUNTIME_DIR = File.join(ACCEPT_DIR, "runtime")
RESULT_PATH = File.join(ACCEPT_DIR, "acceptance-result.json")
RECORDS_PATH = File.join(ACCEPT_DIR, "run-records.jsonl")
HEALTH_SECONDS = Integer(ENV["ACCEPT_HEALTH_SECONDS"] || 45)
# Pushes per second per health worker thread (two threads per peer).  Pacing
# keeps the three-container load continuous but realistic instead of flooding
# the 192 MiB broker with hundreds of thousands of jobs.
HEALTH_RATE_PER_THREAD = Float(ENV["ACCEPT_HEALTH_RATE"] || 20)
LATE_DELAY = Float(ENV["ACCEPT_LATE_DELAY"] || 2.0)
P95_LIMIT_S = 0.040
PENDING_CAP = Faktory::DeliveryLedger::DEFAULT_CAPACITY

def monotonic_now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def percentile(sorted_values, ratio)
  return 0.0 if sorted_values.empty?
  index = (sorted_values.length * ratio).ceil - 1
  sorted_values[[index, 0].max]
end

def append_record(event)
  line = JSON.generate(event.merge(at: Time.now.utc.iso8601(3)))
  File.open(RECORDS_PATH, "a") do |io|
    io.flock(File::LOCK_EX)
    io.puts(line)
    io.flock(File::LOCK_UN)
  end
  puts "[record] #{event[:type] || event["type"]}: #{line[0, 240]}"
rescue StandardError => e
  warn "record write failed: #{e.message}"
end

class Reporter
  attr_reader :checks

  def initialize(peer)
    @peer = peer
    @checks = []
  end

  def check(name, ok, detail = {})
    ok = !!ok
    @checks << {name: name, ok: ok, detail: stringify(detail)}
    puts "CHECK #{ok ? "PASS" : "FAIL"} #{name} #{JSON.generate(stringify(detail))}"
    append_record(type: "check", peer: @peer, name: name, ok: ok, detail: stringify(detail))
    ok
  end

  def passed?
    @checks.all? { |c| c[:ok] }
  end

  def summary
    {total: @checks.length, passed: @checks.count { |c| c[:ok] }, failed: @checks.count { |c| !c[:ok] }}
  end

  private

  def stringify(detail)
    detail.transform_values { |v| v.is_a?(Numeric) ? v.round(6) : v.to_s }
  end
end

# Minimal Faktory-protocol broker used by ACCEPT_LOCAL=1 iteration.  It speaks
# just enough of the line/bulk protocol for the real gem client and supports
# queue drain via FETCH/ACK.
class FakeFaktoryBroker
  def initialize(host = "127.0.0.1", port = 0)
    @host = host
    @server = TCPServer.new(host, port)
    @port = @server.addr[1]
    @queues = Hash.new { |h, q| h[q] = [] }
    @mutex = Mutex.new
    @threads = []
    @stop = false
  end

  attr_reader :port

  def start
    Thread.new do
      until @stop
        client = @server.accept
        @threads << Thread.new { serve(client) }
      end
    rescue IOError
      nil
    end
  end

  def queued(key)
    @mutex.synchronize { @queues.values.flatten.select { |j| j.dig("custom", "biz_key") == key } }
  end

  def queue_size(name)
    @mutex.synchronize { @queues[name.to_s].length }
  end

  def stop
    @stop = true
    @server.close rescue nil
  end

  private

  def serve(sock)
    sock.write("+HI #{JSON.generate("v" => 2)}\r\n")
    while (line = sock.gets)
      line = line.strip
      next if line.empty?
      command, argument = line.split(" ", 2)
      case command
      when "HELLO"
        sock.write("+OK\r\n")
      when "END"
        sock.write("+OK\r\n")
        break
      when "PUSH"
        payload = JSON.parse(argument)
        @mutex.synchronize { @queues[payload["queue"] || "default"] << payload }
        sock.write("+OK\r\n")
      when "FETCH"
        queues = line.split(" ")[1..] || ["default"]
        job = nil
        @mutex.synchronize do
          queues.each do |q|
            job = @queues[q]&.shift
            break if job
          end
        end
        if job
          data = JSON.generate(job)
          sock.write("$#{data.bytesize}\r\n#{data}\r\n")
        else
          sock.write("$-1\r\n")
        end
      when "ACK", "FAIL"
        sock.write("+OK\r\n")
      when "FLUSH"
        @mutex.synchronize { @queues.clear }
        sock.write("+OK\r\n")
      when "INFO"
        sock.write("+#{JSON.generate("server" => {"description" => "Faktory fake"})}\r\n")
      else
        sock.write("+OK\r\n")
      end
    end
  rescue StandardError
    nil
  ensure
    sock.close rescue nil
  end
end

# Transparent TCP proxy with a one-shot, scripted delay on the first PUSH
# acknowledgement.  It also counts PUSH commands and records business keys,
# giving broker-side proof that a coalesced re-report never sent a second PUSH.
class FaultProxy
  def initialize(upstream_host, upstream_port, delay:, tag:)
    @upstream_host = upstream_host
    @upstream_port = upstream_port
    @delay = delay
    @tag = tag
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @mutex = Mutex.new
    @push_count = 0
    @keys = []
    @armed = false
    @injected = false
    @stop = false
    @threads = []
  end

  attr_reader :port, :tag

  def start
    Thread.new do
      until @stop
        client = @server.accept
        upstream = TCPSocket.new(@upstream_host, @upstream_port)
        @threads << Thread.new { relay(client, upstream, :c2s) }
        @threads << Thread.new { relay(upstream, client, :s2c) }
      end
    rescue IOError, Errno::EBADF
      nil
    end
  end

  def stats
    @mutex.synchronize do
      {tag: @tag, port: @port, push_count: @push_count, keys: @keys.dup,
       armed: @armed, injected: @injected}
    end
  end

  def stop
    @stop = true
    @server.close rescue nil
  end

  private

  def relay(src, dst, direction)
    buffer = +""
    while (chunk = src.readpartial(16_384))
      buffer << chunk
      while (line = extract_line!(buffer))
        if direction == :c2s
          inspect_command(line)
          dst.write(line)
        else
          inspect_reply(line, dst)
        end
      end
    end
    dst.write(buffer) unless buffer.empty?
  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE, IOError
    nil
  ensure
    src.close rescue nil
    dst.close rescue nil
  end

  # The Ruby client terminates commands with "\n" (IO#puts) while Faktory
  # replies use "\r\n"; return the complete line including its terminator.
  def extract_line!(buffer)
    newline = buffer.index("\n")
    return nil unless newline
    buffer.slice!(0, newline + 1)
  end

  def inspect_command(line)
    return unless line.start_with?("PUSH ")
    @mutex.synchronize do
      @push_count += 1
      @armed = true
      begin
        payload = JSON.parse(line[5..].strip)
        @keys << (payload.dig("custom", "biz_key") || payload["jid"])
      rescue JSON::ParserError
        @keys << "unparseable"
      end
    end
  end

  def inspect_reply(line, dst)
    if @delay.positive? && !@injected
      should_delay = @mutex.synchronize { @armed && !@injected && line.start_with?("+OK") }
      if should_delay
        @mutex.synchronize { @injected = true }
        sleep @delay
        append_record(type: "late-reply-injected", proxy: @tag, delay_s: @delay)
      end
    end
    dst.write(line)
  end
end

# Continuous health commits from one production-style peer container.
class HealthLoad
  Result = Struct.new(:peer, :attempts, :successes, :failures, :p95_ms, :p99_ms,
                      :old_attempts, :new_attempts, :errors, keyword_init: true)

  def initialize(peer, old_url, new_url, duration_s)
    @peer = peer
    @duration_s = duration_s
    @pools = [Faktory::Connection.create(url: old_url), Faktory::Connection.create(url: new_url)]
    @latencies = []
    @mutex = Mutex.new
    @counts = [{attempts: 0, success: 0, failure: 0}, {attempts: 0, success: 0, failure: 0}]
    @errors = Hash.new(0)
  end

  def run
    stop_at = monotonic_now + @duration_s
    interval = HEALTH_RATE_PER_THREAD.positive? ? 1.0 / HEALTH_RATE_PER_THREAD : 0.0
    threads = 2.times.map do |worker_index|
      Thread.new do
        seq = 0
        while monotonic_now < stop_at
          cycle_started = monotonic_now
          target = (seq += 1) % 2
          pool = @pools[target]
          started = monotonic_now
          @mutex.synchronize { @counts[target][:attempts] += 1 }
          begin
            pool.with do |client|
              client.push("jobtype" => "HealthProbeJob",
                          "args" => [@peer, worker_index, seq],
                          "queue" => "health")
            end
            elapsed = (monotonic_now - started) * 1000.0
            @mutex.synchronize do
              @latencies << elapsed
              @counts[target][:success] += 1
            end
          rescue StandardError => e
            @mutex.synchronize do
              @counts[target][:failure] += 1
              @errors[e.class.name] += 1
            end
          end
          if interval.positive?
            cycle_elapsed = monotonic_now - cycle_started
            sleep(interval - cycle_elapsed) if cycle_elapsed < interval
          end
        end
      end
    end
    threads.each(&:join)
    build_result
  ensure
    @pools.each { |pool| pool.shutdown rescue nil }
  end

  private

  def build_result
    sorted = @latencies.sort
    total_attempts = @counts.sum { |c| c[:attempts] }
    total_success = @counts.sum { |c| c[:success] }
    total_failure = @counts.sum { |c| c[:failure] }
    Result.new(
      peer: @peer,
      attempts: total_attempts,
      successes: total_success,
      failures: total_failure,
      p95_ms: percentile(sorted, 0.95).round(3),
      p99_ms: percentile(sorted, 0.99).round(3),
      old_attempts: @counts[0][:attempts],
      new_attempts: @counts[1][:attempts],
      errors: @errors.to_h
    )
  end
end

def drain_biz_jobs(host, port, queue, biz_key)
  client = Faktory::Client.new(url: "tcp://#{host}:#{port}", timeout: 8)
  found = []
  begin
    loop do
      job = client.fetch(queue)
      break unless job
      if job.dig("custom", "biz_key") == biz_key
        found << {"jid" => job["jid"], "biz_key" => job.dig("custom", "biz_key"),
                  "args" => job["args"], "queue" => job["queue"]}
      end
      client.ack(job["jid"])
    end
  ensure
    client.close rescue nil
  end
  found
rescue StandardError => e
  warn "drain failed for #{biz_key} on #{host}:#{port}: #{e.class}: #{e.message}"
  []
end

def drain_all_report_keys(host, port, queue)
  client = Faktory::Client.new(url: "tcp://#{host}:#{port}", timeout: 8)
  jobs = []
  begin
    loop do
      job = client.fetch(queue)
      break unless job
      jobs << {"jid" => job["jid"], "biz_key" => job.dig("custom", "biz_key"),
               "args" => job["args"], "queue" => job["queue"]}
      client.ack(job["jid"])
    end
  ensure
    client.close rescue nil
  end
  jobs
end

# Drain every job from a report queue and ACK each exactly once.  Key matching
# is done by the caller so a drain for one key never consumes another key's
# evidence.
def drain_report_queue(host, port, queue)
  drain_all_report_keys(host, port, queue)
end

def wait_for_file(path, deadline_s)
  deadline = monotonic_now + deadline_s
  until File.file?(path) || monotonic_now > deadline
    sleep 0.1
  end
  File.file?(path)
end

def write_json_atomic(path, payload)
  FileUtils.mkdir_p(File.dirname(path))
  tmp = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
  File.write(tmp, JSON.pretty_generate(payload))
  File.rename(tmp, path)
end

def run_health_peer(peer, old_host, old_port, new_host, new_port)
  FileUtils.mkdir_p(RUNTIME_DIR)
  load = HealthLoad.new(peer, "tcp://#{old_host}:#{old_port}", "tcp://#{new_host}:#{new_port}", HEALTH_SECONDS)
  result = load.run
  path = File.join(RUNTIME_DIR, "health-peer-#{peer}.json")
  write_json_atomic(path, result.to_h)
  puts "PEER_HEALTH_SUMMARY #{JSON.generate(result.to_h)}"
  append_record(result.to_h.merge(type: "health-peer"))
  exit(result.failures.zero? ? 0 : 1)
end

def run_orchestrator(old_host, old_port, new_host, new_port, local_brokers)
  FileUtils.mkdir_p(RUNTIME_DIR)
  reporter = Reporter.new(0)
  started_at = Time.now.utc.iso8601(3)
  append_record(type: "scenario-start", old: "#{old_host}:#{old_port}",
                new: "#{new_host}:#{new_port}", peers: Integer(ENV["LAB_PEERS"] || 1),
                local: !local_brokers.nil?, pending_cap: PENDING_CAP)

  old_proxy = FaultProxy.new(old_host, old_port, delay: LATE_DELAY, tag: "old")
  new_proxy = FaultProxy.new(new_host, new_port, delay: 0.0, tag: "new")
  old_proxy.start
  new_proxy.start
  sleep 0.3

  # Peer 0 is itself one of the three production containers: run health commits
  # in the background for the whole switch/rollback window.
  health = HealthLoad.new(0, "tcp://#{old_host}:#{old_port}", "tcp://#{new_host}:#{new_port}", HEALTH_SECONDS)
  health_thread = Thread.new { health_result = health.run; write_json_atomic(File.join(RUNTIME_DIR, "health-peer-0.json"), health_result.to_h); health_result }

  benchmark = run_benchmark(reporter, old_host, old_port)

  scenario = run_cutover_scenario(reporter, old_proxy, new_proxy, old_host, old_port, new_host, new_port)
  cap = run_cap_check(reporter)
  rollback = scenario[:rollback]

  peer_health = [health_thread.value.to_h]
  expected_peers = Integer(ENV["ACCEPT_EXPECT_PEERS"] || ENV["LAB_PEERS"] || 3)
  (1...expected_peers).each do |peer|
    path = File.join(RUNTIME_DIR, "health-peer-#{peer}.json")
    if wait_for_file(path, HEALTH_SECONDS + 30)
      peer_health << JSON.parse(File.read(path))
    else
      reporter.check("health-peer-#{peer}-evidence", false, reason: "missing health result")
    end
  end

  aggregate_health(reporter, peer_health, expected_peers)

  result = {
    question_id: "feedback-20261210-system-storage-400-T024",
    title: "批量投递部分返回不明后错误重发",
    started_at: started_at,
    finished_at: Time.now.utc.iso8601(3),
    acceptance_summary: reporter.summary,
    checks: reporter.checks,
    benchmark: benchmark,
    cutover: scenario[:summary],
    cap: cap,
    rollback: rollback,
    health: peer_health,
    proxy_stats: {old: old_proxy.stats, new: new_proxy.stats}
  }
  write_json_atomic(RESULT_PATH, result)
  append_record(type: "acceptance-result", result: reporter.summary, result_path: RESULT_PATH)
  puts "ACCEPTANCE_SUMMARY #{JSON.generate(reporter.summary.merge(result_path: RESULT_PATH))}"

  old_proxy.stop
  new_proxy.stop
  local_brokers&.each(&:stop)
  exit(reporter.passed? ? 0 : 1)
ensure
  old_proxy&.stop
  new_proxy&.stop
  local_brokers&.each(&:stop)
end

def run_benchmark(reporter, old_host, old_port)
  warmup = 16
  measured = 128
  raw_pool = Faktory::Connection.create(url: "tcp://#{old_host}:#{old_port}")
  idem_pool = Faktory::Connection.create(url: "tcp://#{old_host}:#{old_port}")
  delivery = Faktory::IdempotentDelivery.new(pool: idem_pool,
                                             ledger: Faktory::DeliveryLedger.new(capacity: 256))

  make_job = lambda do |i|
    {"jobtype" => "HealthProbeJob", "queue" => "bench",
     "args" => ["bench", i], "custom" => {"bench" => true, "i" => i}}
  end

  warmup.times do |i|
    raw_pool.with { |c| c.push(make_job.call(900_000 + i)) }
    delivery.submit("bench-warm-#{i}-#{Process.pid}", make_job.call(900_100 + i))
  end

  raw_lat = []
  measured.times do |i|
    t0 = monotonic_now
    raw_pool.with { |c| c.push(make_job.call(i)) }
    raw_lat << (monotonic_now - t0) * 1000.0
  end

  idem_lat = []
  measured.times do |i|
    t0 = monotonic_now
    delivery.submit("bench-key-#{i}-#{Process.pid}", make_job.call(10_000 + i))
    idem_lat << (monotonic_now - t0) * 1000.0
  end

  raw_sorted = raw_lat.sort
  idem_sorted = idem_lat.sort
  raw_p95 = percentile(raw_sorted, 0.95) / 1000.0
  idem_p95 = percentile(idem_sorted, 0.95) / 1000.0
  delta = idem_p95 - raw_p95

  reporter.check("benchmark-p95-overhead-under-40ms", delta < P95_LIMIT_S,
                 raw_p95_s: raw_p95, idempotent_p95_s: idem_p95,
                 delta_s: delta, limit_s: P95_LIMIT_S, samples: measured)
  {raw_p95_ms: (raw_p95 * 1000).round(3), idempotent_p95_ms: (idem_p95 * 1000).round(3),
   delta_ms: (delta * 1000).round(3), limit_ms: 40, samples: measured}
ensure
  raw_pool.shutdown rescue nil
  idem_pool.shutdown rescue nil
end

def run_cutover_scenario(reporter, old_proxy, new_proxy, old_host, old_port, new_host, new_port)
  biz_key = "EXT-REPORT-20261212-0007#piece-0004"
  genuine_key_1 = "EXT-REPORT-20261212-0008"
  genuine_key_2 = "EXT-REPORT-20261212-0008-REGEN"
  rollback_key = "EXT-REPORT-20261212-0009#piece-1"
  identical_content = {"report_no" => "R-2026-0008", "generated" => true,
                       "lines" => [{"code" => "A", "qty" => 12}, {"code" => "B", "qty" => 7}]}

  piece_job = lambda do |key, content|
    {"jobtype" => "ReportPieceJob", "queue" => "report-pieces",
     "args" => [content], "custom" => {"biz_key" => key, "external" => key}}
  end

  delivery = Faktory::IdempotentDelivery.new(
    broker_url: "tcp://127.0.0.1:#{old_proxy.port}", wait_timeout: 12, name: "report-cutover"
  )

  # 1) First submission to OLD; its acknowledgement is held back by the proxy.
  first_thread = Thread.new { delivery.submit(biz_key, piece_job.call(biz_key, {"report_no" => "R-2026-0007", "piece" => 4})) }
  deadline = monotonic_now + 10
  until old_proxy.stats[:injected] || monotonic_now > deadline
    sleep 0.02
  end
  reporter.check("late-answer-was-injected-on-old-broker", old_proxy.stats[:injected],
                 proxy: "old", delay_s: LATE_DELAY)
  sleep 0.1

  # 2) Cut over to the target (new) broker while the old answer is still late.
  delivery.switch_broker("tcp://127.0.0.1:#{new_proxy.port}")
  append_record(type: "broker-switch", from: "old-proxy", to: "new-proxy", generation: delivery.generation)
  reporter.check("switch-bumps-generation", delivery.generation == 1, generation: delivery.generation)

  # 3) Re-report the SAME business submission while the old acknowledgement is
  #    still late and the original receipt is still pending.  It must resolve to
  #    the very same receipt/queue number without sending another PUSH.
  original_receipt = delivery.ledger.fetch(biz_key)
  repeat_receipt = delivery.submit(biz_key, piece_job.call(biz_key, {"report_no" => "R-2026-0007", "piece" => 4}), wait: 0)
  pending_coalesce = repeat_receipt.equal?(original_receipt) &&
                     repeat_receipt.jid == original_receipt.jid &&
                     repeat_receipt.pending?
  append_record(type: "coalesce-while-pending", key: biz_key,
                original_jid: original_receipt&.jid, repeat_jid: repeat_receipt.jid,
                repeat_state: repeat_receipt.state, coalesced: pending_coalesce)
  reporter.check("same-submission-coalesces-while-answer-pending", pending_coalesce,
                 original_jid: original_receipt&.jid, repeat_jid: repeat_receipt.jid,
                 repeat_state: repeat_receipt.state)
  reporter.check("re-report-did-not-push-to-new-broker", new_proxy.stats[:push_count] == 0,
                 new_push_count: new_proxy.stats[:push_count])
  reporter.check("old-proxy-saw-exactly-one-push-for-key",
                 old_proxy.stats[:push_count] == 1 && old_proxy.stats[:keys] == [biz_key],
                 old_stats: old_proxy.stats)

  # The late answer now lands and settles the original receipt.
  first_receipt = first_thread.value
  reporter.check("same-submission-reuses-queue-number-after-settlement",
                 repeat_receipt.jid == first_receipt.jid && repeat_receipt.key == biz_key,
                 original_jid: first_receipt.jid, repeat_jid: repeat_receipt.jid,
                 repeat_state: repeat_receipt.state)
  reporter.check("original-submission-confirmed-after-late-answer", first_receipt.confirmed?,
                 state: first_receipt.state, endpoint: first_receipt.endpoint,
                 generation: first_receipt.generation, error: first_receipt.error)
  reporter.check("coalesced-receipt-eventually-confirmed", repeat_receipt.confirmed?,
                 state: repeat_receipt.state)
  reporter.check("receipt-tagged-old-broker-generation-zero",
                 first_receipt.endpoint.end_with?(":#{old_proxy.port}") && first_receipt.generation == 0,
                 endpoint: first_receipt.endpoint, generation: first_receipt.generation)

  # 4) A genuinely separate, legitimately duplicate-generated report with
  #    identical content gets its own delivery AND its own receipt.
  genuine_1 = delivery.submit(genuine_key_1, piece_job.call(genuine_key_1, identical_content))
  genuine_2 = delivery.submit(genuine_key_2, piece_job.call(genuine_key_2, identical_content))
  reporter.check("genuine-duplicate-reports-get-distinct-queue-numbers",
                 genuine_1.confirmed? && genuine_2.confirmed? && genuine_1.jid != genuine_2.jid,
                 key1: genuine_key_1, jid1: genuine_1.jid, key2: genuine_key_2, jid2: genuine_2.jid)
  reporter.check("genuine-duplicate-reports-each-have-receipt",
                 delivery.ledger.fetch(genuine_key_1)&.confirmed? &&
                   delivery.ledger.fetch(genuine_key_2)&.confirmed?,
                 receipts: [delivery.ledger.fetch(genuine_key_1)&.to_h,
                            delivery.ledger.fetch(genuine_key_2)&.to_h])
  reporter.check("new-proxy-pushed-both-genuine-reports",
                 new_proxy.stats[:push_count] == 2 &&
                   new_proxy.stats[:keys].sort == [genuine_key_1, genuine_key_2].sort,
                 new_stats: new_proxy.stats)
  reporter.check("same-content-different-key-not-coalesced",
                 genuine_1.jid != first_receipt.jid && genuine_2.jid != first_receipt.jid)

  # 5) Broker-side truth via one full FETCH drain per real broker.  Draining
  #    and ACKing the whole report queue once keeps every key's evidence.
  sleep 0.2
  old_report_jobs = drain_report_queue(old_host, old_port, "report-pieces")
  new_report_jobs = drain_report_queue(new_host, new_port, "report-pieces")
  old_k7 = old_report_jobs.select { |j| j["biz_key"] == biz_key }
  new_k7 = new_report_jobs.select { |j| j["biz_key"] == biz_key }
  new_g1 = new_report_jobs.select { |j| j["biz_key"] == genuine_key_1 }
  new_g2 = new_report_jobs.select { |j| j["biz_key"] == genuine_key_2 }
  reporter.check("old-broker-holds-exactly-one-delivery-for-business-key",
                 old_k7.length == 1 && old_k7.first["jid"] == first_receipt.jid,
                 old_drain: old_k7)
  reporter.check("new-broker-holds-no-delivery-for-old-business-key",
                 new_k7.empty?, new_drain: new_k7)
  reporter.check("new-broker-holds-both-genuine-reports-with-matching-jids",
                 new_g1.length == 1 && new_g1.first["jid"] == genuine_1.jid &&
                   new_g2.length == 1 && new_g2.first["jid"] == genuine_2.jid,
                 drain1: new_g1, drain2: new_g2,
                 new_queue_keys: new_report_jobs.map { |j| j["biz_key"] })

  # 6) Rollback to the old broker; the one-shot delay is spent so traffic flows.
  delivery.rollback_broker("tcp://127.0.0.1:#{old_proxy.port}")
  append_record(type: "broker-rollback", to: "old-proxy", generation: delivery.generation)
  rollback_receipt = delivery.submit(rollback_key, piece_job.call(rollback_key, {"report_no" => "R-2026-0009", "piece" => 1}))
  sleep 0.2
  old_rb = drain_biz_jobs(old_host, old_port, "report-pieces", rollback_key)
  rollback_ok = rollback_receipt.confirmed? && rollback_receipt.generation == 2 &&
                old_rb.length == 1 && old_rb.first["jid"] == rollback_receipt.jid
  reporter.check("rollback-delivers-to-old-broker-with-receipt", rollback_ok,
                 receipt: rollback_receipt.to_h, drain: old_rb,
                 history: delivery.switch_history)

  summary = {
    biz_key: biz_key, original_jid: first_receipt.jid,
    repeat_jid: repeat_receipt.jid, coalesced: repeat_receipt.jid == first_receipt.jid,
    genuine: [{key: genuine_key_1, jid: genuine_1.jid}, {key: genuine_key_2, jid: genuine_2.jid}],
    rollback: {key: rollback_key, jid: rollback_receipt.jid, generation: rollback_receipt.generation},
    ledger_metrics: delivery.metrics,
    ledger_high_water_pending: delivery.high_water_pending
  }
  append_record(type: "cutover-summary", **summary)
  {summary: summary, rollback: {ok: rollback_ok, key: rollback_key, jid: rollback_receipt.jid}}
ensure
  delivery.close rescue nil
end

def run_cap_check(reporter)
  ledger = Faktory::DeliveryLedger.new(capacity: PENDING_CAP)
  PENDING_CAP.times do |i|
    ledger.admit("CAP-#{i}", jid: "cap-jid-#{i}", endpoint: "local", generation: 0)
  end
  reporter.check("pending-capacity-default-is-256", PENDING_CAP == 256, capacity: PENDING_CAP)
  reporter.check("ledger-holds-at-most-256-pending", ledger.pending_count == 256,
                 pending: ledger.pending_count, high_water: ledger.high_water_pending)

  receipts = Queue.new
  waiters = 4.times.map do |i|
    Thread.new do
      receipt, _action = ledger.admit("CAP-W#{i}", jid: "w#{i}", endpoint: "local",
                                       generation: 0, wait_timeout: 10)
      receipts << receipt
    end
  end

  deadline = monotonic_now + 12
  loop do
    break if waiters.all? { |thread| thread.join(0) } || monotonic_now > deadline
    ledger.snapshot[:receipts].select { |r| r[:state] == "pending" }.each do |r|
      ledger.confirm(r[:key])
    end
    sleep 0.05
  end
  waiters.each(&:join)

  waiter_receipts = 4.times.map { receipts.pop }
  max_pending = ledger.high_water_pending
  reporter.check("cap-waiters-admit-and-settle-without-exceeding-256",
                 waiters.all?(&:join) && waiter_receipts.size == 4 && max_pending <= 256,
                 high_water_pending: max_pending, waiter_keys: waiter_receipts.map(&:key))
  append_record(type: "cap-check", capacity: PENDING_CAP, high_water_pending: max_pending,
                metrics: ledger.metrics)
  {capacity: PENDING_CAP, high_water_pending: max_pending, metrics: ledger.metrics}
end

def aggregate_health(reporter, peer_health, expected_peers = 3)
  valid = peer_health.compact.select { |h| h.is_a?(Hash) }
  total_attempts = valid.sum { |h| Integer(h["attempts"] || h[:attempts] || 0) }
  total_success = valid.sum { |h| Integer(h["successes"] || h[:successes] || 0) }
  total_failures = valid.sum { |h| Integer(h["failures"] || h[:failures] || 0) }
  peers_present = valid.size
  per_peer = valid.map { |h| {"peer" => h["peer"] || h[:peer], "attempts" => h["attempts"] || h[:attempts],
                              "failures" => h["failures"] || h[:failures],
                              "p95_ms" => h["p95_ms"] || h[:p95_ms]} }
  reporter.check("three-production-peers-reported-health", peers_present == expected_peers,
                 expected: expected_peers, peers: per_peer)
  reporter.check("health-commits-zero-failures-during-switch-and-rollback",
                 total_failures == 0 && total_attempts >= 60,
                 attempts: total_attempts, successes: total_success, failures: total_failures,
                 per_peer: per_peer)
  append_record(type: "health-aggregate", peers: peers_present, attempts: total_attempts,
                successes: total_success, failures: total_failures, per_peer: per_peer)
  {peers: peers_present, attempts: total_attempts, successes: total_success, failures: total_failures}
end

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

FileUtils.mkdir_p(RUNTIME_DIR)

if ENV["ACCEPT_LOCAL"] == "1" || ENV["LAB_OLD_HOST"].nil?
  old_broker = FakeFaktoryBroker.new
  new_broker = FakeFaktoryBroker.new
  old_broker.start
  new_broker.start
  at_exit { old_broker.stop; new_broker.stop }
  puts "LOCAL_FAKE_BROKERS old=127.0.0.1:#{old_broker.port} new=127.0.0.1:#{new_broker.port}"
  if ENV["LAB_PEER"].to_i == 1
    run_health_peer(1, "127.0.0.1", old_broker.port, "127.0.0.1", new_broker.port)
  elsif ENV["LAB_PEER"].to_i == 2
    run_health_peer(2, "127.0.0.1", old_broker.port, "127.0.0.1", new_broker.port)
  else
    run_orchestrator("127.0.0.1", old_broker.port, "127.0.0.1", new_broker.port, [old_broker, new_broker])
  end
else
  old_host = ENV.fetch("LAB_OLD_HOST")
  old_port = Integer(ENV["LAB_OLD_PORT"] || 7419)
  new_host = ENV.fetch("LAB_NEW_HOST")
  new_port = Integer(ENV["LAB_NEW_PORT"] || 7419)
  peer = Integer(ENV["LAB_PEER"] || 0)
  puts "LAB_TOPOLOGY peer=#{peer} old=#{old_host}:#{old_port} new=#{new_host}:#{new_port} peers=#{ENV["LAB_PEERS"]}"
  if peer.zero?
    run_orchestrator(old_host, old_port, new_host, new_port, nil)
  else
    run_health_peer(peer, old_host, old_port, new_host, new_port)
  end
end
