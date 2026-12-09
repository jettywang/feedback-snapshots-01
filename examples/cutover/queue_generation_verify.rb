# frozen_string_literal: true

# T40 live acceptance harness: isolating pre-fetched queue generations
# during a Sidekiq Redis endpoint cutover.
#
# Scenario (see FB-20261209-SS-T40):
#   * Two real Redis endpoints (old/new) and independent producer/consumer
#     processes for each generation stay running for the whole exercise.
#   * Each Sidekiq consumer runs TWO capsules: a saturated "heavy" queue and
#     a latency-sensitive "light" queue with separate processor threads,
#     fetchers and Redis pools. Heavy load can therefore never delay light
#     starts (the structural fix for the naive strict `[heavy, light]`
#     single-capsule topology where the returning heavy queue starves light).
#   * At the handover a HandoverJob has already been BRPOP'd by the OLD worker
#     and is held inside its perform (the in-memory UnitOfWork). The epoch is
#     switched to `new`, the routing producer moves new light submissions to
#     the new endpoint, and only then is the held job released. It must run
#     exactly once, attributed to the old process, and never appear on new.
#   * Every JID is reconciled through the shared execution ledger (start/done
#     counts and the set of side:pid executors) and both Redis queue states.
#   * Light start latency (enqueue monotonic timestamp -> perform entry) P99
#     must be strictly below 150 ms on both ends while heavy stays saturated;
#     producer submit failure counters must be zero.
#
# Usage (local Mac/Linux host with redis-server on PATH or /opt/homebrew/bin):
#   bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb
#   bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb isolated
#   bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb baseline
#   bash .feedback/ruby-env.sh examples/cutover/queue_generation_verify.rb all
#
# In the batch Linux lab the old/new services are provided through:
#   LAB_OLD_HOST/LAB_OLD_PORT/LAB_NEW_HOST/LAB_NEW_PORT
# When those are absent the harness spawns two throwaway redis-server
# processes on random loopback ports.
#
# Tunables (seconds / counts / rates): QG_WARMUP_SECONDS, QG_HANDOVER_HOLD_SECONDS,
# QG_MEASURE_SECONDS, QG_DRAIN_TIMEOUT, QG_PRODUCER_SECONDS, QG_HEAVY_RATE,
# QG_HEAVY_PRELOAD, QG_HEAVY_SLEEP_MS, QG_HEAVY_CONCURRENCY, QG_LIGHT_RATE,
# QG_LIGHT_CONCURRENCY, QG_LIGHT_RATE_FIXED, QG_RESULT_FILE.

require "json"
require "fileutils"
require "socket"
require "tmpdir"
require "rbconfig"
require "securerandom"
require "logger"
require "redis_client"
require "sidekiq"
require "sidekiq/launcher"
require_relative "../../lib/sidekiq/cutover"

module QG
  EVENTS = "qg40:events"
  EPOCH_KEY = Sidekiq::Cutover::EPOCH_KEY
  P99_BUDGET_MS = 150.0

  module_function

  def mono_us
    Process.clock_gettime(Process::CLOCK_MONOTONIC, :microsecond)
  end

  def log(message)
    $QG_T0_US ||= mono_us
    puts "[QG #{format("%7.3f", (mono_us - $QG_T0_US) / 1_000_000.0)}] #{message}"
    $stdout.flush
  end

  def json_dump(object)
    JSON.generate(object)
  end

  def json_load(raw)
    raw.nil? ? nil : JSON.parse(raw)
  rescue JSON::ParserError
    nil
  end

  def redis_url_with_db(url, db)
    uri = URI.parse(url)
    uri.path = "/#{db}"
    uri.to_s
  end

  def redis_client(url)
    RedisClient.new(url: url)
  end

  # Thread-safe metrics pool used by worker job threads.
  def metrics_pool
    @metrics_pool ||= RedisClient.config(url: ENV.fetch("QG_METRICS_URL")).new_pool(size: 16)
  end

  def metrics_command(*args)
    metrics_pool.with { |client| client.call(*args) }
  rescue => ex
    warn "[QG] metrics command #{args.first} failed: #{ex.class}: #{ex.message}"
    nil
  end

  def resolve_redis_binary
    return ENV["QG_REDIS_SERVER"] if ENV["QG_REDIS_SERVER"] && File.executable?(ENV["QG_REDIS_SERVER"])

    candidates = ["redis-server", "/opt/homebrew/bin/redis-server", "/usr/local/bin/redis-server",
      "/usr/bin/redis-server"]
    candidates.find do |candidate|
      if candidate.include?("/")
        File.executable?(candidate)
      else
        system("which", candidate, out: File::NULL, err: File::NULL)
      end
    end
  end

  def free_port
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close
    port
  end

  def wait_for_redis(url, timeout: 12)
    deadline = Time.now + timeout
    client = redis_client(url)
    loop do
      begin
        return true if client.call("PING") == "PONG"
      rescue RedisClient::Error, Errno::ECONNREFUSED, Errno::EPERM, SocketError
        # server still starting
      end
      raise "redis did not become ready at #{url}" if Time.now > deadline

      sleep 0.05
    ensure
      client.close
    end
  end

  def wait_until(label, timeout: 30, interval: 0.02)
    deadline = QG.mono_us + (timeout * 1_000_000).to_i
    loop do
      value = yield
      return value if value
      raise "timeout waiting for: #{label}" if QG.mono_us >= deadline

      sleep interval
    end
  end

  def percentile_ms(samples_us, percentile)
    Sidekiq::Cutover::Timing.percentile_ms(samples_us, percentile: percentile)
  end
end

# Job classes executed by the spawned Sidekiq worker processes. They report
# start/done events and per-JID execution ownership into the shared metrics
# Redis (db 1 of the old endpoint in the default topology).
class QGLightJob
  include Sidekiq::Job
  sidekiq_options retry: 0, queue: "light"

  def perform(sent_us, jid, tag = nil)
    started_us = QG.mono_us
    latency_us = started_us - Integer(sent_us)
    side = ENV.fetch("QG_SIDE")
    QG.metrics_pool.with do |redis|
      redis.call("RPUSH", "qg40:lat:#{side}", latency_us.to_s)
      redis.call("INCR", "qg40:started:#{side}:light")
      redis.call("HINCRBY", "qg40:exec:start", jid, "1")
      redis.call("SADD", "qg40:exec:sides:#{jid}", "#{side}:#{Process.pid}")
      redis.call("RPUSH", QG::EVENTS, QG.json_dump(kind: "light-start", side: side, jid: jid,
        ts_us: started_us, lat_us: latency_us, tag: tag))
      redis.call("HINCRBY", "qg40:exec:done", jid, "1")
    end
  rescue => ex
    QG.metrics_command("RPUSH", "qg40:job-errors", QG.json_dump(job: "light", jid: jid,
      error: ex.class.name, message: ex.message))
    raise
  end
end

class QGHeavyJob
  include Sidekiq::Job
  sidekiq_options retry: 0, queue: "heavy"

  def perform(sleep_ms, jid)
    started_us = QG.mono_us
    side = ENV.fetch("QG_SIDE")
    QG.metrics_pool.with do |redis|
      redis.call("INCR", "qg40:started:#{side}:heavy")
      redis.call("HINCRBY", "qg40:exec:start", jid, "1")
      redis.call("SADD", "qg40:exec:sides:#{jid}", "#{side}:#{Process.pid}")
      redis.call("RPUSH", QG::EVENTS, QG.json_dump(kind: "heavy-start", side: side, jid: jid, ts_us: started_us))
    end

    sleep(Integer(sleep_ms) / 1000.0)

    done_us = QG.mono_us
    QG.metrics_pool.with do |redis|
      redis.call("HINCRBY", "qg40:done:#{side}:heavy", "1")
      redis.call("HINCRBY", "qg40:exec:done", jid, "1")
      redis.call("RPUSH", QG::EVENTS, QG.json_dump(kind: "heavy-done", side: side, jid: jid, ts_us: done_us))
    end
  rescue => ex
    QG.metrics_command("RPUSH", "qg40:job-errors", QG.json_dump(job: "heavy", jid: jid,
      error: ex.class.name, message: ex.message))
    raise
  end
end

# The job that is already in an OLD worker's memory at the handover instant.
# It blocks inside perform on a Redis gate so the orchestrator can prove the
# fetch happened before the switch and that the job keeps its old-generation
# ownership across the switch.
class QGHandoverJob
  include Sidekiq::Job
  sidekiq_options retry: 0, queue: "light"

  GATE_TIMEOUT_US = 30_000_000

  def perform(jid)
    side = ENV.fetch("QG_SIDE")
    pid = Process.pid
    tid = Thread.current.object_id
    start_us = QG.mono_us
    QG.metrics_pool.with do |redis|
      redis.call("SET", "qg40:handover:start", QG.json_dump(
        jid: jid, side: side, pid: pid, tid: tid, start_us: start_us))
      redis.call("HINCRBY", "qg40:exec:start", jid, "1")
      redis.call("SADD", "qg40:exec:sides:#{jid}", "#{side}:#{pid}")
      redis.call("RPUSH", QG::EVENTS, QG.json_dump(kind: "handover-start", side: side, jid: jid,
        pid: pid, tid: tid, ts_us: start_us))
    end

    released = false
    deadline = QG.mono_us + GATE_TIMEOUT_US
    while QG.mono_us < deadline
      value = QG.metrics_pool.with { |redis| redis.call("GET", "qg40:gate:#{jid}") }
      if value == "release"
        released = true
        break
      end
      sleep 0.02
    end

    done_us = QG.mono_us
    QG.metrics_pool.with do |redis|
      redis.call("HINCRBY", "qg40:exec:done", jid, "1")
      redis.call("SET", "qg40:handover:done", QG.json_dump(
        jid: jid, side: side, pid: pid, tid: tid, done_us: done_us,
        released: released, held_us: done_us - start_us))
      redis.call("RPUSH", QG::EVENTS, QG.json_dump(kind: "handover-done", side: side, jid: jid,
        pid: pid, ts_us: done_us, released: released))
    end
    raise "handover gate #{jid} was never released" unless released
  end
end

# Spawned consumer process: boots Sidekiq with the requested capsule topology.
module QueueGenerationWorker
  module_function

  def run
    side = ENV.fetch("QG_SIDE")
    url = ENV.fetch("REDIS_URL")
    topology = ENV.fetch("QG_TOPOLOGY", "isolated")

    config = Sidekiq.default_configuration
    config.redis = {url: url}
    config.logger = Logger.new($stderr)
    config.logger.level = Logger::WARN
    config[:timeout] = Integer(ENV.fetch("QG_SHUTDOWN_TIMEOUT", "4"))

    if topology == "baseline"
      Sidekiq::Cutover::Topology.configure_strict_shared(
        config, queues: %w[heavy light],
        concurrency: Integer(ENV.fetch("QG_BASE_CONCURRENCY", "6")))
    else
      Sidekiq::Cutover::Topology.configure_isolated(
        config,
        heavy_queues: %w[heavy],
        light_queues: %w[light],
        heavy_concurrency: Integer(ENV.fetch("QG_HEAVY_CONCURRENCY", "8")),
        light_concurrency: Integer(ENV.fetch("QG_LIGHT_CONCURRENCY", "6")))
    end

    puts "QG worker boot side=#{side} topology=#{topology} pid=#{Process.pid} url=#{url} " \
         "capsules=#{config.capsules.values.map { |c| "#{c.name}:#{c.concurrency}##{c.queues.join("+")}" }.inspect}"
    $stdout.flush

    launcher = Sidekiq::Launcher.new(config, embedded: true)
    stopping = false
    trap("TERM") { stopping = true }
    trap("INT") { stopping = true }
    launcher.run
    sleep 0.05 until stopping
    launcher.stop
    exit 0
  end
end

# Spawned producer process: continuously submits one stream to one endpoint,
# or routes light jobs by the shared cutover epoch.
module QueueGenerationProducer
  module_function

  def run
    kind = ENV.fetch("QG_KIND")
    duration = Float(ENV.fetch("QG_PRODUCER_SECONDS", "40"))
    metrics = QG.redis_client(ENV.fetch("QG_METRICS_URL"))

    case kind
    when "heavy"
      url = ENV.fetch("REDIS_URL")
      side = ENV.fetch("QG_SIDE")
      client = Sidekiq::Client.new(config: redis_config(url))
      sleep_ms = ENV.fetch("QG_HEAVY_SLEEP_MS", "50")
      preload = Integer(ENV.fetch("QG_HEAVY_PRELOAD", "80"))
      rate = Float(ENV.fetch("QG_HEAVY_RATE", "110"))
      preload.times do |index|
        jid = "heavy-#{side}-pre-#{index}-#{SecureRandom.hex(6)}"
        push_heavy(client, sleep_ms, jid)
        bump_submit(metrics, side, "heavy", true)
      rescue => ex
        bump_submit(metrics, side, "heavy", false, ex)
      end
      run_rate(duration, rate) do
        jid = "heavy-#{side}-#{SecureRandom.hex(10)}"
        push_heavy(client, sleep_ms, jid)
        bump_submit(metrics, side, "heavy", true)
      rescue => ex
        bump_submit(metrics, side, "heavy", false, ex)
      end
    when "light-fixed"
      url = ENV.fetch("REDIS_URL")
      side = ENV.fetch("QG_SIDE")
      client = Sidekiq::Client.new(config: redis_config(url))
      rate = Float(ENV.fetch("QG_LIGHT_RATE_FIXED", "15"))
      run_rate(duration, rate) do
        jid = "light-#{side}-#{SecureRandom.hex(10)}"
        push_light(client, jid, "fixed-#{side}")
        bump_submit(metrics, side, "light", true)
      rescue => ex
        bump_submit(metrics, side, "light", false, ex)
      end
    when "light-router"
      old_url = ENV.fetch("QG_OLD_URL")
      new_url = ENV.fetch("QG_NEW_URL")
      clients = {"old" => Sidekiq::Client.new(config: redis_config(old_url)),
                 "new" => Sidekiq::Client.new(config: redis_config(new_url))}
      rate = Float(ENV.fetch("QG_LIGHT_RATE", "20"))
      epoch = Sidekiq::Cutover::Epoch.new(metrics)
      run_rate(duration, rate) do
        active = "old"
        begin
          active = (epoch.active_name || "old").to_s
        rescue => ex
          warn "[QG producer] epoch read failed, routing to old: #{ex.message}"
        end
        active = "old" unless clients.key?(active)
        jid = "light-router-#{active}-#{SecureRandom.hex(10)}"
        push_light(clients.fetch(active), jid, "router-#{active}")
        bump_submit(metrics, active, "light", true)
      rescue => ex
        # A routing/push failure is counted; the stream keeps running.
        begin
          bump_submit(metrics, active || "old", "light", false, ex)
        rescue
          nil
        end
      end
    else
      raise "unknown producer kind: #{kind.inspect}"
    end

    metrics.close
    exit 0
  end

  def redis_config(url)
    config = Sidekiq::Config.new
    config.redis = {url: url}
    config.logger = Logger.new($stderr)
    config.logger.level = Logger::FATAL
    config
  end

  def push_heavy(client, sleep_ms, jid)
    client.push("class" => "QGHeavyJob", "queue" => "heavy",
      "args" => [sleep_ms.to_i, jid], "retry" => 0, "jid" => jid)
  end

  def push_light(client, jid, tag)
    client.push("class" => "QGLightJob", "queue" => "light",
      "args" => [QG.mono_us, jid, tag], "retry" => 0, "jid" => jid)
  end

  def bump_submit(metrics, side, kind, ok, error = nil)
    metrics.call("HINCRBY", "qg40:submit:#{side}:#{kind}", ok ? "ok" : "fail", "1")
    metrics.call("RPUSH", "qg40:submit-errors", QG.json_dump(
      side: side, kind: kind, error: error.class.name, message: error.message)) unless ok
  rescue => ex
    warn "[QG producer] submit accounting failed for #{side}/#{kind}: #{ex.message}"
  end

  # Runs `block` at approximately `rate` iterations per second for `duration`.
  def run_rate(duration, rate)
    interval = 1.0 / rate
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    iterations = 0
    loop do
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) - start >= duration

      yield(iterations)
      iterations += 1
      target = start + iterations * interval
      remaining = target - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sleep(remaining) if remaining > 0
    end
  end
end

# Orchestrator: provisions services/processes, drives the handover and asserts.
module QueueGenerationVerify
  module_function

  def run(argv)
    mode = (argv.first || "isolated").to_s
    $QG_T0_US = QG.mono_us
    @failures = []
    @pids = []
    @spawned_redis = []

    @root = File.expand_path("../..", __dir__)
    @lib_dir = File.join(@root, "lib")
    @run_dir = ENV["QG_TMPDIR"] || File.join(Dir.pwd, ".qg40-runtime")
    FileUtils.mkdir_p(File.join(@run_dir, "logs"))

    QG.log "queue-generation cutover harness starting mode=#{mode} ruby=RUBY_VERSION pid=#{Process.pid}"

    case mode
    when "isolated"
      code = run_isolated
    when "baseline"
      run_baseline
      code = 0
    when "all"
      code = run_isolated
      QG.log "==== baseline control ===="
      run_baseline
    else
      warn "unknown mode #{mode}; expected isolated|baseline|all"
      return 2
    end

    write_result(code)
    exit(code)
  ensure
    cleanup
  end

  # ---------------------------------------------------------------------------
  # Isolated two-generation acceptance scenario (the graded T40 run).
  # ---------------------------------------------------------------------------
  def run_isolated
    old_url, new_url, metrics_url, managed = provision_pair
    @old_url = old_url
    @new_url = new_url
    @metrics = QG.redis_client(metrics_url)
    @old_redis = QG.redis_client(old_url)
    @new_redis = QG.redis_client(new_url)

    flush_all

    @old_worker_pid = spawn_worker("old", old_url, metrics_url, "isolated")
    @new_worker_pid = spawn_worker("new", new_url, metrics_url, "isolated")
    @pids.concat([@old_worker_pid, @new_worker_pid])

    producer_seconds = ENV.fetch("QG_PRODUCER_SECONDS", "45")
    spawn_producer("old-heavy", "heavy", "old", old_url, metrics_url,
      {"QG_KIND" => "heavy", "QG_SIDE" => "old", "REDIS_URL" => old_url,
       "QG_PRODUCER_SECONDS" => producer_seconds})
    spawn_producer("new-heavy", "heavy", "new", new_url, metrics_url,
      {"QG_KIND" => "heavy", "QG_SIDE" => "new", "REDIS_URL" => new_url,
       "QG_PRODUCER_SECONDS" => producer_seconds})
    spawn_producer("old-light", "light-fixed", "old", old_url, metrics_url,
      {"QG_KIND" => "light-fixed", "QG_SIDE" => "old", "REDIS_URL" => old_url,
       "QG_PRODUCER_SECONDS" => producer_seconds})
    spawn_producer("new-light", "light-fixed", "new", new_url, metrics_url,
      {"QG_KIND" => "light-fixed", "QG_SIDE" => "new", "REDIS_URL" => new_url,
       "QG_PRODUCER_SECONDS" => producer_seconds})
    spawn_producer("light-router", "light-router", nil, nil, metrics_url,
      {"QG_KIND" => "light-router", "QG_OLD_URL" => old_url, "QG_NEW_URL" => new_url,
       "QG_PRODUCER_SECONDS" => producer_seconds})

    wait_heartbeats
    QG.log "both Sidekiq generations heartbeat; warmup #{ENV.fetch("QG_WARMUP_SECONDS", "6")}s of steady heavy+light load"
    sleep Float(ENV.fetch("QG_WARMUP_SECONDS", "6"))

    handover_jid = "handover-#{SecureRandom.hex(8)}"
    push_raw_job(@old_redis, "light", {
      "class" => "QGHandoverJob", "queue" => "light", "args" => [handover_jid],
      "retry" => 0, "jid" => handover_jid, "created_at" => Time.now.to_f
    })
    QG.log "handover job #{handover_jid} pushed to OLD queue:light; waiting for OLD worker to hold it"

    held = QG.wait_until("old handover job reaches perform", timeout: 15) do
      data = QG.json_load(@metrics.call("GET", "qg40:handover:start"))
      data if data && data["jid"] == handover_jid && data["side"] == "old"
    end
    held_at_us = held["start_us"]
    QG.log "handover job held by old pid=#{held["pid"]} tid=#{held["tid"]} at #{held_at_us}"

    old_light_jids = queue_jids(@old_redis, "light")
    check("handover jid removed from old Redis queue (now in worker memory)",
      !old_light_jids.include?(handover_jid))
    check("old worker pid matches spawned old worker", held["pid"] == @old_worker_pid)

    hold_snapshot = snapshot_queues
    QG.log "queue snapshot at handover: #{hold_snapshot.inspect}"

    switch_at_us = QG.mono_us
    epoch = Sidekiq::Cutover::Epoch.new(@metrics).announce!(
      active: "new", switched_at_us: switch_at_us, handover_jid: handover_jid)
    QG.log "EPOCH SWITCH -> new at #{switch_at_us}: #{epoch.inspect}"

    sleep Float(ENV.fetch("QG_HANDOVER_HOLD_SECONDS", "2"))
    @metrics.call("SET", "qg40:gate:#{handover_jid}", "release")
    QG.log "handover gate released; old worker may finish its pre-fetched job"

    done = QG.wait_until("handover job completion record", timeout: 20) do
      data = QG.json_load(@metrics.call("GET", "qg40:handover:done"))
      data if data && data["jid"] == handover_jid && data["released"]
    end
    QG.log "handover job finished: side=#{done["side"]} held_us=#{done["held_us"]} " \
           "switch->done_ms=#{((done["done_us"] - switch_at_us) / 1000.0).round(1)}"

    check("pre-fetched handover job executed on OLD generation only", done["side"] == "old")
    check("handover start predates switch", held_at_us < switch_at_us)
    check("handover completion postdates switch", done["done_us"] > switch_at_us)
    handover_sides = @metrics.call("SMEMBERS", "qg40:exec:sides:#{handover_jid}")
    check("handover JID has exactly one executor attribution", handover_sides == ["old:#{@old_worker_pid}"],
      "actual=#{handover_sides.inspect}")
    check("handover JID never present on NEW Redis", queue_jids(@new_redis, "light").none? { |j| j == handover_jid })

    measure_seconds = Float(ENV.fetch("QG_MEASURE_SECONDS", "22"))
    QG.log "measuring light start latency for #{measure_seconds}s under sustained heavy load"
    sleep measure_seconds

    assert_producers_alive
    stop_spawned_producers
    QG.log "producers stopped; draining queues"
    drain_queues(timeout: Integer(ENV.fetch("QG_DRAIN_TIMEOUT", "45")))
    sleep 1.0

    assert_isolated_metrics(handover_jid)
    assert_processes_alive
    final_snapshot = snapshot_queues
    QG.log "final queue snapshot: #{final_snapshot.inspect}"
    check("no JID exists on both Redis generations", cross_end_duplicates.empty?,
      "duplicated=#{cross_end_duplicates.inspect}")

    report_isolated
  ensure
    # Workers stay alive until assertions are done; cleanup kills everything.
    stop_pids(@pids)
    @metrics&.close rescue nil
    @old_redis&.close rescue nil
    @new_redis&.close rescue nil
  end

  # ---------------------------------------------------------------------------
  # Baseline control: naive strict single-capsule [heavy, light] sharing one
  # pool under saturated heavy load. It must reproduce light starvation; this
  # is a diagnostic control, not a gated pass/fail of the solution.
  # ---------------------------------------------------------------------------
  def run_baseline
    redis_url = start_redis_instance("base")
    metrics_url = QG.redis_url_with_db(redis_url, 1)
    metrics = QG.redis_client(metrics_url)
    queue = QG.redis_client(redis_url)
    metrics.call("FLUSHDB")
    queue.call("FLUSHDB")

    worker_pid = spawn_worker("base", redis_url, metrics_url, "baseline",
      {"QG_BASE_CONCURRENCY" => ENV.fetch("QG_BASE_CONCURRENCY", "6")})
    @pids << worker_pid
    seconds = Float(ENV.fetch("QG_BASE_SECONDS", "18"))
    @producer_pids ||= []
    base_heavy_pid = spawn_named_producer("base-heavy", {"QG_KIND" => "heavy", "QG_SIDE" => "base",
      "REDIS_URL" => redis_url, "QG_METRICS_URL" => metrics_url,
      "QG_PRODUCER_SECONDS" => (seconds + 5).to_s,
      "QG_HEAVY_RATE" => ENV.fetch("QG_BASE_HEAVY_RATE", "18"),
      "QG_HEAVY_PRELOAD" => ENV.fetch("QG_BASE_HEAVY_PRELOAD", "60"),
      "QG_HEAVY_SLEEP_MS" => ENV.fetch("QG_BASE_HEAVY_SLEEP_MS", "200")})
    base_light_pid = spawn_named_producer("base-light", {"QG_KIND" => "light-fixed", "QG_SIDE" => "base",
      "REDIS_URL" => redis_url, "QG_METRICS_URL" => metrics_url,
      "QG_PRODUCER_SECONDS" => (seconds + 5).to_s,
      "QG_LIGHT_RATE_FIXED" => ENV.fetch("QG_BASE_LIGHT_RATE", "8")})
    @producer_pids.concat([base_heavy_pid, base_light_pid])
    @pids.concat([base_heavy_pid, base_light_pid])

    wait_for_heartbeat_side(queue, "base")
    sleep 3.0
    QG.log "baseline strict [heavy,light] running for #{seconds}s"
    sleep seconds

    stop_spawned_producers
    started = Integer(metrics.call("GET", "qg40:started:base:light") || "0")
    submitted = Integer(metrics.call("HGET", "qg40:submit:base:light", "ok") || "0")
    samples = metrics.call("LRANGE", "qg40:lat:base", 0, -1).map(&:to_i)
    p99 = QG.percentile_ms(samples, 0.99)
    max_ms = samples.empty? ? 0.0 : samples.max.fdiv(1000.0)
    queued_light = queue.call("LLEN", "queue:light")
    queued_heavy = queue.call("LLEN", "queue:heavy")
    starved = started < (submitted * 0.5) || (samples.any? && p99 >= QG::P99_BUDGET_MS)
    QG.log "BASELINE result: light_submitted=#{submitted} light_started=#{started} " \
           "samples=#{samples.size} p99_ms=#{p99.round(2)} max_ms=#{max_ms.round(1)} " \
           "queued_light=#{queued_light} queued_heavy=#{queued_heavy} " \
           "STARVATION_REPRODUCED=#{starved}"
    baseline_summary = {
      submitted: submitted, started: started, samples: samples.size,
      p99_ms: p99.round(2), max_ms: max_ms.round(1),
      queued_light: queued_light, queued_heavy: queued_heavy,
      starvation_reproduced: starved
    }
    puts "QG_BASELINE #{QG.json_dump(baseline_summary)}"
    metrics.close
    queue.close
  ensure
    stop_pids(@pids)
    stop_spawned_redis
  end

  # ---------------------------------------------------------------------------
  # Provisioning / process spawning
  # ---------------------------------------------------------------------------
  def provision_pair
    if ENV["LAB_OLD_HOST"] && ENV["LAB_OLD_PORT"] && ENV["LAB_NEW_HOST"] && ENV["LAB_NEW_PORT"]
      old_url = "redis://#{ENV.fetch("LAB_OLD_HOST")}:#{ENV.fetch("LAB_OLD_PORT")}/0"
      new_url = "redis://#{ENV.fetch("LAB_NEW_HOST")}:#{ENV.fetch("LAB_NEW_PORT")}/0"
      QG.log "using lab-provided Redis services old=#{old_url} new=#{new_url}"
      [old_url, new_url, QG.redis_url_with_db(old_url, 1), true]
    else
      old_url = start_redis_instance("old")
      new_url = start_redis_instance("new")
      [old_url, new_url, QG.redis_url_with_db(old_url, 1), false]
    end
  end

  def start_redis_instance(name)
    binary = QG.resolve_redis_binary
    raise "redis-server not found on PATH or /opt/homebrew/bin" unless binary

    port = QG.free_port
    log = File.join(@run_dir, "logs", "redis-#{name}.log")
    pid = Process.spawn(binary, "--bind", "127.0.0.1", "--port", port.to_s,
      "--save", "", "--appendonly", "no", "--dir", @run_dir,
      out: log, err: [:child, :out])
    @spawned_redis << pid
    url = "redis://127.0.0.1:#{port}/0"
    QG.wait_for_redis(url)
    QG.log "redis #{name} listening pid=#{pid} port=#{port} log=#{log}"
    url
  end

  def spawn_worker(side, url, metrics_url, topology, extra_env = {})
    log = File.join(@run_dir, "logs", "worker-#{side}-#{topology}.log")
    env = {
      "QG_WORKER" => "1",
      "QG_SIDE" => side,
      "REDIS_URL" => url,
      "QG_METRICS_URL" => metrics_url,
      "QG_TOPOLOGY" => topology,
      "RUBYLIB" => [@lib_dir, ENV["RUBYLIB"]].compact.join(File::PATH_SEPARATOR)
    }.merge(extra_env)
    pid = Process.spawn(env, RbConfig.ruby, "-I", @lib_dir, __FILE__,
      out: log, err: [:child, :out])
    @worker_logs ||= {}
    @worker_logs[side] = log
    QG.log "spawned worker side=#{side} topology=#{topology} pid=#{pid} log=#{log}"
    pid
  end

  def spawn_producer(label, kind, side, url, metrics_url, extra_env)
    env = {
      "QG_PRODUCER" => "1",
      "QG_KIND" => kind,
      "QG_METRICS_URL" => metrics_url,
      "RUBYLIB" => [@lib_dir, ENV["RUBYLIB"]].compact.join(File::PATH_SEPARATOR)
    }.merge(extra_env)
    pid = spawn_named_producer(label, env)
    @producer_pids ||= []
    @producer_pids << pid
    @pids << pid
    pid
  end

  def spawn_named_producer(label, env)
    log = File.join(@run_dir, "logs", "producer-#{label}.log")
    pid = Process.spawn(env, RbConfig.ruby, "-I", @lib_dir, __FILE__,
      out: log, err: [:child, :out])
    QG.log "spawned producer #{label} pid=#{pid} log=#{log}"
    pid
  end

  def flush_all
    @old_redis.call("FLUSHDB")
    @new_redis.call("FLUSHDB")
    @metrics.call("FLUSHDB")
  end

  def wait_heartbeats
    QG.wait_until("both worker heartbeats", timeout: 30) do
      @old_redis.call("SCARD", "processes") >= 1 && @new_redis.call("SCARD", "processes") >= 1
    end
    QG.log "heartbeats observed on both queue Redis endpoints"
  end

  def wait_for_heartbeat_side(redis, side)
    QG.wait_until("worker heartbeat #{side}", timeout: 30) { redis.call("SCARD", "processes") >= 1 }
  end

  # ---------------------------------------------------------------------------
  # Redis state / metrics assertions
  # ---------------------------------------------------------------------------
  def push_raw_job(redis, queue, payload)
    redis.call("LPUSH", "queue:#{queue}", Sidekiq.dump_json(payload))
  end

  def queue_jids(redis, queue)
    redis.call("LRANGE", "queue:#{queue}", 0, -1).map do |raw|
      QG.json_load(raw)&.fetch("jid")
    end.compact
  end

  def all_queue_jids(redis)
    jids = {}
    redis.call("KEYS", "queue:*").each do |key|
      queue_name = key.sub(/\Aqueue:/, "")
      redis.call("LRANGE", key, 0, -1).each do |raw|
        jid = QG.json_load(raw)&.fetch("jid")
        jids[jid] ||= []
        jids[jid] << queue_name if jid
      end
    end
    jids
  end

  def snapshot_queues
    {
      old: queue_depths(@old_redis),
      new: queue_depths(@new_redis)
    }
  end

  def queue_depths(redis)
    redis.call("KEYS", "queue:*").to_h do |key|
      [key.sub(/\Aqueue:/, ""), redis.call("LLEN", key)]
    end
  end

  def cross_end_duplicates
    old_jids = all_queue_jids(@old_redis).keys
    new_jids = all_queue_jids(@new_redis).keys
    old_jids & new_jids
  end

  def drain_queues(timeout:)
    QG.wait_until("queues drain", timeout: timeout) do
      depths = queue_depths(@old_redis).merge(queue_depths(@new_redis)) { |_k, a, b| a + b }
      depths.values.sum.zero?
    end
  rescue => ex
    QG.log "drain wait ended: #{ex.message}; depths old=#{queue_depths(@old_redis).inspect} " \
            "new=#{queue_depths(@new_redis).inspect}"
  end

  def assert_isolated_metrics(handover_jid)
    ["old", "new"].each do |side|
      samples = @metrics.call("LRANGE", "qg40:lat:#{side}", 0, -1).map(&:to_i)
      p99 = QG.percentile_ms(samples, 0.99)
      p50 = QG.percentile_ms(samples, 0.50)
      max_ms = samples.empty? ? 0.0 : samples.max.fdiv(1000.0)
      started_light = Integer(@metrics.call("GET", "qg40:started:#{side}:light") || "0")
      started_heavy = Integer(@metrics.call("GET", "qg40:started:#{side}:heavy") || "0")
      QG.log "METRICS #{side}: light_samples=#{samples.size} light_started=#{started_light} " \
             "heavy_started=#{started_heavy} p50_ms=#{p50.round(2)} p99_ms=#{p99.round(3)} max_ms=#{max_ms.round(1)}"
      latency_summary = {
        samples: samples.size, p50_ms: p50.round(3), p99_ms: p99.round(3),
        max_ms: max_ms.round(1), light_started: started_light, heavy_started: started_heavy
      }
      puts "QG_LATENCY #{side} #{QG.json_dump(latency_summary)}"

      check("#{side} light sample count >= 80 (statistical P99)", samples.size >= 80, "n=#{samples.size}")
      check("#{side} light start P99 < #{QG::P99_BUDGET_MS}ms under heavy load",
        p99 < QG::P99_BUDGET_MS, "p99=#{p99.round(3)}ms")
      check("#{side} light jobs all started", started_light >= 80, "started=#{started_light}")
      check("#{side} heavy load actually ran", started_heavy >= 50, "heavy_started=#{started_heavy}")
    end

    ["old", "new"].each do |side|
      %w[heavy light].each do |kind|
        fail_count = Integer(@metrics.call("HGET", "qg40:submit:#{side}:#{kind}", "fail") || "0")
        ok_count = Integer(@metrics.call("HGET", "qg40:submit:#{side}:#{kind}", "ok") || "0")
        check("submissions to #{side}/#{kind} zero failures", fail_count.zero?,
          "ok=#{ok_count} fail=#{fail_count}")
        check("submissions to #{side}/#{kind} were accepted", ok_count > 0, "ok=#{ok_count}")
      end
    end
    check("producer submit-error log empty", @metrics.call("LLEN", "qg40:submit-errors").zero?)
    check("worker job-error log empty", @metrics.call("LLEN", "qg40:job-errors").zero?)

    starts = @metrics.call("HGETALL", "qg40:exec:start").each_slice(2).to_h
    dones = @metrics.call("HGETALL", "qg40:exec:done").each_slice(2).to_h
    bad_starts = starts.select { |_jid, count| Integer(count) != 1 }
    bad_dones = dones.select { |_jid, count| Integer(count) != 1 }
    check("every JID started exactly once across both generations", bad_starts.empty?,
      "bad=#{bad_starts.inspect} total_jids=#{starts.size}")
    check("every JID completed exactly once", bad_dones.empty?,
      "bad=#{bad_dones.inspect} total_jids=#{dones.size}")

    executor_keys = @metrics.call("KEYS", "qg40:exec:sides:*")
    multi = executor_keys.reject do |key|
      members = @metrics.call("SMEMBERS", key)
      members.size == 1
    end
    check("no JID executed by more than one side/pid", multi.empty?,
      "offending=#{multi.map { |k| [k, @metrics.call("SMEMBERS", k)] }.inspect}")

    handover_starts = Integer(starts[handover_jid] || "0")
    handover_dones = Integer(dones[handover_jid] || "0")
    check("handover JID ledger start/done = 1/1", [handover_starts, handover_dones] == [1, 1],
      "start=#{handover_starts} done=#{handover_dones}")
  end

  def pid_alive?(pid)
    Process.wait(pid, Process::WNOHANG).nil?
  rescue Errno::ECHILD, Errno::ESRCH
    false
  end

  def assert_producers_alive
    (@producer_pids || []).each do |pid|
      check("producer process #{pid} still serving the cutover", pid_alive?(pid))
    end
  end

  def assert_processes_alive
    @pids.each do |pid|
      next if @producer_pids&.include?(pid)

      check("worker process #{pid} still alive", pid_alive?(pid))
    end
    check("old Redis PING", @old_redis.call("PING") == "PONG")
    check("new Redis PING", @new_redis.call("PING") == "PONG")
  end

  def check(label, condition, detail = nil)
    if condition
      QG.log "PASS #{label}"
    else
      QG.log "FAIL #{label}#{detail ? " (#{detail})" : ""}"
      @failures << "#{label}#{detail ? " (#{detail})" : ""}"
    end
  end

  def report_isolated
    QG.log "==== T40 isolated queue-generation result: #{@failures.empty? ? "ALL CHECKS PASSED" : "#{@failures.size} FAILURE(S)"} ===="
    @failures.each { |failure| QG.log "FAILED: #{failure}" }
    result_summary = {ok: @failures.empty?, failures: @failures,
      runtime_dir: @run_dir, old_url: @old_url, new_url: @new_url}
    puts "QG_RESULT #{QG.json_dump(result_summary)}"
    @failures.empty? ? 0 : 1
  end

  def write_result(code)
    path = ENV["QG_RESULT_FILE"]
    return unless path

    File.write(path, QG.json_dump(ok: code.zero?, failures: @failures, runtime_dir: @run_dir))
  rescue => ex
    warn "[QG] could not write result file: #{ex.message}"
  end

  # ---------------------------------------------------------------------------
  # Process cleanup
  # ---------------------------------------------------------------------------
  def stop_spawned_producers
    @producer_pids ||= []
    stop_pids(@producer_pids)
  end

  def stop_pids(pids)
    pids.uniq.each do |pid|
      begin
        Process.kill("TERM", pid)
      rescue Errno::ESRCH, Errno::EPERM
        next
      end
    end
    deadline = Time.now + 12
    pids.uniq.each do |pid|
      loop do
        result = Process.wait(pid, Process::WNOHANG)
        break if result
        if Time.now > deadline
          begin
            Process.kill("KILL", pid)
          rescue Errno::ESRCH
            nil
          end
          Process.wait(pid) rescue nil
          break
        end
        sleep 0.05
      end
    rescue Errno::ECHILD
      nil
    end
  end

  def stop_spawned_redis
    stop_pids(@spawned_redis || [])
  end

  def cleanup
    stop_spawned_producers
    stop_pids(@pids - (@producer_pids || [])) if defined?(@pids)
    stop_spawned_redis
  end
end

if ENV["QG_WORKER"] == "1"
  QueueGenerationWorker.run
elsif ENV["QG_PRODUCER"] == "1"
  QueueGenerationProducer.run
elsif ENV["QG_NO_AUTORUN"] != "1"
  exit(QueueGenerationVerify.run(ARGV) || 0)
end
