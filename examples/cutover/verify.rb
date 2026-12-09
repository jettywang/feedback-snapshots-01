# frozen_string_literal: true

# Verifies Sidekiq's exactly-once death handling across a Redis cutover.
#
# Two Redis instances (old and new) and two parallel Sidekiq processes
# stay in service the whole time. A job which always fails exhausts its
# retries on the old Redis while a migrated copy of the same payload is
# still fetchable on the new Redis. Both processes point their death
# store at the same (old) Redis for the duration of the cutover, so:
#
#   * the job's compensation (death handlers / retries_exhausted block)
#     runs exactly once, no matter which side's failure lands first;
#   * a late failure on the other side is attributed to its own attempt
#     but never compensates again;
#   * the terminal state is recorded once, in the death store's Dead
#     set, where it remains queryable;
#   * healthy jobs keep flowing on both sides with zero failures.
#
# Usage:
#
#   ruby -I lib examples/cutover/verify.rb
#
# With no configuration it spawns two throwaway redis-server processes
# on ports 6390/6391. In the lab fixture it uses the provided services:
#
#   LAB_OLD_HOST/LAB_OLD_PORT/LAB_NEW_HOST/LAB_NEW_PORT
#
# Environment:
#   DEATH_STORE_URL  overrides the shared death store (default: old Redis)

require "sidekiq"

if ENV["CUTOVER_WORKER"] == "1"
  require "sidekiq/launcher"

  METRICS = RedisClient.new(url: ENV["DEATH_STORE_URL"] || ENV.fetch("REDIS_URL"))
  SIDE = ENV.fetch("CUTOVER_SIDE", "unknown")

  class FlakyJob
    include Sidekiq::Job
    sidekiq_options retry: 1
    sidekiq_retry_in { |count| 5 }

    def perform
      raise "flaky failure on #{SIDE}"
    end
  end

  class HealthyJob
    include Sidekiq::Job
    sidekiq_options retry: 0

    def perform(enqueued_at_ms)
      latency = (Time.now.to_f * 1000).round - enqueued_at_ms
      METRICS.call("RPUSH", "cutover:latencies", latency)
      METRICS.call("HINCRBY", "cutover:healthy", SIDE, 1)
    end
  end

  config = Sidekiq.default_configuration
  config.redis = {url: ENV.fetch("REDIS_URL")}
  config.death_store = {url: ENV["DEATH_STORE_URL"]} if ENV["DEATH_STORE_URL"]
  config.concurrency = 10
  config.queues = ["default"]
  config[:poll_interval_average] = 1
  config.death_handlers << ->(job, ex) {
    METRICS.call("HINCRBY", "cutover:compensations", job["jid"], 1)
  }

  launcher = Sidekiq::Launcher.new(config)
  stopping = false
  %w[INT TERM].each { |sig| trap(sig) { stopping = true } }
  launcher.run
  sleep 0.2 until stopping
  launcher.stop
  exit
end

require "redis_client"
require "securerandom"
require "rbconfig"
require "tmpdir"

module CutoverVerify
  OLD_PORT = 6390
  NEW_PORT = 6391
  HEALTHY_JOBS_PER_SIDE = 100
  P99_BUDGET_MS = 120

  class << self
    def run
      started_redis = []
      old_url = lab_url("OLD") || start_redis(OLD_PORT, started_redis)
      new_url = lab_url("NEW") || start_redis(NEW_PORT, started_redis)
      death_store_url = ENV["DEATH_STORE_URL"] || old_url
      old = RedisClient.new(url: old_url)
      newr = RedisClient.new(url: new_url)
      store = RedisClient.new(url: death_store_url)
      [old, newr, store].uniq.each { |r| r.call("FLUSHALL") }

      workers = spawn_workers(old_url, new_url, death_store_url)
      wait_for_processes(old, newr)

      failures = []
      jid = "cutover-#{SecureRandom.hex(8)}"
      push(old, {"class" => "FlakyJob", "queue" => "default", "args" => [],
        "retry" => 1, "jid" => jid, "enqueued_at" => Time.now.to_f})

      begin
        wait_until("first failure scheduled for retry on old Redis", 30) do
          zrange_payloads(old, "retry").any? { |p| p["jid"] == jid }
        end

        migrate_retry_entries(old, newr)

        wait_until("compensation recorded", 90) do
          store.call("HGET", "cutover:compensations", jid).to_i >= 1
        end
        wait_until("duplicate attempt drained on both sides", 60) do
          !zrange_payloads(old, "retry").any? { |p| p["jid"] == jid } &&
            !zrange_payloads(newr, "retry").any? { |p| p["jid"] == jid } &&
            old.call("LLEN", "queue:default").zero? &&
            newr.call("LLEN", "queue:default").zero?
        end
        sleep 2
      rescue => ex
        failures << ex.message
      end

      compensations = store.call("HGET", "cutover:compensations", jid).to_i
      failures << "expected exactly 1 compensation, got #{compensations}" unless compensations == 1

      dead = zrange_payloads(store, "dead").select { |p| p["jid"] == jid }
      failures << "expected exactly 1 dead entry for #{jid}, got #{dead.size}" unless dead.size == 1
      if dead.size == 1
        entry = dead.first
        failures << "dead entry retry_count=#{entry["retry_count"]}, expected 1" unless entry["retry_count"] == 1
        failures << "dead entry missing failure attribution: #{entry["error_message"].inspect}" unless entry["error_message"]&.include?("flaky failure on")
      end
      failures << "terminal state leaked onto new Redis dead set" unless newr.call("ZCARD", "dead").zero?

      begin
        run_healthy_phase(old, newr, store, failures)
      rescue => ex
        failures << ex.message
      end

      report(failures, workers, old_url, new_url, death_store_url)
    ensure
      workers&.each do |pid|
        Process.kill("TERM", pid)
      rescue Errno::ESRCH
      end
      workers&.each do |pid|
        Process.wait(pid)
      rescue Errno::ECHILD
      end
      started_redis&.each do |pid|
        Process.kill("TERM", pid)
      rescue Errno::ESRCH
      end
      started_redis&.each do |pid|
        Process.wait(pid)
      rescue Errno::ECHILD
      end
    end

    def lab_url(prefix)
      host = ENV["LAB_#{prefix}_HOST"]
      port = ENV["LAB_#{prefix}_PORT"]
      "redis://#{host}:#{port}/0" if host && port
    end

    def start_redis(port, started)
      dir = Dir.mktmpdir("cutover-redis")
      log = File.join(dir, "redis.log")
      pid = spawn("redis-server", "--port", port.to_s, "--dir", dir,
        "--logfile", log, "--daemonize", "no", "--save", "", "--appendonly", "no")
      started << pid
      deadline = Time.now + 10
      until Time.now > deadline
        begin
          RedisClient.new(url: "redis://127.0.0.1:#{port}/0").call("PING")
          return "redis://127.0.0.1:#{port}/0"
        rescue RedisClient::CannotConnectError
          sleep 0.1
        end
      end
      raise "redis-server on port #{port} did not start, see #{log}"
    end

    def spawn_workers(old_url, new_url, death_store_url)
      lib = File.expand_path("../../lib", __dir__)
      logdir = Dir.mktmpdir("cutover-workers")
      base = {
        "CUTOVER_WORKER" => "1",
        "DEATH_STORE_URL" => death_store_url,
        "RUBYLIB" => [lib, ENV["RUBYLIB"]].compact.join(File::PATH_SEPARATOR)
      }
      [["old", old_url], ["new", new_url]].map do |side, url|
        spawn(base.merge("REDIS_URL" => url, "CUTOVER_SIDE" => side),
          RbConfig.ruby, __FILE__, [:out, :err] => File.join(logdir, "#{side}.log"))
      end
    end

    def wait_for_processes(old, newr)
      wait_until("both Sidekiq processes heartbeat", 30) do
        old.call("SCARD", "processes") >= 1 && newr.call("SCARD", "processes") >= 1
      end
    end

    def push(redis, payload)
      redis.call("LPUSH", "queue:#{payload["queue"]}", Sidekiq.dump_json(payload))
    end

    def migrate_retry_entries(old, newr)
      old.call("ZRANGE", "retry", 0, -1, "WITHSCORES").each_slice(2) do |payload, score|
        newr.call("ZADD", "retry", score, payload)
      end
    end

    def zrange_payloads(redis, key)
      redis.call("ZRANGE", key, 0, -1).map { |raw| Sidekiq.load_json(raw) }
    end

    def run_healthy_phase(old, newr, store, failures)
      HEALTHY_JOBS_PER_SIDE.times do |i|
        payload = {"class" => "HealthyJob", "queue" => "default",
          "args" => [(Time.now.to_f * 1000).round],
          "retry" => 0, "jid" => "healthy-#{i}", "enqueued_at" => Time.now.to_f}
        push(old, payload)
        push(newr, payload)
      end

      total = HEALTHY_JOBS_PER_SIDE * 2
      wait_until("#{total} healthy jobs processed", 60) do
        store.call("HVALS", "cutover:healthy").map(&:to_i).sum >= total
      end

      per_side = store.call("HGETALL", "cutover:healthy").each_slice(2).to_h
      %w[old new].each do |side|
        failures << "no healthy jobs processed on #{side} side" if per_side[side].to_i <= 0
      end

      latencies = store.call("LRANGE", "cutover:latencies", 0, -1).map(&:to_i).sort
      p99 = latencies[((latencies.size * 0.99).ceil - 1).clamp(0, latencies.size - 1)]
      failures << "healthy P99 #{p99}ms exceeds #{P99_BUDGET_MS}ms" if p99 > P99_BUDGET_MS
      puts "healthy jobs: #{total} processed, P99 #{p99}ms (budget #{P99_BUDGET_MS}ms)"

      stray_retries = old.call("ZCARD", "retry") + newr.call("ZCARD", "retry")
      failures << "#{stray_retries} unexpected retries left behind" unless stray_retries.zero?
      healthy_dead = zrange_payloads(store, "dead").count { |p| p["class"] == "HealthyJob" }
      failures << "#{healthy_dead} healthy jobs landed in the dead set" unless healthy_dead.zero?
    end

    def wait_until(what, timeout)
      deadline = Time.now + timeout
      until Time.now > deadline
        return if yield
        sleep 0.1
      end
      raise "timed out waiting for: #{what}"
    end

    def report(failures, workers, old_url, new_url, death_store_url)
      dead_workers = workers.reject { |pid| Process.wait(pid, Process::WNOHANG).nil? }
      failures << "#{dead_workers.size} worker process(es) died mid-scenario" unless dead_workers.empty?

      puts "old Redis: #{old_url}"
      puts "new Redis: #{new_url}"
      puts "death store: #{death_store_url}"
      if failures.empty?
        puts "PASS: exactly-once compensation across cutover, terminal state queryable, healthy P99 within budget"
        exit 0
      else
        failures.each { |f| puts "FAIL: #{f}" }
        exit 1
      end
    end
  end
end

CutoverVerify.run
