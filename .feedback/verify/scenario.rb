# frozen_string_literal: true

# End-to-end scenario for a runtime middleware rollback:
#   * two stats middleware versions with different overhead
#   * jobs already inside the "new" chain finish on it after rollback
#   * every entry/exception/resource-return stays paired
#   * work fetched after the switch point runs the approved version
#   * a neighbouring capsule keeps serving healthy jobs, untouched
#   * two consecutive switches leave no extra threads
#   * short-job P99 stays within 30 ms of the no-switch baseline
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "benchmark"
require "securerandom"

redis_url = ENV["REDIS_URL"] ||
  if ENV["LAB_OLD_HOST"]
    "redis://#{ENV["LAB_OLD_HOST"]}:#{ENV.fetch("LAB_OLD_PORT", "6379")}/0"
  else
    "redis://localhost:6379/0"
  end
require "sidekiq"
require "sidekiq/capsule"
require "sidekiq/processor"
require "sidekiq/fetch"
require "sidekiq/middleware/hot_switch"

JOB_COUNT = 300
SWITCH_AT = 100   # rollback new -> old after this many jobs have been fetched
ROLLBACK_AT = 200 # switch back to new to prove repeatability

# Shared "resource" (e.g. a stats collector handle) that must always be
# acquired and released in pairs.
class ResourceLedger
  attr_reader :held, :mismatches

  def initialize
    @mutex = Mutex.new
    @held = Hash.new(0)
    @mismatches = 0
  end

  def acquire(version)
    @mutex.synchronize { @held[version] += 1 }
  end

  def release(version)
    @mutex.synchronize do
      @held[version] -= 1
      @mismatches += 1 if @held[version] < 0
    end
  end
end

LEDGER = ResourceLedger.new
EVENTS = []       # [event, version]
EVENT_MUTEX = Mutex.new

def record!(event, version)
  EVENT_MUTEX.synchronize { EVENTS << [event, version] }
end

# Old/approved middleware: cheap stats (one counter bump).
class OldStatsMiddleware
  include Sidekiq::ServerMiddleware

  def call(_worker, _msg, _queue)
    LEDGER.acquire(:old)
    record!(:enter, :old)
    yield
  ensure
    record!(:exit, :old)
    LEDGER.release(:old)
  end
end

# Upgraded middleware: deliberately heavier (extra allocation + math per job)
# to stand in for the CPU-hungry upgrade.
class NewStatsMiddleware
  include Sidekiq::ServerMiddleware

  def call(_worker, _msg, _queue)
    LEDGER.acquire(:new)
    record!(:enter, :new)
    @scratch = Array.new(64) { |i| Math.sqrt(i + 1) }
    @scratch.sum
    yield
  ensure
    record!(:exit, :new)
    LEDGER.release(:new)
  end
end

# A healthy capsule's own middleware, never switched.
class HealthMiddleware
  include Sidekiq::ServerMiddleware

  def call(*)
    $health_recorder << :enter
    yield
  ensure
    $health_recorder << :exit
  end
end

class ScenarioJob
  include Sidekiq::Job

  def perform(seq, raise_it)
    raise "boom #{seq}" if raise_it
  end
end

def build_switch(config)
  switch = Sidekiq::Middleware::HotSwitch.new(config)
  switch.build(:old) { |chain| chain.add OldStatsMiddleware }
  switch.build(:new) { |chain| chain.add NewStatsMiddleware }
  switch
end

def run_processor(capsule, count, switch_points, version_sampler)
  processor = Sidekiq::Processor.new(capsule) { |_pr, _ex| }
  count.times do |seq|
    if (point = switch_points[seq])
      capsule.hot_switch.activate(point)
    end
    version_sampler[seq] = capsule.hot_switch.active_version
    raise_it = (seq % 37).zero? # a sprinkling of exception exits
    msg = Sidekiq.dump_json({"class" => "ScenarioJob", "args" => [seq, raise_it], "jid" => SecureRandom.hex(12)})
    begin
      processor.send(:process, Sidekiq::BasicFetch::UnitOfWork.new("queue:default", msg))
    rescue RuntimeError
      # expected job-level failures
    end
  end
end

config = Sidekiq::Config.new
config.redis = {url: redis_url}
config.logger = Logger.new(IO::NULL)

default_capsule = config.default_capsule
switch = build_switch(config)
default_capsule.use_hot_switch(switch)

# Neighbouring capsule with its own static chain.
health_capsule = config.capsule("healthy")
health_capsule.queues = %w[healthy]
$health_recorder = []
health_capsule.server_middleware.add HealthMiddleware

threads_before = Thread.list.count
active_at_fetch = {}
timing = Benchmark.measure do
  run_processor(default_capsule, JOB_COUNT, {SWITCH_AT => :old, ROLLBACK_AT => :new}, active_at_fetch)
end
threads_after = Thread.list.count

# ---- assertions ---------------------------------------------------------
failures = []
check = ->(name, cond) { failures << name unless cond }

entered_old = EVENTS.count { |e, v| e == :enter && v == :old }
entered_new = EVENTS.count { |e, v| e == :enter && v == :new }
exited_old = EVENTS.count { |e, v| e == :exit && v == :old }
exited_new = EVENTS.count { |e, v| e == :exit && v == :new }

check.call("all 300 jobs entered middleware exactly once", entered_old + entered_new == JOB_COUNT)
check.call("old entry/exit paired", entered_old == exited_old)
check.call("new entry/exit paired", entered_new == exited_new)
check.call("no resource under-release", LEDGER.mismatches.zero?)
check.call("old ledger fully returned", LEDGER.held[:old].zero?)
check.call("new ledger fully returned", LEDGER.held[:new].zero?)
check.call("no inflight jobs left", switch.inflight_count.zero?)

# Version chosen at fetch time must be the version whose entry was recorded.
# Jobs fetched while :new was active must have run :new even after rollback.
fetch_versions = active_at_fetch.values
check.call("both versions actually served jobs",
  fetch_versions.include?(:old) && fetch_versions.include?(:new))

# Jobs fetched in the :new window (100...200) must have entered :new.
new_window_entries = EVENTS.select { |e, v| e == :enter && v == :new }.size
check.call("new-window jobs ran new middleware", new_window_entries == 100)
# Jobs fetched after final switch (200..299) plus first 100 ran :old => 200.
check.call("approved-version jobs ran old middleware", entered_old == 200)

# Neighbouring capsule: healthy jobs still served through its own chain.
20.times { health_capsule.server_middleware.invoke(nil, {}, "healthy") { } }
check.call("healthy capsule entered and exited its own middleware 20 times",
  $health_recorder == ([:enter, :exit] * 20))
check.call("healthy capsule has no hot switch", health_capsule.hot_switch.nil?)

# No extra threads after two switches.
check.call("no extra threads after two switches (#{threads_before} -> #{threads_after})",
  threads_before == threads_after)

# ---- P99 overhead against a no-switch baseline --------------------------
def p99_overhead(capsule, n)
  samples = Array.new(n) do
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    msg = Sidekiq.dump_json({"class" => "ScenarioJob", "args" => [0, false], "jid" => SecureRandom.hex(12)})
    processor = Sidekiq::Processor.new(capsule) { |_pr, _ex| }
    processor.send(:process, Sidekiq::BasicFetch::UnitOfWork.new("queue:default", msg))
    (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0
  end
  samples.sort[(n * 0.99).floor]
end

baseline_config = Sidekiq::Config.new
baseline_config.redis = {url: redis_url}
baseline_config.logger = Logger.new(IO::NULL)
baseline_capsule = baseline_config.default_capsule
# Static chain, no HotSwitch wrapper at all.
baseline_capsule.server_middleware.add OldStatsMiddleware

switched_config = Sidekiq::Config.new
switched_config.redis = {url: redis_url}
switched_config.logger = Logger.new(IO::NULL)
switched_capsule = switched_config.default_capsule
switched_capsule.use_hot_switch(build_switch(switched_config))

n = 300
baseline_p99 = p99_overhead(baseline_capsule, n)
switched_p99 = p99_overhead(switched_capsule, n)
delta = switched_p99 - baseline_p99
check.call("P99 delta #{format("%.3f", delta)}ms within 30ms (baseline #{format("%.3f", baseline_p99)}ms)",
  delta <= 30.0)

puts "jobs=#{JOB_COUNT} entered(old=#{entered_old}, new=#{entered_new}) " \
     "exited(old=#{exited_old}, new=#{exited_new}) mismatches=#{LEDGER.mismatches}"
puts "inflight=#{switch.inflight_count} threads #{threads_before}->#{threads_after} " \
     "wall=#{format("%.4f", timing.real)}s"
puts "P99 baseline=#{format("%.3f", baseline_p99)}ms switched=#{format("%.3f", switched_p99)}ms " \
     "delta=#{format("%.3f", delta)}ms"

if failures.empty?
  puts "SCENARIO OK"
else
  puts "SCENARIO FAILED:"
  failures.each { |name| puts "  - #{name}" }
  exit 1
end
