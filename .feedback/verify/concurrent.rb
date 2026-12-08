# frozen_string_literal: true

# Concurrent proof that a rollback while jobs are mid-flight:
#   * never splits an enter/exit (or acquire/release) pair across versions
#   * lets jobs that entered on :new finish on :new
#   * routes work fetched after the switch point to :old
#   * keeps a neighbouring capsule processing healthy jobs the whole time
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "securerandom"
require "sidekiq"
require "sidekiq/capsule"
require "sidekiq/processor"
require "sidekiq/fetch"
require "sidekiq/middleware/hot_switch"

redis_url = ENV["REDIS_URL"] ||
  if ENV["LAB_OLD_HOST"]
    "redis://#{ENV["LAB_OLD_HOST"]}:#{ENV.fetch("LAB_OLD_PORT", "6379")}/0"
  else
    "redis://localhost:6379/0"
  end

LEDGER = Mutex.new
HELD = Hash.new(0)
NEGATIVE = []
PAIRS = []          # [version, object_id] enter/exit pairing
PAIR_MUTEX = Mutex.new
ENTERED = Hash.new { |h, k| h[k] = [] } # version => jids

def acquire(version)
  LEDGER.synchronize do
    HELD[version] += 1
  end
end

def release(version)
  LEDGER.synchronize do
    HELD[version] -= 1
    NEGATIVE << version if HELD[version] < 0
  end
end

class OldMw
  include Sidekiq::ServerMiddleware
  def call(_w, msg, _q)
    acquire(:old)
    PAIR_MUTEX.synchronize { PAIRS << [:enter, :old, object_id, msg["jid"]] }
    yield
  ensure
    PAIR_MUTEX.synchronize { PAIRS << [:exit, :old, object_id, msg["jid"]] }
    release(:old)
  end
end

class NewMw
  include Sidekiq::ServerMiddleware
  def call(_w, msg, _q)
    acquire(:new)
    PAIR_MUTEX.synchronize { PAIRS << [:enter, :new, object_id, msg["jid"]] }
    yield
  ensure
    PAIR_MUTEX.synchronize { PAIRS << [:exit, :new, object_id, msg["jid"]] }
    release(:new)
  end
end

class HealthMw
  include Sidekiq::ServerMiddleware
  def call(*)
    $health << :enter
    yield
  ensure
    $health << :exit
  end
end

# Barrier job: every worker reaches the barrier before any of them are
# released, so the rollback happens while all jobs are inside the chain but
# parked in their business method.
class BarrierJob
  include Sidekiq::Job

  BARRIER = Queue.new
  RELEASE = Queue.new

  def perform(jid)
    BARRIER << jid
    RELEASE.pop
  end
end

class AfterJob
  include Sidekiq::Job
  def perform(jid)
    $after << jid
  end
end

config = Sidekiq::Config.new
config.redis = {url: redis_url}
config.logger = Logger.new(IO::NULL)

capsule = config.default_capsule
switch = Sidekiq::Middleware::HotSwitch.new(config)
switch.build(:old) { |c| c.add OldMw }
switch.build(:new) { |c| c.add NewMw }
switch.activate(:new) # start life on the upgraded version
capsule.use_hot_switch(switch)

healthy = config.capsule("healthy")
healthy.queues = %w[healthy]
$health = []
healthy.server_middleware.add HealthMw

WORKERS = 8
processors = Array.new(WORKERS) { Sidekiq::Processor.new(capsule) { |_p, _e| } }

def uow(klass, jid)
  msg = Sidekiq.dump_json({"class" => klass.to_s, "args" => [jid], "jid" => jid})
  Sidekiq::BasicFetch::UnitOfWork.new("queue:default", msg)
end

threads_before = Thread.list.count

# Launch WORKERS jobs, all parked inside NewMw.
threads = processors.map.with_index do |processor, i|
  Thread.new(processor, "parked-#{i}") do |pr, jid|
    pr.send(:process, uow(BarrierJob, jid))
  end
end

WORKERS.times { BarrierJob::BARRIER.pop }
sleep 0.05 # guarantee every middleware entry has completed
raise "expected all jobs on :new" unless switch.inflight_count(:new) == WORKERS

# Roll back to the approved version WHILE the jobs are parked.
switch.rollback_to(:old)
raise "parked jobs must still count against :new" unless switch.inflight_count(:new) == WORKERS
raise "no job may be on :old yet" unless switch.inflight_count(:old).zero?

# Neighbour capsule keeps serving healthy jobs during the rollback window.
10.times { healthy.server_middleware.invoke(nil, {"jid" => "h"}, "healthy") { } }

# Release parked jobs; they must all finish on :new (their entry version).
WORKERS.times { BarrierJob::RELEASE << :go }
threads.each(&:join)

# Now fetch fresh work: every new job must run :old.
$after = []
after_threads = 5.times.map do |i|
  Thread.new(processors[i], "after-#{i}") do |pr, jid|
    pr.send(:process, uow(AfterJob, jid))
  end
end
after_threads.each(&:join)
threads_after = Thread.list.count

# ---- assertions ---------------------------------------------------------
failures = []
check = ->(name, cond) { failures << name unless cond }

enters = PAIRS.select { |event,| event == :enter }
exits = PAIRS.select { |event,| event == :exit }
check.call("every job entered once (#{enters.size})", enters.size == WORKERS + 5)
check.call("every job exited once (#{exits.size})", exits.size == WORKERS + 5)

# Each jid's enter and exit use the same version and same middleware instance.
enters.group_by { |_, _, _, jid| jid }.each do |jid, list|
  entry = list.first
  matching = exits.select { |_, _, _, xjid| xjid == jid }
  check.call("jid #{jid} has exactly one exit", matching.size == 1)
  check.call("jid #{jid} enter/exit same version", entry[1] == matching&.dig(0, 1))
  check.call("jid #{jid} enter/exit same instance", entry[2] == matching&.dig(0, 2))
end

parked_jids = Array.new(WORKERS) { |i| "parked-#{i}" }
parked_versions = enters.select { |_, _, _, jid| parked_jids.include?(jid) }.map { |_, v| v }
check.call("all parked jobs stayed on :new after rollback", parked_versions.uniq == [:new])

after_jids = Array.new(5) { |i| "after-#{i}" }
after_versions = enters.select { |_, _, _, jid| after_jids.include?(jid) }.map { |_, v| v }
check.call("all post-switch jobs ran :old", after_versions.uniq == [:old])

check.call("no negative resource balance", NEGATIVE.empty?)
check.call("all resources returned (new=#{HELD[:new]}, old=#{HELD[:old]})",
  HELD[:new].zero? && HELD[:old].zero?)
check.call("switch reports zero inflight", switch.inflight_count.zero?)
check.call("healthy capsule ran 10 paired jobs", $health == ([:enter, :exit] * 10))
check.call("no extra threads (#{threads_before} -> #{threads_after})",
  threads_before == threads_after)

# Second consecutive switch (old -> new) must work cleanly too.
switch.activate(:new)
check.call("second switch active version", switch.active_version == :new)
check.call("second switch leaves zero inflight", switch.inflight_count.zero?)

if failures.empty?
  puts "CONCURRENT OK: parked=#{WORKERS} on :new, post-rollback=5 on :old, " \
       "healthy=10 pairs, threads #{threads_before}->#{threads_after}"
else
  puts "CONCURRENT FAILED:"
  failures.each { |name| puts "  - #{name}" }
  exit 1
end
