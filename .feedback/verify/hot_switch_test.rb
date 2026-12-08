# frozen_string_literal: true

# Standalone verification for Sidekiq::Middleware::HotSwitch.
# Runs with the stock minitest gem only (no Rails/bundler needed).
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "minitest/autorun"
require "sidekiq"
require "sidekiq/middleware/hot_switch"
require "sidekiq/capsule"
require "sidekiq/processor"

# Records every enter/exit so entry/exit pairing can be asserted.
class TrackingMiddleware
  include Sidekiq::ServerMiddleware

  def self.records
    @records ||= []
  end

  def self.reset!
    @records = []
  end

  def initialize(version, recorder, resources = nil)
    @version = version
    @recorder = recorder
    @resources = resources
  end

  def call(_worker, _msg, _queue)
    @resources&.acquire(@version)
    @recorder << [:enter, @version, object_id]
    yield
  rescue => ex
    @recorder << [:raise, @version, ex.class]
    raise
  ensure
    @recorder << [:exit, @version, object_id]
    @resources&.release(@version)
  end
end

class FakeResources
  attr_reader :held, :events

  def initialize
    @held = Hash.new(0)
    @events = []
  end

  def acquire(version)
    @held[version] += 1
    @events << [:acquire, version, @held[version]]
  end

  def release(version)
    @held[version] -= 1
    @events << [:release, version, @held[version]]
  end
end

class BoomJob
  include Sidekiq::Job

  def perform(raise_it)
    $job_recorder << [:perform]
    raise "boom" if raise_it
  end
end

class QuietJob
  include Sidekiq::Job

  def perform(*)
    $job_recorder << [:perform]
  end
end

describe "Sidekiq::Middleware::HotSwitch" do
  before do
    TrackingMiddleware.reset!
    @recorder = []
    $job_recorder = []
    @config = Sidekiq::Config.new
    logger = Logger.new(IO::NULL)
    @config.logger = logger
    @switch = Sidekiq::Middleware::HotSwitch.new(@config)
    @switch.build(:old) { |chain| chain.add TrackingMiddleware, :old, @recorder }
    @switch.build(:new) { |chain| chain.add TrackingMiddleware, :new, @recorder }
  end

  it "activates the first built version by default" do
    assert_equal :old, @switch.active_version
  end

  it "runs the active chain for a normal invoke" do
    result = @switch.invoke(nil, {}, "default") { :done }
    assert_equal :done, result
    assert_equal [[:enter, :old, Integer], [:exit, :old, Integer]],
      normalize(@recorder)
  end

  it "switches new work to the activated version" do
    @switch.activate(:new)
    assert_equal :new, @switch.active_version
    @switch.invoke(nil, {}, "default") { }
    assert_includes @recorder.map { |e| e[1] }, :new
    refute_includes @recorder.map { |e| e[1] }, :old
  end

  it "keeps an in-flight job on its original version after rollback" do
    entered = Queue.new
    finish = Queue.new

    job = Thread.new do
      @switch.invoke(nil, {}, "default") do
        entered << :go
        finish.pop
      end
    end

    entered.pop # middleware entry (old) has run, business block is parked
    @switch.activate(:new)
    assert_equal 1, @switch.inflight_count(:old)
    assert_equal 0, @switch.inflight_count(:new)

    finish << :go
    job.join

    # The parked job finished on :old; only work fetched afterwards uses :new.
    versions = @recorder.map { |e| e[1] }
    assert_equal [:old, :old], versions
    @switch.invoke(nil, {}, "default") { }
    assert_includes @recorder.map { |e| e[1] }, :new
  end

  it "pairs entry and exit when the business method raises" do
    assert_raises(RuntimeError) do
      @switch.invoke(nil, {}, "default") { raise "boom" }
    end
    events = normalize(@recorder)
    assert_equal :enter, events[0][0]
    assert_equal :raise, events[1][0]
    assert_equal :exit, events[2][0]
    assert_equal events[0][2], events[2][2] # same middleware instance
    assert_equal 0, @switch.inflight_count
  end

  it "balances resource acquire/release across a rollback with exceptions" do
    resources = FakeResources.new
    switch = Sidekiq::Middleware::HotSwitch.new(@config)
    switch.build(:old) { |c| c.add TrackingMiddleware, :old, @recorder, resources }
    switch.build(:new) { |c| c.add TrackingMiddleware, :new, @recorder, resources }

    entered = Queue.new
    finish = Queue.new
    worker = Thread.new do
      switch.invoke(nil, {}, "default") do
        entered << :go
        finish.pop
        raise "boom"
      end
    rescue RuntimeError
    end
    entered.pop
    switch.activate(:new)
    finish << :go
    worker.join

    assert_equal 0, resources.held[:old]
    assert_equal 0, resources.held[:new]
    refute resources.events.empty?
    assert resources.events.all? { |_, _, balance| balance >= 0 }
  end

  it "rolls back to the approved old version" do
    @switch.activate(:new)
    @switch.rollback_to(:old)
    assert_equal :old, @switch.active_version
    @switch.invoke(nil, {}, "default") { }
    assert_includes @recorder.map { |e| e[1] }, :old
  end

  it "refuses to activate a version that was never built" do
    assert_raises(Sidekiq::Middleware::HotSwitch::UnapprovedError) do
      @switch.activate(:nope)
    end
  end

  it "refuses to invoke before any version is approved" do
    bare = Sidekiq::Middleware::HotSwitch.new(@config)
    assert_raises(Sidekiq::Middleware::HotSwitch::UnapprovedError) { bare.invoke(nil) { } }
  end

  it "supports two consecutive switches without leaving inflight state" do
    @switch.activate(:new)
    @switch.rollback_to(:old)
    @switch.invoke(nil, {}, "default") { }
    assert_equal :old, @switch.active_version
    assert_equal 0, @switch.inflight_count
    assert_empty @switch.inflight_versions
  end

  it "tracks concurrent inflight jobs per version" do
    entered = Queue.new
    release = Queue.new
    threads = 4.times.map do
      Thread.new do
        @switch.invoke(nil, {}, "default") do
          entered << :go
          release.pop
        end
      end
    end
    4.times { entered.pop }
    assert_equal 4, @switch.inflight_count(:old)
    @switch.activate(:new)
    4.times { release << :go }
    threads.each(&:join)
    assert_equal 0, @switch.inflight_count
    assert_empty @switch.inflight_versions
  end

  it "does not start any thread of its own" do
    before = Thread.list.count
    Sidekiq::Middleware::HotSwitch.new(@config).build(:a) { |c| }.activate(:a)
    # allow any (non-existent) background work to be scheduled
    sleep 0.05
    assert_equal before, Thread.list.count
  end

  it "refuses to rebuild a version with jobs still in flight" do
    entered = Queue.new
    finish = Queue.new
    worker = Thread.new do
      @switch.invoke(nil, {}, "default") do
        entered << :go
        finish.pop
      end
    end
    entered.pop
    assert_raises(Sidekiq::Middleware::HotSwitch::UnapprovedError) do
      @switch.build(:old) { |c| c.add TrackingMiddleware, :old, @recorder }
    end
    finish << :go
    worker.join
    @switch.build(:old) { |c| c.add TrackingMiddleware, :old, @recorder }
    assert_equal :old, @switch.active_version
  end

  private

  def normalize(records)
    records.map { |event| event[2].is_a?(Integer) ? [event[0], event[1], Integer] : event }
  end
end

describe "HotSwitch through a real Processor" do
  before do
    TrackingMiddleware.reset!
    @recorder = []
    $job_recorder = []
    @config = Sidekiq::Config.new
    @config.logger = Logger.new(IO::NULL)
    @capsule = @config.default_capsule
    @switch = Sidekiq::Middleware::HotSwitch.new(@config)
    @switch.build(:old) { |c| c.add TrackingMiddleware, :old, @recorder }
    @switch.build(:new) { |c| c.add TrackingMiddleware, :new, @recorder }
    @capsule.use_hot_switch(@switch)
    @processor = Sidekiq::Processor.new(@capsule) { |_pr, _ex| }
  end

  def run_job(klass, *args)
    msg = Sidekiq.dump_json({"class" => klass.to_s, "args" => args})
    @processor.send(:process, Sidekiq::BasicFetch::UnitOfWork.new("queue:default", msg))
  end

  it "processes a job via the hot switch" do
    run_job(QuietJob)
    assert_includes $job_recorder.map { |e| e[0] }, :perform
    assert_includes @recorder.map { |e| e[1] }, :old
  end

  it "uses the new chain after activation, keeping capsules independent" do
    other = @config.capsule("healthy")
    other.queues = %w[healthy]
    chain_recorder = []
    other.server_middleware.add TrackingMiddleware, :other, chain_recorder
    assert_nil other.hot_switch

    @switch.activate(:new)
    run_job(QuietJob)
    assert_includes @recorder.map { |e| e[1] }, :new

    # a capsule without a switch keeps using its own static chain
    result = nil
    other.server_middleware.invoke(nil, {}, "healthy") { result = :ok }
    assert_equal :ok, result
    assert_includes chain_recorder.map { |e| e[1] }, :other
  end

  it "handles a raising job and still clears inflight state" do
    run_job(BoomJob, true) rescue nil
    assert_equal 0, @switch.inflight_count
    events = normalize(@recorder)
    assert_equal :exit, events.last[0]
  end

  private

  def normalize(records)
    records.map { |event| event[2].is_a?(Integer) ? [event[0], event[1], Integer] : event }
  end
end
