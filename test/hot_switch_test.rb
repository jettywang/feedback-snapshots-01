# frozen_string_literal: true

require_relative "helper"
require "sidekiq/middleware/chain"
require "sidekiq/middleware/hot_switch"
require "sidekiq/processor"
require "sidekiq/capsule"

class HotSwitchTrackingMiddleware
  include Sidekiq::ServerMiddleware

  def self.events
    @events ||= []
  end

  def self.reset!
    @events = []
  end

  def initialize(version, recorder, ledger = nil)
    @version = version
    @recorder = recorder
    @ledger = ledger
  end

  def call(*)
    @ledger&.acquire(@version)
    @recorder << [:enter, @version, object_id]
    yield
  rescue => ex
    @recorder << [:raise, @version, ex.class]
    raise
  ensure
    @recorder << [:exit, @version, object_id]
    @ledger&.release(@version)
  end
end

class HotSwitchLedger
  attr_reader :held, :under_releases

  def initialize
    @held = Hash.new(0)
    @under_releases = 0
  end

  def acquire(version)
    @held[version] += 1
  end

  def release(version)
    @held[version] -= 1
    @under_releases += 1 if @held[version] < 0
  end
end

class HotSwitchJob
  include Sidekiq::Job

  def perform(raise_it = false)
    raise "boom" if raise_it
  end
end

describe Sidekiq::Middleware::HotSwitch do
  before do
    HotSwitchTrackingMiddleware.reset!
    @recorder = []
    @config = reset!
    @switch = Sidekiq::Middleware::HotSwitch.new(@config)
    @switch.build(:old) { |chain| chain.add HotSwitchTrackingMiddleware, :old, @recorder }
    @switch.build(:new) { |chain| chain.add HotSwitchTrackingMiddleware, :new, @recorder }
  end

  it "activates the first built version by default" do
    assert_equal :old, @switch.active_version
  end

  it "runs the active chain" do
    result = @switch.invoke(nil, {}, "default") { :done }
    assert_equal :done, result
    assert_equal [:old], @recorder.map { |event| event[1] }.uniq
  end

  it "routes new work to the activated version" do
    @switch.activate(:new)
    @switch.invoke(nil, {}, "default") { }
    assert_equal [:new], @recorder.map { |event| event[1] }.uniq
  end

  it "keeps an in-flight job on its entry version after rollback" do
    entered = Queue.new
    finish = Queue.new

    job = Thread.new do
      @switch.invoke(nil, {}, "default") do
        entered << :go
        finish.pop
      end
    end

    entered.pop
    @switch.rollback_to(:new)
    assert_equal 1, @switch.inflight_count(:old)
    assert_equal 0, @switch.inflight_count(:new)

    finish << :go
    job.join

    assert_equal [:old, :old], @recorder.map { |event| event[1] }

    @switch.invoke(nil, {}, "default") { }
    assert_includes @recorder.map { |event| event[1] }, :new
  end

  it "pairs entry and exit on the same instance when the job raises" do
    assert_raises(RuntimeError) do
      @switch.invoke(nil, {}, "default") { raise "boom" }
    end

    enter = @recorder.find { |event| event[0] == :enter }
    exit_event = @recorder.find { |event| event[0] == :exit }
    assert_equal enter[1], exit_event[1]
    assert_equal enter[2], exit_event[2]
    assert_equal 0, @switch.inflight_count
  end

  it "returns every acquired resource even when rolling back around a raise" do
    ledger = HotSwitchLedger.new
    switch = Sidekiq::Middleware::HotSwitch.new(@config)
    switch.build(:old) { |c| c.add HotSwitchTrackingMiddleware, :old, @recorder, ledger }
    switch.build(:new) { |c| c.add HotSwitchTrackingMiddleware, :new, @recorder, ledger }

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

    assert_equal 0, ledger.held[:old]
    assert_equal 0, ledger.held[:new]
    assert_equal 0, ledger.under_releases
  end

  it "refuses to activate or invoke an unapproved version" do
    assert_raises(Sidekiq::Middleware::HotSwitch::UnapprovedError) do
      @switch.activate(:nope)
    end

    bare = Sidekiq::Middleware::HotSwitch.new(@config)
    assert_raises(Sidekiq::Middleware::HotSwitch::UnapprovedError) do
      bare.invoke(nil) { }
    end
  end

  it "survives two consecutive switches without leaving inflight state" do
    @switch.activate(:new)
    @switch.rollback_to(:old)
    @switch.invoke(nil, {}, "default") { }

    assert_equal :old, @switch.active_version
    assert_equal 0, @switch.inflight_count
    assert_empty @switch.inflight_versions
  end

  it "tracks concurrent in-flight jobs per version" do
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

  it "starts no thread of its own" do
    before = Thread.list.count
    Sidekiq::Middleware::HotSwitch.new(@config).build(:a) { }.activate(:a)
    sleep 0.05
    assert_equal before, Thread.list.count
  end

  it "refuses to rebuild a version that still has jobs in flight" do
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
      @switch.build(:old) { |c| c.add HotSwitchTrackingMiddleware, :old, @recorder }
    end

    finish << :go
    worker.join
    # Once drained, the same name can be rebuilt safely.
    @switch.build(:old) { |c| c.add HotSwitchTrackingMiddleware, :old, @recorder }
    assert_equal :old, @switch.active_version
  end
end

describe "HotSwitch wired into a Capsule and Processor" do
  before do
    HotSwitchTrackingMiddleware.reset!
    @recorder = []
    @config = reset!
    @capsule = @config.default_capsule
    @switch = Sidekiq::Middleware::HotSwitch.new(@config)
    @switch.build(:old) { |c| c.add HotSwitchTrackingMiddleware, :old, @recorder }
    @switch.build(:new) { |c| c.add HotSwitchTrackingMiddleware, :new, @recorder }
    @capsule.use_hot_switch(@switch)
    @processor = Sidekiq::Processor.new(@capsule) { |_pr, _ex| }
  end

  def process(klass, *args)
    msg = Sidekiq.dump_json({"class" => klass.to_s, "args" => args, "jid" => SecureRandom.hex(12)})
    @processor.send(:process, Sidekiq::BasicFetch::UnitOfWork.new("queue:default", msg))
  end

  it "processes jobs through the switch and switches version" do
    process(HotSwitchJob)
    assert_includes @recorder.map { |event| event[1] }, :old

    @switch.activate(:new)
    process(HotSwitchJob)
    assert_includes @recorder.map { |event| event[1] }, :new
    assert_equal 0, @switch.inflight_count
  end

  it "clears inflight state when a job raises" do
    process(HotSwitchJob, true) rescue nil
    assert_equal 0, @switch.inflight_count
    assert_equal :exit, @recorder.last[0]
  end

  it "leaves other capsules on their own static chain" do
    healthy = @config.capsule("healthy")
    healthy.queues = %w[healthy]
    other_recorder = []
    healthy.server_middleware.add HotSwitchTrackingMiddleware, :other, other_recorder

    assert_nil healthy.hot_switch
    healthy.server_middleware.invoke(nil, {}, "healthy") { }
    assert_includes other_recorder.map { |event| event[1] }, :other
  end
end
