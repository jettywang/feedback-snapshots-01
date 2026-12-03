# frozen_string_literal: true

require "sidekiq"
require "sidekiq/processor"
require "minitest/autorun"

class SkipHarnessError < StandardError; end

# Thread-safe event trail keyed by jid so each unit of work can be
# reconciled with its middleware path, perform call and acknowledgement.
class EventTrail
  def initialize
    @events = []
    @lock = Mutex.new
  end

  def add(jid, event)
    @lock.synchronize { @events << [jid.to_s, event] }
  end

  def all
    @lock.synchronize { @events.dup }
  end

  def events_for(jid)
    all.select { |event_jid, _| event_jid == jid.to_s }.map(&:last)
  end

  def count(jid, event)
    events_for(jid).count(event)
  end
end

class SkipHarnessJob
  include Sidekiq::Job

  def perform(mode)
    $trail.add(jid, :perform)
    raise SkipHarnessError, "boom" if mode == "boom"
  end
end

# Only observes and records, then continues. Its mark must not be
# interpreted as a short circuit.
class RecordOnlyMiddleware
  def call(_worker, job, _queue)
    $trail.add(job["jid"], :middleware_seen)
    yield
    $trail.add(job["jid"], :middleware_continued)
  end
end

# Actively short-circuits the chain for the "skip" unit, recording the decision.
class ShortCircuitMiddleware
  def call(_worker, job, _queue)
    if job["args"].first == "skip"
      $trail.add(job["jid"], :short_circuited)
      return
    end
    yield
  end
end

# Emits a mark for every unit but always continues; the assertions must
# not treat these marks as skips.
class MarkOnlyLookalikeMiddleware
  def call(_worker, job, _queue)
    $trail.add(job["jid"], :mark_only)
    yield
  end
end

# Acknowledge is the point where the processor signals the unit was consumed.
class AckTrackingUnitOfWork < Sidekiq::BasicFetch::UnitOfWork
  def acknowledge
    $trail.add(Sidekiq.load_json(job)["jid"], :acknowledged)
    super
  end
end

describe "processor with middleware skips" do
  before do
    $trail = EventTrail.new
    $errors = []
    $deaths = []

    @config = Sidekiq::Config.new(
      error_handlers: [->(ex, ctx, _cfg) { $errors << [ex.class.name, ctx[:context]] }],
      death_handlers: [->(job, ex) { $deaths << [job["jid"], ex.class.name] }]
    )
    @config.logger = Logger.new(IO::NULL)
    @config.server_middleware do |chain|
      chain.clear
      chain.add MarkOnlyLookalikeMiddleware
      chain.add RecordOnlyMiddleware
      chain.add ShortCircuitMiddleware
    end
    @processor = Sidekiq::Processor.new(@config.default_capsule) { |*| }

    Sidekiq::Processor::PROCESSED.reset
    Sidekiq::Processor::FAILURE.reset
  end

  def process_unit(mode, jid)
    msg = Sidekiq.dump_json({
      "class" => SkipHarnessJob.to_s,
      "args" => [mode],
      "jid" => jid,
      "retry" => false
    })
    @processor.send(:process, AckTrackingUnitOfWork.new("queue:default", msg, @config))
  end

  def exercise_all
    outcomes = {}
    %w[skip ok boom].each do |mode|
      outcomes[mode] = begin
        process_unit(mode, mode)
        :completed
      rescue SkipHarnessError
        :raised
      end
    end
    outcomes
  end

  it "correlates each unit's middleware path, perform call and single ack" do
    outcomes = exercise_all

    assert_equal({ "skip" => :completed, "ok" => :completed, "boom" => :raised }, outcomes)

    expected_trails = {
      "skip" => [:mark_only, :middleware_seen, :short_circuited, :middleware_continued, :acknowledged],
      "ok" => [:mark_only, :middleware_seen, :perform, :middleware_continued, :acknowledged],
      "boom" => [:mark_only, :middleware_seen, :perform, :acknowledged]
    }
    expected_trails.each do |jid, events|
      assert_equal events, $trail.events_for(jid), "unexpected trail for #{jid}"
    end

    %w[skip ok boom].each do |jid|
      assert_equal 1, $trail.count(jid, :mark_only), "every consumed unit passes the recording-only middleware"
      assert_equal 1, $trail.count(jid, :acknowledged), "#{jid} must be acknowledged exactly once"
    end

    assert_equal 0, $trail.count("skip", :perform), "a middleware skip must not invoke the job"
    assert_equal 1, $trail.count("skip", :short_circuited)
    # An outer middleware cannot distinguish this skip from a success by
    # return value alone: the inner short circuit returns normally.
    assert_equal 1, $trail.count("skip", :middleware_continued)
    assert_equal 0, $trail.count("boom", :middleware_continued), "a raised job must not look like a completed path"
  end

  it "shows that a recording-only observer alone cannot distinguish skip from success" do
    exercise_all

    observed = %w[skip ok].map { |jid| $trail.events_for(jid).include?(:middleware_continued) }
    invoked = %w[skip ok].map { |jid| $trail.events_for(jid).include?(:perform) }

    assert_equal [true, true], observed, "both units return through the recording-only middleware"
    assert_equal [false, true], invoked, "only an explicit perform/ack ledger separates them"
  end

  it "separates consumed records from failures in the final counters" do
    exercise_all

    assert_equal 3, Sidekiq::Processor::PROCESSED.reset
    assert_equal 1, Sidekiq::Processor::FAILURE.reset, "the middleware skip and the successful job are not failures"
  end

  it "attributes error-handling side effects only to the failing unit" do
    exercise_all

    assert_equal [["SkipHarnessError", "Job raised exception"]], $errors
    assert_equal [["boom", "SkipHarnessError"]], $deaths
    assert_equal 0, $trail.count("skip", :perform)
    assert_equal 1, $trail.count("ok", :perform)
    assert_equal 1, $trail.count("boom", :perform)
  end

  it "does not mistake a recording-only mark for an active short circuit" do
    exercise_all

    marks = $trail.all.count { |_jid, event| event == :mark_only }
    skips = $trail.all.count { |_jid, event| event == :short_circuited }

    assert_equal 3, marks
    assert_equal 1, skips, "only the active middleware returned without yielding"
  end
end
