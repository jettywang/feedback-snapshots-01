# frozen_string_literal: true

require_relative "helper"
require "sidekiq/fetch_throttle"

describe Sidekiq::FetchThrottle do
  def monotonic
    ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
  end

  it "retries a first failure immediately, then paces at the configured rate" do
    throttle = Sidekiq::FetchThrottle.new(8)
    start = monotonic
    throttle.throttle
    assert_operator monotonic - start, :<, 0.1, "first retry should be immediate"

    start = monotonic
    4.times { throttle.throttle }
    elapsed = monotonic - start
    assert_operator elapsed, :>=, 0.45, "4 retries at 8/sec must take ~0.5s, took #{elapsed}"
    assert_operator elapsed, :<, 0.9, "throttle should not over-sleep, took #{elapsed}"
  end

  it "paces retries across concurrent threads" do
    throttle = Sidekiq::FetchThrottle.new(40)
    attempts = Queue.new
    threads = 5.times.map do
      Thread.new do
        4.times do
          throttle.throttle
          attempts << monotonic
        end
      end
    end
    threads.each(&:join)
    times = 20.times.map { attempts.pop }.sort
    # 20 attempts at 40/sec: the last attempt must land at least
    # (20-1)/40 = 0.475 seconds after the first.
    assert_operator times.last - times.first, :>=, 0.45
  end

  it "permits a retry within 500ms of recovery regardless of outage length" do
    throttle = Sidekiq::FetchThrottle.new(4)
    # simulate a long outage which keeps the bucket drained
    16.times { throttle.throttle }
    start = monotonic
    throttle.throttle
    assert_operator monotonic - start, :<=, 0.5
  end

  it "returns promptly when the process is stopping" do
    throttle = Sidekiq::FetchThrottle.new(1)
    throttle.throttle # drain the single token
    start = monotonic
    throttle.throttle(-> { true })
    assert_operator monotonic - start, :<, 0.2
  end

  it "rejects a non-positive rate" do
    assert_raises(ArgumentError) { Sidekiq::FetchThrottle.new(0) }
  end
end
