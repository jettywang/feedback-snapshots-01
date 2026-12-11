# frozen_string_literal: true
# Standalone verification (the lab image ships minitest but not megatest).
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"

class SoftTimeoutPhaseTest < Minitest::Test
  def setup
    @fired = []
  end

  def test_paused_request_does_not_fire
    req = Pitchfork::SoftTimeout.request(0.2, ->(thread) { @fired << thread })
    req.pause
    sleep 0.5
    assert_empty @fired
    assert req.paused?
    req.finished
  end

  def test_resumed_request_with_extended_deadline_fires
    req = Pitchfork::SoftTimeout.request(1.0, ->(thread) { @fired << thread })
    req.pause
    sleep 0.4 # paused: the clock is frozen, budget untouched
    assert_empty @fired
    req.extend_deadline(0.5)
    req.resume
    sleep 0.35 # still inside the extended budget: must not fire yet
    assert_empty @fired
    sleep 1.0 # now past it
    assert_equal 1, @fired.size
    assert req.done?
  end

  def test_unpaused_request_still_fires
    req = Pitchfork::SoftTimeout.request(0.15, ->(thread) { @fired << thread })
    sleep 0.4
    assert_equal 1, @fired.size
    req.finished
  end

  def test_finished_while_paused
    req = Pitchfork::SoftTimeout.request(0.1, ->(thread) { @fired << thread })
    req.pause
    req.finished
    sleep 0.3
    assert_empty @fired
    assert req.done?
  end
end
