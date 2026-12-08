# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/cutover'

class StatsRetrySpec < Minitest::Test
  def test_percentile_nearest_rank
    assert_nil Cutover::Stats.percentile([], 99)
    assert_equal 1, Cutover::Stats.percentile([1], 99)
    samples = (1..100).to_a
    assert_equal 99, Cutover::Stats.percentile(samples, 99)
    assert_equal 50, Cutover::Stats.percentile(samples, 50)
  end

  def test_retry_succeeds_after_transient
    tries = 0
    result = Cutover::Retry.on_connection_fail(attempts: 3, base_sleep: 0.001) do
      tries += 1
      raise IOError, 'transient' if tries < 3

      'done'
    end
    assert_equal 'done', result
    assert_equal 3, tries
  end

  def test_retry_reraises_after_exhaustion
    assert_raises(IOError) do
      Cutover::Retry.on_connection_fail(attempts: 2, base_sleep: 0.001) { raise IOError, 'x' }
    end
  end

  def test_role_for_generation
    router = Cutover::Router.allocate
    assert_equal 'old', router.role_for_generation(1)
    assert_equal 'new', router.role_for_generation(2)
    assert_equal 'old', router.role_for_generation(3)
  end
end
