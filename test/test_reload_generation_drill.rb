# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require "fileutils"

# End-to-end guard for the re-runnable reload generation failure/recovery drill
# shipped under drills/reload_generation/. It runs the same deterministic
# scenarios as the CLI against a temporary log directory and asserts the
# safety invariants (no old-generation leak, no double cleanup, both orderings).
DRILL_ROOT = File.expand_path("../drills/reload_generation", __dir__)
require File.join(DRILL_ROOT, "run_drill")

class TestReloadGenerationDrill < Minitest::Test
  def test_drill_recovers_from_cleanup_callback_failure_in_both_orderings
    Dir.mktmpdir("reload-generation-drill-") do |log_dir|
      report = ReloadDrill::Runner.new(log_dir: log_dir, echo: false).run!

      assert report[:all_passed],
             "drill invariants failed: #{report[:scenarios].map { |s| [s[:name], s[:error]] }.inspect}"

      scenarios = report[:scenarios].each_with_object({}) { |scenario, hash| hash[scenario[:name]] = scenario }
      ordering_a = scenarios.fetch("A-borrow-first")
      ordering_b = scenarios.fetch("B-return-first")
      guard_scenario = scenarios.fetch("C-guard-self-test")

      assert ordering_a[:passed]
      assert ordering_b[:passed]
      assert guard_scenario[:passed]

      # Ordering A: first post-recovery borrow is served before the last old
      # lease is returned.
      a_markers = ordering_a[:markers]
      assert_operator a_markers[:first_new_borrow_seq], :<, a_markers[:last_old_return_seq]
      assert_equal 2, a_markers[:first_new_borrow_gen]

      # Ordering B: the last old lease is returned and finalized before the
      # first post-recovery borrow.
      b_markers = ordering_b[:markers]
      assert_operator b_markers[:last_old_return_seq], :<, b_markers[:first_new_borrow_seq]
      assert_equal 2, b_markers[:first_new_borrow_gen]

      # Every gen-1 object in the topology worlds ends closed exactly once.
      [ordering_a, ordering_b].each do |scenario|
        old_clients = scenario[:ledger_clients].select { |client| client[:generation] == 1 }
        assert_equal 4, old_clients.size, "#{scenario[:name]} should own four gen-1 clients"
        assert old_clients.all? { |client| client[:closed] && client[:close_count] == 1 },
               old_clients.inspect
        new_clients = scenario[:ledger_clients].select { |client| client[:generation] == 2 }
        assert_equal 1, new_clients.size
        assert new_clients.all? { |client| client[:close_count] == 1 } # closed by teardown
      end

      # The poisoned old connection in the guard self-test is refused and
      # quarantined exactly once; the job itself runs on gen-2.
      poisoned = guard_scenario[:ledger_clients].find { |client| client[:id] == "G-C-001" }
      refute_nil poisoned
      assert poisoned[:closed] && poisoned[:close_count] == 1
      gen2_job = guard_scenario[:ledger_clients].find { |client| client[:id] == "G-C-002" }
      assert gen2_job[:generation] == 2

      %w[drill.log drill.jsonl drill-result.json SUMMARY.txt].each do |artifact|
        assert File.file?(File.join(log_dir, artifact)), "missing artifact #{artifact}"
      end
    end
  end
end
