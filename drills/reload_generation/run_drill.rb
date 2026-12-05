#!/usr/bin/env ruby
# frozen_string_literal: true

# Re-runnable failure-and-recovery drill for ConnectionPool#reload when a
# cleanup callback raises mid-generation-change.
#
# Usage:
#   ruby drills/reload_generation/run_drill.rb [log_dir]
#
# Exits 0 when every invariant check passes, 1 otherwise. No external services,
# no network, no fixed ports: only the local fake client and real threads.

DRILL_DIR = File.expand_path(__dir__)
REPO_ROOT = File.expand_path("../../", DRILL_DIR)

$LOAD_PATH.unshift(File.join(DRILL_DIR, "lib"))
require_relative File.join(DRILL_DIR, "lib", "event_log")
require_relative File.join(DRILL_DIR, "lib", "fake_client")
require_relative File.join(DRILL_DIR, "lib", "recovery")
require_relative File.join(DRILL_DIR, "lib", "drill_runner")
require File.join(REPO_ROOT, "lib", "connection_pool")

if __FILE__ == $PROGRAM_NAME
  log_dir = ARGV[0] || File.join(DRILL_DIR, "logs")
  runner = ReloadDrill::Runner.new(log_dir: log_dir)
  report = runner.run!

  puts ""
  puts "=" * 78
  if report[:all_passed]
    puts "DRILL RESULT: PASS — all failure/recovery invariants held for both orderings + guard self-test"
  else
    puts "DRILL RESULT: FAIL — inspect #{File.join(log_dir, 'drill-result.json')}"
  end
  report[:scenarios].each do |scenario|
    puts "  [#{scenario[:passed] ? "PASS" : "FAIL"}] #{scenario[:name]}: #{scenario[:ordering]}"
    scenario[:checks].each do |check|
      puts "      #{check[:passed] ? "✓" : "✗"} #{check[:name]}"
    end
  end
  puts "Logs: #{File.join(log_dir, "drill.log")}"
  puts "      #{File.join(log_dir, "drill.jsonl")}"
  puts "      #{File.join(log_dir, "drill-result.json")}"
  puts "      #{File.join(log_dir, "SUMMARY.txt")}"
  puts "=" * 78

  exit(report[:all_passed] ? 0 : 1)
end
