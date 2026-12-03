#!/usr/bin/env ruby
# frozen_string_literal: true

# Repeatable Sidekiq minute-metrics window fault drill.
#
# Runs the REAL Sidekiq metrics middleware / flush / Query against a
# controllable clock and a recording Redis double, simulating both
# "storage never accepted" and "accepted but ack lost" for the old-window
# refresh. Writes evidence artifacts under drills/metrics-window/artifacts/.
#
# Usage:
#   ruby drills/metrics-window/bin/run_drill.rb [artifact_dir]
#
# Exits 0 when every drill assertion passes, 1 otherwise.

require_relative "../lib/metrics_drill/boot"

output_root = ARGV[0] || MetricsDrill::ARTIFACT_ROOT
runner = MetricsDrill::Runner.new(output_root: output_root, verbose: true)
report = runner.run

failed = report["checks"].count { |check| !check["ok"] }
if failed.zero?
  puts "\nDRILL OK: artifacts written to #{output_root}"
  exit 0
else
  puts "\nDRILL FAILED: #{failed} assertion(s) failed; see #{File.join(output_root, "run-manifest.json")}"
  exit 1
end
