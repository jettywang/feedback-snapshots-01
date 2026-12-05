#!/usr/bin/env ruby
# frozen_string_literal: true
# Plain-stdlib assertions for the lab. Runs every drill into output/checks and
# fails if any embedded invariant fails or the convention comparison reverses.

require_relative "../lib/report"
require_relative "../lib/drills"

output_root = File.expand_path("../output/checks", __dir__)
results = PoolLab::Drills.run_all(output_root: output_root)

failures = []
results.each do |id, result|
  result[:checks].each do |check|
    failures << "[#{id}] #{check[:name]} (expected #{check[:expected].inspect}, got #{check[:actual].inspect})" unless check[:ok]
  end
end

d1a_overlap = results["D1a"][:metrics][:both_pools_busy_overlap_s]
d3_overlap = results["D3"][:metrics][:both_pools_busy_overlap_s]
if d3_overlap >= d1a_overlap
  failures << "[convention] ordered overlap #{d3_overlap}s must be shorter than opposite-cross overlap #{d1a_overlap}s"
end

d1b_trace = results["D1b"][:trace_path]
finish_seqs = PoolLab::Ledger.load_jsonl(d1b_trace).events
               .select { |event| event[:event] == :task_finished }.map { |event| event[:seq] }
replay = PoolLab::RecoveryAnalyzer.decide(PoolLab::Ledger.load_jsonl(d1b_trace).events,
                                          snapshot_seq: finish_seqs.max)
unless replay[:decision] == "force_release_orphan" && replay[:orphans].size == 2
  failures << "[replay] D1b JSONL prefix must reproduce two orphan decisions, got #{replay[:decision]}"
end

if failures.empty?
  puts "ALL LAB CHECKS PASSED (#{results.size} drills, convention overlap D1a=#{d1a_overlap}s D3=#{d3_overlap}s)"
  exit 0
else
  puts "LAB CHECKS FAILED:"
  failures.each { |message| puts "  - #{message}" }
  exit 1
end
