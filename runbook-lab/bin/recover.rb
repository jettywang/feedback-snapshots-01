#!/usr/bin/env ruby
# frozen_string_literal: true
# Reproduce a recovery decision from a JSONL ledger file alone.
# Usage: ruby bin/recover.rb output/traces/D1b_cross_manual_leak.jsonl [snapshot_seq]

require_relative "../lib/pool_lab"

trace_path = ARGV[0] || abort("usage: recover.rb <trace.jsonl> [snapshot_seq]")
abort("trace not found: #{trace_path}") unless File.file?(trace_path)
snapshot_seq = ARGV[1]&.to_i
ledger = PoolLab::Ledger.load_jsonl(trace_path)
decision = PoolLab::RecoveryAnalyzer.decide(ledger.events, snapshot_seq: snapshot_seq)
puts JSON.pretty_generate(decision)
