#!/usr/bin/env ruby
# frozen_string_literal: true

ENV["RAILS_ENV"] ||= "production"

# Rerunnable entry point for ONE startup scheme:
#   diagnostic/bundle-env exec ruby diagnostic/lib/diag/run_scenario.rb --scenario=auto
#
# Writes diagnostic/reports/<scenario>.json and prints a readable evidence
# section to stdout (captured to reports/<scenario>.log by run.sh).

require "fileutils"
require_relative "runner"

scenario_id =
  if (arg = ARGV.find { |a| a.start_with?("--scenario=") })
    arg.split("=", 2).last
  else
    ENV["DIAG_SCENARIO"]
  end || "auto"

scenario = Diag::SCENARIOS[scenario_id]
unless scenario
  warn "Unknown scenario #{scenario_id.inspect}. Available: #{Diag::SCENARIOS.keys.join(", ")}"
  exit 2
end

Diag::Instrument.install_registration_tracing!

# Load the RequestStore gem UNDER DIAGNOSIS from the repository checkout
# (workspace root /lib), exactly like the gem's own baseline uses -Ilib.
repo_lib = File.expand_path("../../../lib", __dir__)
$LOAD_PATH.unshift(repo_lib) unless $LOAD_PATH.include?(repo_lib)
require "request_store"
Diag::Instrument.install_request_store_tracing!

result = Diag::Runner.run(scenario)

reports_dir = File.expand_path("../../reports", __dir__)
FileUtils.mkdir_p(reports_dir) unless Dir.exist?(reports_dir)
File.write(File.join(reports_dir, "#{scenario_id}.json"), JSON.pretty_generate(result))

require_relative "printer"
$stdout.puts Diag::Printer.new(result).to_text

if result[:fatal_error] || result[:checks].nil? || !result[:checks][:all_passed]
  exit 1
end
