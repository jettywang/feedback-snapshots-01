# frozen_string_literal: true
# One-shot schema setup for both independent PostgreSQL libraries.
require_relative 'harness'

FileUtils.rm_f(Dir.glob(File.join(T016::Config.state_dir, 'ledger-*.jsonl')))
FileUtils.rm_f(Dir.glob(File.join(T016::Config.state_dir, 'peer-*.json')))
FileUtils.rm_f(Dir.glob(File.join(T016::Config.state_dir, 'peer-ready-*')))
FileUtils.rm_f(File.join(T016::Config.state_dir, 'verdict.json'))
FileUtils.rm_f(File.join(T016::Config.state_dir, 'setup-done'))

T016::Db.setup_side!(T016::Config.side('old'), 'old')
T016::Db.setup_side!(T016::Config.side('new'), 'new')

File.write(File.join(T016::Config.state_dir, 'setup-done'), JSON.generate(at: Process.clock_gettime(Process::CLOCK_MONOTONIC), pid: Process.pid))
puts 'T016_SETUP_DONE'
