# frozen_string_literal: true

require 'digest'
require 'tmpdir'
require 'timeout'

# Test adapter whose scans are driven explicitly by the spec, so paused /
# stopped maintenance windows can be reproduced without timing guesses.
#
# Options (passed through Listen listener options):
#   scan_control: a Queue - each pushed token triggers one full re-scan
#   run_ready:    a Queue - receives a token once Record.build finished
class ControllableScanAdapter < Listen::Adapter::Base
  DEFAULTS = { latency: 0.1, wait_for_delay: 0.05, scan_control: nil, run_ready: nil }.freeze

  private

  def _configure(_directory, &callback)
    @scan_callbacks ||= []
    @scan_callbacks << callback
  end

  def _run
    options.run_ready << true if options.run_ready
    loop do
      options.scan_control.pop
      @scan_callbacks.each { |callback| callback.call(nil) }
    end
  end

  def _process_event(directory, _event)
    _queue_change(:dir, directory, '.', recursive: true)
  end
end

RSpec.describe Listen::Integrity::Checker do
  let(:deliveries) { Queue.new }
  let(:scan_control) { Queue.new }
  let(:run_ready) { Queue.new }
  let(:listener_options) do
    { scan_control: scan_control, run_ready: run_ready, wait_for_delay: 0.05 }
  end

  let(:checker) do
    described_class.new(@dir, listener_options: listener_options) do |modified, added, removed|
      deliveries << [modified, added, removed]
    end
  end

  around do |example|
    Dir.mktmpdir('listen-integrity') do |dir|
      @dir = dir
      example.run
    end
  end

  before do
    allow(Listen::Adapter).to receive(:select).and_return(ControllableScanAdapter)
  end

  after do
    checker.stop
  end

  def real_dir
    Pathname.new(@dir).realpath.to_s
  end

  def config_path(name)
    File.join(real_dir, name)
  end

  def write_config(name, content)
    File.write(config_path(name), content)
  end

  def replace_config(name, content)
    File.unlink(config_path(name))
    File.write(config_path(name), content)
  end

  def fingerprint_of(name)
    "sha256:#{Digest::SHA256.file(config_path(name)).hexdigest}"
  end

  def pump_scan
    scan_control << :scan
  end

  def wait_for_adapter(timeout = 5)
    Timeout.timeout(timeout) { run_ready.pop }
  end

  def pop_delivery(timeout = 5)
    Timeout.timeout(timeout) { deliveries.pop }
  end

  def expect_no_deliveries(grace = 0.4)
    sleep(grace)
    expect(deliveries).to be_empty
  end

  context 'maintenance window with paused delivery' do
    it 'applies the backlog exactly once when delivery resumes' do
      write_config('app.yml', 'alpha: 1')
      write_config('db.yml', 'database: primary')

      checker.start
      wait_for_adapter

      expect(checker.verify!).to eq(modified: [], added: %w[app.yml db.yml], removed: [])
      expect(checker.status).to eq(:verified)
      approved = checker.baseline

      checker.pause
      expect(checker.status).to eq(:backlog)

      # Changed while paused: the adapter still receives it, but nothing
      # is delivered and the baseline is untouched until resume.
      write_config('app.yml', 'alpha: 2 # extended during pause')
      pump_scan
      expect_no_deliveries
      expect(checker.baseline).to eq(approved)

      checker.start # resume delivery

      modified, added, removed = pop_delivery
      expect(modified).to eq([config_path('app.yml')])
      expect(added).to eq([])
      expect(removed).to eq([])

      # The backlog was applied exactly once: the baseline already matches
      # the file on disk, so re-verification confirms nothing again.
      expect(checker.baseline['app.yml']).to eq(fingerprint_of('app.yml'))
      expect(checker.baseline['db.yml']).to eq(approved['db.yml'])
      expect(checker.status).to eq(:verified)

      expect(checker.verify!).to eq(modified: [], added: [], removed: [])
      pump_scan
      expect_no_deliveries
    end
  end

  context 'maintenance window with stopped listener' do
    it 'keeps paths unverified until a successful re-verification scan' do
      write_config('app.yml', 'alpha: 1')
      write_config('db.yml', 'database: primary')

      checker.start
      wait_for_adapter
      checker.verify!
      expect(checker.status).to eq(:verified)
      approved = checker.baseline

      checker.stop
      expect(checker.status).to eq(:unverified)
      expect(checker.unverified_paths).to eq(%w[app.yml db.yml])

      # Stopped window: db.yml is replaced and left unreadable, app.yml is
      # modified - no one can prove these changes were ever received.
      replace_config('db.yml', 'database: replica # promoted during outage')
      File.chmod(0o000, config_path('db.yml'))
      write_config('app.yml', 'alpha: 2 # extended during outage')

      checker.start # recovery: listening again, window still unproven
      wait_for_adapter
      expect(checker.status).to eq(:unverified)
      expect_no_deliveries

      # First recovery scan cannot read db.yml: it keeps its old baseline
      # entry and stays unverified, while app.yml is re-verified and its
      # change is still reported.
      first = checker.verify!
      expect(first).to eq(modified: ['app.yml'], added: [], removed: [])
      expect(checker.unverified_paths).to eq(['db.yml'])
      expect(checker.baseline['db.yml']).to eq(approved['db.yml'])
      expect(checker.baseline['app.yml']).not_to eq(approved['app.yml'])
      expect(checker.status).to eq(:unverified)

      # db.yml readable again: only now is the unknown state cleared.
      File.chmod(0o644, config_path('db.yml'))
      second = checker.verify!
      expect(second).to eq(modified: ['db.yml'], added: [], removed: [])
      expect(checker.baseline['db.yml']).to eq(fingerprint_of('db.yml'))
      expect(checker.unverified_paths).to eq([])
      expect(checker.status).to eq(:verified)

      # The files on disk match what the baseline now vouches for.
      expect(File.read(config_path('db.yml'))).to include('replica')
      expect(File.read(config_path('app.yml'))).to include('alpha: 2')

      # Later changes are still delivered in the existing format. The
      # listener also reports db.yml, because its rebuilt record still has
      # the 0o000 mode from the outage and the chmod above changed it.
      write_config('app.yml', 'alpha: 3 # after recovery')
      pump_scan
      modified, added, removed = pop_delivery
      expect(modified).to match_array([config_path('app.yml'), config_path('db.yml')])
      expect(added).to eq([])
      expect(removed).to eq([])
    end
  end
end
