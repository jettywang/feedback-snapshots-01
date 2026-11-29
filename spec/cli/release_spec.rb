require 'spec_helper'
require 'bundler/audit/cli'
require 'bundler/audit/attempt'

require 'fileutils'
require 'json'
require 'stringio'
require 'tmpdir'

describe "bundle-audit check --release-dir" do
  let(:tmp_dir) { Dir.mktmpdir('bundler-audit-release') }

  let(:project_dir) { File.join(tmp_dir,'project') }

  let(:database_dir) { File.join(tmp_dir,'db') }

  let(:release_dir) { File.join(tmp_dir,'release') }

  let(:lockfile_path) { File.join(project_dir,'Gemfile.lock') }

  let(:report_path) { File.join(release_dir,'report.json') }

  let(:manifest_path) { "#{report_path}.manifest.json" }

  before do
    FileUtils.mkdir_p(File.join(database_dir,'gems','rack'))

    File.write(File.join(database_dir,'gems','rack','CVE-2020-0001.yml'), <<~YAML)
      ---
      gem: rack
      cve: 2020-0001
      url: https://example.com/advisory
      title: Test vulnerability
      date: 2020-01-01
      description: A test advisory.
      cvss_v2: 5.0
      patched_versions:
        - ">= 2.2.4"
    YAML

    FileUtils.mkdir_p(project_dir)

    File.write(lockfile_path, <<~LOCK)
      GEM
        remote: https://rubygems.org/
        specs:
          rack (2.2.3)

      PLATFORMS
        ruby

      DEPENDENCIES
        rack

      BUNDLED WITH
         2.4.0
    LOCK
  end

  after { FileUtils.rm_rf(tmp_dir) }

  def run_check(attempt_id:, release: true, extra: [])
    argv = ['check', project_dir,
            '--database', database_dir,
            '--format', 'json']

    if release
      argv += ['--release-dir', release_dir, '--attempt-id', attempt_id]
    end

    argv += extra

    begin
      Bundler::Audit::CLI.start(argv)
    rescue SystemExit => exit_error
      return exit_error
    end

    raise("expected bundler-audit to exit")
  end

  def run_check_status(**options)
    run_check(**options).status
  end

  # Runs the CLI and returns its exit status plus captured stderr.
  def run_check_capturing(attempt_id:)
    original_stderr = $stderr
    $stderr = StringIO.new

    status = run_check(attempt_id: attempt_id).status

    [status, $stderr.string]
  ensure
    $stderr = original_stderr
  end

  describe "a scan that finds a vulnerability" do
    it "still delivers the report and then fails the gate" do
      status = run_check_status(attempt_id: 'run-1')

      expect(status).to be == 1
      expect(File.file?(report_path)).to be(true)
      expect(File.file?(manifest_path)).to be(true)
    end

    it "marks the delivered report archivable for the same attempt" do
      run_check(attempt_id: 'run-1')

      verification = Bundler::Audit::Attempt.verify(report_path,
                                                    expected_attempt_id: 'run-1')

      expect(verification.matched?).to be(true)
      expect(verification.reason).to be == 'ok'
      expect(verification.attempt_id).to be == 'run-1'

      manifest = JSON.parse(File.read(manifest_path))

      expect(manifest['status']).to be == 'archivable'
      expect(manifest.dig('report','sha256')).to be ==
        ::Digest::SHA256.file(report_path).hexdigest
    end

    it "records a finding in the delivered report" do
      run_check(attempt_id: 'run-1')

      report = JSON.parse(File.read(report_path))

      expect(report['results'].length).to be == 1
      expect(report['results'][0].dig('gem','name')).to be == 'rack'
      expect(report['results'][0].dig('advisory','id')).to be == 'CVE-2020-0001'
    end

    it "binds the attempt to the scanned lockfile and execution identity" do
      run_check(attempt_id: 'run-1')

      manifest = JSON.parse(File.read(manifest_path))

      expect(manifest.dig('lockfile','sha256')).to be ==
        ::Digest::SHA256.file(lockfile_path).hexdigest
      expect(manifest.dig('execution','pid')).to be == Process.pid
      expect(manifest.dig('execution','hostname')).to_not be_nil
    end
  end

  describe "a second scan that reuses the working directory" do
    before { run_check(attempt_id: 'run-1') }

    it "does not overwrite the first report and fails with a reason" do
      first_report = File.read(report_path)

      status, stderr = run_check_capturing(attempt_id: 'run-2')

      expect(status).to be == 1
      expect(stderr).to match(/existing_report/)
      expect(File.read(report_path)).to be == first_report

      verification = Bundler::Audit::Attempt.verify(report_path,
                                                    expected_attempt_id: 'run-2')

      expect(verification.matched?).to be(false)
      expect(verification.reason).to be == 'attempt_mismatch'
    end

    it "records an independent failure for the second attempt" do
      status, _stderr = run_check_capturing(attempt_id: 'run-2')

      expect(status).to be == 1

      attempt_dir = File.join(release_dir,'.attempts','run-2','attempt.json')
      failed      = JSON.parse(File.read(attempt_dir))

      expect(failed['status']).to be == 'failed'
      expect(failed.dig('failure','reason')).to be == 'existing_report'
      expect(failed.dig('failure','stage')).to be == 'deliver'
    end

  end

  describe "an invalid attempt id" do
    it "fails before touching the release directory" do
      status, stderr = run_check_capturing(attempt_id: '../escape')

      expect(status).to be == 1
      expect(stderr).to match(/invalid attempt id/)
      expect(File.exist?(File.join(release_dir,'.attempts'))).to be(false)
    end
  end
end

describe "bundle-audit check --output with an unusable destination" do
  let(:tmp_dir) { Dir.mktmpdir('bundler-audit-output') }
  let(:project_dir) { File.join(tmp_dir,'project') }
  let(:database_dir) { File.join(tmp_dir,'db') }

  before do
    FileUtils.mkdir_p(File.join(database_dir,'gems','rack'))
    File.write(File.join(database_dir,'gems','rack','CVE-2020-0001.yml'), <<~YAML)
      ---
      gem: rack
      cve: 2020-0001
      url: https://example.com/advisory
      title: Test vulnerability
      date: 2020-01-01
      description: A test advisory.
      patched_versions:
        - ">= 2.2.4"
    YAML

    FileUtils.mkdir_p(project_dir)
    File.write(File.join(project_dir,'Gemfile.lock'), <<~LOCK)
      GEM
        remote: https://rubygems.org/
        specs:
          rack (2.2.3)

      PLATFORMS
        ruby

      DEPENDENCIES
        rack

      BUNDLED WITH
         2.4.0
    LOCK
  end

  after { FileUtils.rm_rf(tmp_dir) }

  it "reports an independent output error" do
    destination = File.join(tmp_dir,'destination')
    FileUtils.mkdir_p(destination)

    original_stderr = $stderr
    $stderr = StringIO.new

    begin
      Bundler::Audit::CLI.start(
        ['check', project_dir, '--database', database_dir,
         '--format', 'json', '--output', destination]
      )
    rescue SystemExit => exit_error
      expect(exit_error.status).to be == 1
    ensure
      captured = $stderr.string
      $stderr = original_stderr
    end

    expect(captured).to match(/Could not open output/)
  end
end
