require 'spec_helper'
require 'bundler/audit/attempt'

require 'digest'
require 'fileutils'
require 'json'
require 'tmpdir'

describe Bundler::Audit::Attempt do
  let(:tmp_dir) { Dir.mktmpdir('bundler-audit-attempt') }

  let(:release_dir) { File.join(tmp_dir,'release') }

  let(:lockfile_path) do
    File.join(tmp_dir,'Gemfile.lock').tap do |path|
      File.write(path,"GEM\n  remote: https://rubygems.org/\n")
    end
  end

  after { FileUtils.rm_rf(tmp_dir) }

  def start_attempt(attempt_id: 'attempt-1', format: 'json', lockfile: lockfile_path)
    described_class.start(
      release_dir:   release_dir,
      attempt_id:    attempt_id,
      lockfile_path: lockfile,
      format:        format
    )
  end

  def deliver(attempt, body='{"results":[]}')
    attempt.record_report { |io| io.write(body) }
    attempt.deliver!
    attempt
  end

  describe ".valid_id?" do
    it "accepts a normal attempt id" do
      expect(described_class.valid_id?('build-1234-1')).to be(true)
    end

    it "rejects a missing id" do
      expect(described_class.valid_id?(nil)).to be(false)
    end

    it "rejects path traversal" do
      expect(described_class.valid_id?('../escape')).to be(false)
    end

    it "rejects a slash" do
      expect(described_class.valid_id?('a/b')).to be(false)
    end
  end

  describe ".start" do
    it "records the bound lockfile digest and execution identity" do
      attempt = start_attempt

      expect(attempt.status).to be == 'started'
      expect(attempt.manifest.dig('lockfile','sha256')).to be ==
        ::Digest::SHA256.file(lockfile_path).hexdigest
      expect(attempt.manifest.dig('execution','pid')).to be == Process.pid
      expect(attempt.manifest.dig('execution','hostname')).to_not be_nil
      expect(attempt.manifest.dig('execution','bundler_audit')).to be ==
        Bundler::Audit::VERSION
    end

    it "names the artifact after the format" do
      expect(start_attempt.manifest.dig('artifact','name')).to be == 'report.json'
    end

    it "rejects an attempt id that is already in use" do
      start_attempt(attempt_id: 'dup')

      expect {
        start_attempt(attempt_id: 'dup')
      }.to raise_error(described_class::DuplicateAttempt) do |error|
        expect(error.reason).to be == 'duplicate_attempt'
      end
    end

    it "rejects an invalid attempt id before creating anything" do
      expect {
        start_attempt(attempt_id: '../escape')
      }.to raise_error(described_class::InvalidAttempt) do |error|
        expect(error.reason).to be == 'invalid_attempt_id'
      end

      expect(File.exist?(File.join(release_dir,'.attempts'))).to be(false)
    end
  end

  describe "#record_report" do
    let(:attempt) { start_attempt }

    it "writes the report and records its digest" do
      attempt.record_report { |io| io.write('{"results":[]}') }

      expect(attempt.status).to be == 'report_ready'
      expect(File.read(attempt.report_path)).to be == '{"results":[]}'
      expect(attempt.manifest.dig('report','sha256')).to be ==
        ::Digest::SHA256.file(attempt.report_path).hexdigest
    end

    it "raises and records a reason when the output breaks" do
      expect {
        attempt.record_report do |io|
          io.write('{"partial":')
          raise(IOError,"disk went away")
        end
      }.to raise_error(described_class::Error) do |error|
        expect(error.reason).to be == 'report_write_failed'
        expect(error.stage).to be == 'report'
      end

      expect(attempt.status).to be == 'failed'
      expect(attempt.manifest.dig('failure','reason')).to be ==
        'report_write_failed'
      expect(File.exist?(attempt.report_path)).to be(false)
    end

    it "refuses to scan against a lockfile that changed" do
      attempt

      File.write(lockfile_path,"GEM\n  remote: https://example.com/\n")

      expect {
        attempt.record_report { |io| io.write('{}') }
      }.to raise_error(described_class::LockfileMismatch) do |error|
        expect(error.reason).to be == 'lockfile_mismatch'
        expect(error.stage).to be == 'report'
      end
    end

    it "refuses to record a second report" do
      attempt.record_report { |io| io.write('{}') }

      expect {
        attempt.record_report { |io| io.write('{}') }
      }.to raise_error(described_class::Error) do |error|
        expect(error.reason).to be == 'invalid_state'
      end
    end
  end

  describe "#deliver!" do
    it "moves the report into place and marks it archivable" do
      attempt = deliver(start_attempt)

      expect(attempt.status).to be == 'archivable'
      expect(File.read(attempt.artifact_path)).to be == '{"results":[]}'
      expect(File.exist?(attempt.artifact_manifest_path)).to be(true)
    end

    it "never overwrites an existing report" do
      deliver(start_attempt(attempt_id: 'first'),'{"first":true}')

      other = start_attempt(attempt_id: 'second')
      other.record_report { |io| io.write('{"second":true}') }

      expect {
        other.deliver!
      }.to raise_error(described_class::ExistingReport) do |error|
        expect(error.reason).to be == 'existing_report'
      end

      expect(File.read(other.artifact_path)).to be == '{"first":true}'
      expect(other.status).to be == 'report_ready'
    end

    it "is idempotent for the same attempt" do
      attempt = deliver(start_attempt(attempt_id: 'same'),'{"same":true}')

      expect(attempt.deliver!).to be(attempt)
      expect(attempt.status).to be == 'archivable'
      expect(File.read(attempt.artifact_path)).to be == '{"same":true}'
    end

    it "refuses to deliver before the report is written" do
      expect {
        start_attempt.deliver!
      }.to raise_error(described_class::Error) do |error|
        expect(error.reason).to be == 'invalid_state'
      end
    end

    it "records an independent reason when a different report occupies the path" do
      attempt = start_attempt(attempt_id: 'blocked')
      attempt.record_report { |io| io.write('{}') }

      FileUtils.mkdir_p(attempt.artifact_path)

      expect {
        attempt.deliver!
      }.to raise_error(described_class::ExistingReport) do |error|
        expect(error.reason).to be == 'existing_report'
        expect(error.stage).to be == 'deliver'
      end

      expect(attempt.status).to be == 'report_ready'
      expect(File.exist?(attempt.artifact_manifest_path)).to be(false)
    end
  end

  describe "#fail!" do
    it "records the failure reason and stage" do
      attempt = start_attempt

      attempt.fail!(reason: 'existing_report', message: 'already there',
                    stage: 'deliver')

      expect(attempt.status).to be == 'failed'
      expect(attempt.manifest.dig('failure','reason')).to be == 'existing_report'
      expect(attempt.manifest.dig('failure','stage')).to be == 'deliver'
      expect(attempt.manifest.dig('failure','message')).to be == 'already there'
    end

    it "does not erase a delivered report" do
      attempt = deliver(start_attempt)

      expect {
        attempt.fail!(reason: 'x', message: 'y', stage: 'deliver')
      }.to raise_error(described_class::Error)
    end
  end

  describe ".verify" do
    let(:attempt) { deliver(start_attempt(attempt_id: 'attempt-1'),'{"results":[]}') }

    it "accepts a report whose manifest and bytes match" do
      result = described_class.verify(attempt.artifact_path,
                                      expected_attempt_id: 'attempt-1')

      expect(result.matched?).to be(true)
      expect(result.reason).to be == 'ok'
      expect(result.attempt_id).to be == 'attempt-1'
      expect(result.status).to be == 'archivable'
    end

    it "rejects a report that belongs to another attempt" do
      result = described_class.verify(attempt.artifact_path,
                                      expected_attempt_id: 'attempt-2')

      expect(result.matched?).to be(false)
      expect(result.reason).to be == 'attempt_mismatch'
      expect(result.attempt_id).to be == 'attempt-1'
    end

    it "rejects a report whose bytes were replaced" do
      File.write(attempt.artifact_path,'{"tampered":true}')

      result = described_class.verify(attempt.artifact_path)

      expect(result.matched?).to be(false)
      expect(result.reason).to be == 'report_digest_mismatch'
    end

    it "rejects a missing report" do
      result = described_class.verify(File.join(release_dir,'nope.json'))

      expect(result.matched?).to be(false)
      expect(result.reason).to be == 'report_missing'
    end

    it "rejects a report without a manifest" do
      FileUtils.mkdir_p(release_dir)
      File.write(File.join(release_dir,'loose.json'),'{}')

      result = described_class.verify(File.join(release_dir,'loose.json'))

      expect(result.matched?).to be(false)
      expect(result.reason).to be == 'manifest_missing'
    end

    it "rejects a manifest that is not archivable" do
      File.write(attempt.artifact_manifest_path,
                 JSON.generate(JSON.parse(File.read(attempt.artifact_manifest_path))
                                   .merge('status' => 'report_ready')))

      result = described_class.verify(attempt.artifact_path)

      expect(result.matched?).to be(false)
      expect(result.reason).to be == 'status_not_archivable'
    end
  end
end
