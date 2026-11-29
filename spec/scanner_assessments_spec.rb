require 'spec_helper'
require 'bundler/audit/scanner'
require 'bundler/audit/configuration'
require 'tmpdir'

describe "Scanner with manual severity assessments" do
  # A self-contained advisory database and lockfile, so the test never has to
  # clone the upstream ruby-advisory-db.
  let(:now) { Time.utc(2026,6,1) }

  let(:tmpdir) { Dir.mktmpdir('bundler-audit-assessments') }
  let(:db_path) { File.join(tmpdir,'db') }
  let(:bundle_path) { File.join(tmpdir,'bundle') }

  let(:advisory_yaml) do
    <<~YAML
      ---
      gem: test
      cve: 2020-1234
      ghsa: aaaa-bbbb-cccc
      url: https://example.com/
      title: Test advisory
      date: 2015-06-16
      description: |
        A test advisory.
      cvss_v2: 10.0
      cvss_v3: 9.8
      cvss_v4: 9.9
      unaffected_versions:
        - "< 0.1.0"
      patched_versions:
        - ">= 1.0.0"
    YAML
  end

  let(:lockfile) do
    <<~LOCK
      GEM
        remote: https://rubygems.org/
        specs:
          test (0.5.0)

      PLATFORMS
        ruby

      DEPENDENCIES
        test

      BUNDLED WITH
         2.2.0
    LOCK
  end

  let(:assessments_yaml) do
    <<~YAML
      ---
      assessments:
        - advisory: CVE-2020-1234
          severity: low
          assessed_at: 2026-01-01
          expires_at: 2026-12-31
          source: 整改组
    YAML
  end

  let(:config_path) { File.join(bundle_path,'.bundler-audit.yml') }

  before do
    FileUtils.mkdir_p(File.join(db_path,'gems','test'))
    File.write(File.join(db_path,'gems','test','CVE-2020-1234.yml'),advisory_yaml)

    FileUtils.mkdir_p(bundle_path)
    File.write(File.join(bundle_path,'Gemfile.lock'),lockfile)
    File.write(config_path,assessments_yaml)
  end

  after { FileUtils.remove_entry(tmpdir) }

  def scanner(at=now)
    described_class = Bundler::Audit::Scanner
    described_class.new(bundle_path,'Gemfile.lock',
                        Bundler::Audit::Database.new(db_path),
                        '.bundler-audit.yml',
                        now: at)
  end

  describe "effective assessment within its validity window" do
    subject { scanner(Time.utc(2026,6,1)).scan.to_a }

    it "uses the manual severity" do
      expect(subject.size).to eq(1)
      expect(subject.first.severity.source).to be(:manual)
      expect(subject.first.severity_level).to be(:low)
    end

    it "still reports which CVSS scores existed" do
      expect(subject.first.severity.available_cvss).to eq(2 => 10.0, 3 => 9.8, 4 => 9.9)
      expect(subject.first.severity.cvss_version).to be_nil
    end

    it "does not mutate the advisory's automatic severity" do
      expect(subject.first.advisory.criticality).to be(:critical)
      expect(subject.first.advisory.cvss_version).to eq(4)
    end
  end

  describe "assessment after its expiry" do
    subject { scanner(Time.utc(2027,1,1)).scan.to_a }

    it "falls back to the automatic CVSS score" do
      expect(subject.first.severity.source).to be(:cvss)
      expect(subject.first.severity_level).to be(:critical)
      expect(subject.first.severity.cvss_version).to eq(4)
    end

    it "explains that the assessment expired" do
      expect(subject.first.severity.source_description).to include('manual assessment expired')
    end
  end

  describe "assessment before its start date" do
    subject { scanner(Time.utc(2025,12,31)).scan.to_a }

    it "falls back to CVSS" do
      expect(subject.first.severity.source).to be(:cvss)
    end
  end

  describe "severity gate" do
    it "passes when the effective severity is below the threshold" do
      report = scanner(Time.utc(2026,6,1)).report(severity_threshold: :medium)

      expect(report.gate_passed?).to be(true)
      expect(report.vulnerable?).to be(true)
    end

    it "fails when the effective severity meets the threshold" do
      report = scanner(Time.utc(2026,6,1)).report(severity_threshold: :low)

      expect(report.gate_failed?).to be(true)
    end

    it "fails after expiry once the CVSS severity applies" do
      report = scanner(Time.utc(2027,1,1)).report(severity_threshold: :high)

      expect(report.gate_failed?).to be(true)
    end
  end
end
