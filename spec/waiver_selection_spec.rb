require 'spec_helper'
require 'bundler/audit/scanner'
require 'bundler/audit/configuration'

describe "Scanner waiver selection" do
  let(:directory) { File.join('spec','bundle','unpatched_gems') }
  let(:advisory) do
    Bundler::Audit::Advisory.load(Fixtures.join('advisory','CVE-2020-1234.yml'))
  end
  let(:gem) do
    Gem::Specification.new do |spec|
      spec.name = 'test'
      spec.version = '0.1.0'
    end
  end
  let(:database) do
    double('database').tap do |db|
      allow(db).to receive(:check_gem).and_yield(advisory)
    end
  end
  let(:waivers) do
    [
      Bundler::Audit::Waiver.new(id: 'CVE-2020-1234', source: 'SEC-1234',
                                 purpose: 'release approval',
                                 scope: :release, approved: true),
      Bundler::Audit::Waiver.new(id: 'CVE-2020-1234', source: 'debug',
                                 purpose: 'local reproduction',
                                 scope: :local, approved: false)
    ]
  end
  let(:config) { Bundler::Audit::Configuration.new(waivers: waivers) }

  subject do
    described_class = Bundler::Audit::Scanner
    described_class.new(directory,'Gemfile.lock',database).tap do |scanner|
      scanner.instance_variable_set(:@lockfile, double(specs: [gem], sources: []))
      scanner.instance_variable_set(:@config, config)
    end
  end

  it "keeps both waivers for the same advisory ID" do
    expect(subject.config.waivers.size).to eq(2)
    expect(subject.config.waivers.map(&:id)).to all(eq('CVE-2020-1234'))
  end

  it "applies every waiver during a normal scan and records the chosen basis" do
    report = subject.report

    expect(report).not_to be_vulnerable
    expect(report.waivers).to match_array(waivers)
    expect(report.selected_waivers).to all(satisfy { |w| w.source == 'debug' })
  end

  it "applies only approved release waivers for the gate" do
    report = subject.report(gate: true)

    expect(report).not_to be_vulnerable
    expect(report.gate).to be true
    expect(report.selected_waivers.map(&:source)).to all(eq('SEC-1234'))
  end

  it "does not let command-line ignores become the gate basis" do
    report = subject.report(gate: true, ignore: ['CVE-2020-1234'])

    expect(report).not_to be_vulnerable
    expect(report.selected_waivers.map(&:source)).to all(eq('SEC-1234'))
    expect(report.waivers).not_to include(a_waiver_from_the_command_line)
  end

  matcher :a_waiver_from_the_command_line do
    match { |waiver| waiver.command? }
  end

  context "when the project only has a local waiver" do
    let(:config) do
      Bundler::Audit::Configuration.new(
        waivers: [waivers.last]
      )
    end

    it "reports the advisory during the gate" do
      report = subject.report(gate: true)

      expect(report).to be_vulnerable
      expect(report.selected_waivers).to be_empty
    end

    it "still suppresses the advisory during a normal scan" do
      expect(subject.report).not_to be_vulnerable
    end
  end

  context "when the command line adds an ignore" do
    it "keeps the command-line source and purpose for a normal scan" do
      report = subject.report(ignore: ['CVE-2020-1234'])

      expect(report.selected_waivers).to all(satisfy { |w|
        w.command? && w.source == 'command line'
      })
    end

    it "keeps the project approvals alongside the command-line waiver" do
      report = subject.report(ignore: ['CVE-2020-1234'])

      expect(report.waivers.map(&:source)).to match_array(
        ['SEC-1234','debug','command line']
      )
    end
  end
end
