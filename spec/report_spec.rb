require 'spec_helper'
require 'bundler/audit/report'

describe Bundler::Audit::Report do
  let(:uri) { URI('git://github.com/foo/bar.git') }
  let(:insecure_source) do
    Bundler::Audit::Results::InsecureSource.new(uri)
  end

  let(:gem) do
    Gem::Specification.new do |spec|
      spec.name = 'test'
      spec.version = '0.0.0'
    end
  end
  let(:advisory) { double('Bundler::Audit::Advisory', id: 'CVE-3000-1234') }
  let(:unpatched_gem) do
    Bundler::Audit::Results::UnpatchedGem.new(gem,advisory)
  end

  let(:results) do
    [insecure_source, unpatched_gem]
  end

  subject { described_class.new(results) }

  describe "#version" do
    it "should be the VERSION constant" do
      expect(subject.version).to be(Bundler::Audit::VERSION)
    end
  end

  describe "#time" do
    it { expect(subject.created_at).to be_kind_of(Time) }
  end

  describe "#<<" do
    subject { described_class.new }

    it "should return self" do
      expect(subject << insecure_source).to be(subject)
    end

    context "when given a Result::InsecureSource" do
      let(:result) { insecure_source }

      before { subject << result }

      it "should add the result to the report" do
        expect(subject.results.last).to be(result)
      end

      it "should also add the result to #insecure_sources" do
        expect(subject.insecure_sources.last).to be(result)
      end
    end

    context "when given a Result::UnpatchedGem" do
      let(:result) { unpatched_gem }

      before { subject << result }

      it "should add the result to the report" do
        expect(subject.results.last).to be(result)
      end

      it "should also add the result to #unpatched_gems" do
        expect(subject.unpatched_gems.last).to be(result)
      end
    end
  end

  describe "#each" do
    context "when given a block" do
      it "should enumerate over each result in the report" do
        expect { |b| subject.each(&b) }.to yield_successive_args(*results)
      end
    end

    context "when no block is given" do
      it "should return an Enumerator" do
        expect(subject.each).to be_kind_of(Enumerator)
      end
    end
  end

  describe "#vulnerable?" do
    context "when the report is empty" do
      subject { described_class.new }

      it { expect(subject.vulnerable?).to be false }
    end

    context "when then report contains results" do
      it { expect(subject.vulnerable?).to be true }
    end
  end

  describe "severity gate" do
    let(:advisory) do
      Bundler::Audit::Advisory.load(Fixtures.join('advisory','CVE-2020-1234.yml'))
    end

    let(:severity) do
      Bundler::Audit::Severity.new(:low, source: :manual)
    end

    let(:result) do
      Bundler::Audit::Results::UnpatchedGem.new(gem,advisory,severity: severity)
    end

    subject { described_class.new([result], severity_threshold: threshold) }

    context "when the severity is below the threshold" do
      let(:threshold) { :medium }

      it { expect(subject.gate_passed?).to be(true)  }
      it { expect(subject.gate_failed?).to be(false) }
      it { expect(subject.gate_results).to be_empty }
    end

    context "when the severity meets the threshold" do
      let(:threshold) { :low }

      it { expect(subject.gate_failed?).to be(true) }
      it { expect(subject.gate_results).to eq([result]) }
    end

    context "with an insecure source" do
      let(:threshold) { :critical }

      let(:results) do
        [insecure_source, result]
      end

      subject { described_class.new(results, severity_threshold: threshold) }

      it "always fails the gate" do
        expect(subject.gate_failed?).to be(true)
        expect(subject.gate_results).to eq([insecure_source])
      end
    end
  end

  describe "#to_h" do
    it "includes the threshold and gate outcome" do
      hash = described_class.new(severity_threshold: :high).to_h

      expect(hash[:severity_threshold]).to be(:high)
      expect(hash[:gate_passed]).to be(true)
    end
  end
end
