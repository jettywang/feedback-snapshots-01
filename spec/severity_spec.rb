require 'spec_helper'
require 'bundler/audit/severity'

describe Bundler::Audit::Severity do
  describe "#manual?" do
    subject do
      described_class.new(:low, source: :manual,
                               assessment: Bundler::Audit::Assessment.new('CVE-2020-1234',:low))
    end

    it { expect(subject.manual?).to be(true)  }
    it { expect(subject.cvss?).to   be(false) }
    it { expect(subject.missing?).to be(false) }

    it "describes the manual source" do
      expect(subject.source_description).to include('manual assessment')
    end
  end

  describe "#cvss?" do
    subject do
      described_class.new(:high, source: :cvss, cvss_version: 3, cvss_score: 8.1)
    end

    it { expect(subject.cvss?).to   be(true)  }
    it { expect(subject.manual?).to be(false) }

    it "names the CVSS version and score" do
      expect(subject.source_description).to eq('CVSS v3 score 8.1')
    end

    context "when a manual assessment was present but expired" do
      let(:expired) do
        Bundler::Audit::Assessment.new('CVE-2020-1234',:low,
                                       expires_at: Date.new(2026,1,1))
      end

      before { subject.expired_assessments = [expired] }

      it "mentions the expired assessment in the description" do
        expect(subject.source_description).to include('manual assessment expired')
      end
    end
  end

  describe "#missing?" do
    subject { described_class.new(nil, source: :none) }

    it { expect(subject.missing?).to be(true) }

    it "reports the missing evidence" do
      expect(subject.source_description).to eq('no manual assessment and no CVSS score')
    end
  end

  describe "#initialize" do
    it "rejects an unknown source" do
      expect {
        described_class.new(:low, source: :guess)
      }.to raise_error(ArgumentError,/invalid severity source/)
    end
  end

  describe "#to_h" do
    subject do
      described_class.new(:high, source: :cvss, cvss_version: 4, cvss_score: 9.1)
    end

    it "includes the effective level and evidence" do
      expect(subject.to_h).to include(
        level:        :high,
        source:       :cvss,
        cvss_version: 4,
        cvss_score:   9.1
      )
    end
  end
end
