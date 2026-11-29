require 'spec_helper'
require 'bundler/audit/assessment'

describe Bundler::Audit::Assessment do
  let(:advisory) { 'CVE-2020-1234' }
  let(:severity) { :medium }

  subject do
    described_class.new(advisory,severity,
                        assessed_at: Date.new(2026,1,1),
                        expires_at:  Date.new(2026,12,31),
                        source:      '整改组')
  end

  describe "#initialize" do
    it "must set the advisory" do
      expect(subject.advisory).to eq(advisory)
    end

    it "must normalize the severity to a Symbol" do
      expect(subject.severity).to be(:medium)
    end

    it "must default the validity window to open-ended" do
      assessment = described_class.new(advisory,severity)

      expect(assessment.valid_at?(Time.utc(2099,1,1))).to be(true)
    end

    context "when given an invalid advisory identifier" do
      it "must raise an ArgumentError" do
        expect {
          described_class.new('not-an-id',:low)
        }.to raise_error(ArgumentError,/invalid advisory identifier/)
      end
    end

    context "when given an invalid severity" do
      it "must raise an ArgumentError" do
        expect {
          described_class.new(advisory,:severe)
        }.to raise_error(ArgumentError,/invalid severity/)
      end
    end

    context "when the expiry precedes the assessment date" do
      it "must raise an ArgumentError" do
        expect {
          described_class.new(advisory,:low,
                              assessed_at: Date.new(2026,6,1),
                              expires_at:  Date.new(2026,1,1))
        }.to raise_error(ArgumentError,/expires before/)
      end
    end
  end

  describe "#valid_at?" do
    context "before the assessment date" do
      it "is not yet in effect" do
        expect(subject.valid_at?(Date.new(2025,12,31))).to be(false)
      end
    end

    context "within the validity window" do
      it "is in effect" do
        expect(subject.valid_at?(Date.new(2026,6,1))).to be(true)
      end
    end

    context "on the expiry date" do
      it "is still in effect" do
        expect(subject.valid_at?(Date.new(2026,12,31))).to be(true)
      end
    end

    context "after the expiry date" do
      it "is no longer in effect" do
        expect(subject.valid_at?(Date.new(2027,1,1))).to be(false)
      end
    end
  end

  describe "#expired_at?" do
    it "is the inverse of #valid_at?" do
      now = Date.new(2027,1,1)

      expect(subject.expired_at?(now)).to be(true)
      expect(subject.expired_at?(Date.new(2026,6,1))).to be(false)
    end
  end

  describe "#applies_to?" do
    it "matches the advisory identifier" do
      expect(subject.applies_to?(advisory)).to be(true)
    end

    it "does not match a different advisory" do
      expect(subject.applies_to?('CVE-2020-9999')).to be(false)
    end

    context "when given an Advisory object" do
      let(:other) do
        Bundler::Audit::Advisory.new.tap do |a|
          a.cve = '2020-1234'
        end
      end

      it "matches via identifiers" do
        expect(subject.applies_to?(other)).to be(true)
      end
    end
  end

  describe "#to_h" do
    it "must expose the assessment fields" do
      expect(subject.to_h).to include(
        advisory: advisory,
        severity: :medium,
        source:   '整改组'
      )
    end
  end
end
