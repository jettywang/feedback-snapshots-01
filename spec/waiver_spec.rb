require 'spec_helper'
require 'bundler/audit/waiver'

describe Bundler::Audit::Waiver do
  let(:advisory) do
    Bundler::Audit::Advisory.new(nil,'CVE-2020-1234',nil,nil,nil,nil,nil,nil,nil,
                                 '2020-1234',nil,'aaaa-bbbb-cccc',[],[])
  end

  describe "#initialize" do
    it "defaults approved waivers to the release scope" do
      waiver = described_class.new(id: 'CVE-2020-1234', approved: true)

      expect(waiver.scope).to eq(:release)
      expect(waiver).to be_gate_eligible
    end

    it "defaults unapproved waivers to the local scope" do
      waiver = described_class.new(id: 'CVE-2020-1234')

      expect(waiver.scope).to eq(:local)
      expect(waiver).not_to be_gate_eligible
    end

    it "rejects an empty identifier" do
      expect { described_class.new(id: '') }.to raise_error(ArgumentError)
    end

    it "rejects an unknown scope" do
      expect {
        described_class.new(id: 'CVE-2020-1234', scope: :staging)
      }.to raise_error(ArgumentError, /unknown waiver scope/)
    end

    it "does not make a release-scoped but unapproved waiver gate eligible" do
      waiver = described_class.new(id: 'CVE-2020-1234', scope: :release,
                                   approved: false)

      expect(waiver).not_to be_gate_eligible
    end
  end

  describe ".for_command" do
    subject { described_class.for_command('CVE-2020-1234') }

    it "records the command line as the source" do
      expect(subject.source).to eq('command line')
      expect(subject).to be_command
    end

    it "is local-only and never satisfies the gate" do
      expect(subject.scope).to eq(:local)
      expect(subject).not_to be_gate_eligible
    end
  end

  describe "#matches?" do
    subject { described_class.new(id: 'CVE-2020-1234') }

    it "matches an advisory by its identifier list" do
      expect(subject.matches?(advisory)).to be true
    end

    it "matches a String identifier" do
      expect(subject.matches?('CVE-2020-1234')).to be true
    end

    it "does not match another advisory" do
      other = Bundler::Audit::Advisory.new(
        nil,'CVE-2020-9999',nil,nil,nil,nil,nil,nil,nil,
        '2020-9999',nil,nil,[],[]
      )

      expect(subject.matches?(other)).to be false
    end
  end

  describe "#to_h" do
    subject do
      described_class.new(id: 'CVE-2020-1234', source: 'SEC-1234',
                          purpose: 'release approval', scope: :release,
                          approved: true)
    end

    it "exposes the provenance" do
      expect(subject.to_h).to eq(
        id: 'CVE-2020-1234', source: 'SEC-1234',
        purpose: 'release approval', scope: :release,
        approved: true, origin: :config
      )
    end
  end
end
