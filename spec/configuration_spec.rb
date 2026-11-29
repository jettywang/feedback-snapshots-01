require 'spec_helper'
require 'bundler/audit/configuration'

describe Bundler::Audit::Configuration do
  describe "when building from a yaml file" do
    let(:fixtures_dir) { File.expand_path('../fixtures/config',__FILE__) }

    subject { described_class.load(path) }

    context "when the file does not exist" do
      let(:path) { File.join(fixtures_dir,'bad','does_not_exist.yml') }

      it 'raises an error' do
        expect { subject }.to raise_error(described_class::FileNotFound, /Configuration file '.*' does not exist/)
      end
    end

    context "when the file does exist" do
      let(:path) { File.join(fixtures_dir,'valid.yml')   }

      it { should be_a(described_class) }
    end

    context "validations" do
      context "when the file is empty" do
        let(:path) { File.join(fixtures_dir,'bad','empty.yml') }

        it 'raises a validation error' do
          expect { subject }.to raise_error(described_class::InvalidConfigurationError)
        end
      end

      context "when ignore contains structured waivers" do
        let(:path) { File.join(fixtures_dir,'waivers.yml') }

        it "keeps every entry, including duplicate advisory IDs" do
          expect(subject.waivers.size).to eq(3)
          expect(subject.waivers.map(&:id)).to all(eq('CVE-2020-1234'))
          expect(subject.ignore).to be == Set['CVE-2020-1234']
        end

        it "records the source, purpose, scope and approval of each entry" do
          waiver = subject.waivers.find { |w| w.source == 'SEC-1234' }

          expect(waiver.purpose).to eq('maintainer approval for the release')
          expect(waiver.scope).to eq(:release)
          expect(waiver.approved).to be true
          expect(waiver.gate_eligible?).to be true
        end

        it "keeps the local-only entry out of the gate" do
          waiver = subject.waivers.find { |w| w.source == 'local debugging' }

          expect(waiver.scope).to eq(:local)
          expect(waiver.approved).to be false
          expect(waiver.gate_eligible?).to be false
        end

        it "treats a plain String entry as a local, unapproved waiver" do
          waiver = subject.waivers.first

          expect(waiver.source).to eq('configuration')
          expect(waiver.scope).to eq(:local)
          expect(waiver.approved).to be false
        end
      end

      context "when ignore is not an array" do
        let(:path) { File.join(fixtures_dir,'bad','ignore_is_not_an_array.yml') }

        it 'raises a validation error' do
          expect { subject }.to raise_error(described_class::InvalidConfigurationError)
        end
      end

      context 'when ignore is an array' do
        context 'when ignore only contains strings' do
          let(:path) { File.join(fixtures_dir,'valid.yml')   }

          it { should be_a(described_class) }
        end

        describe "when ignore contains non-strings" do
          let(:path) { File.join(fixtures_dir,'bad','ignore_contains_a_non_string.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError)
          end
        end

        context "when a structured entry is missing an id" do
          let(:path) { File.join(fixtures_dir,'bad','waiver_without_id.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError, /missing an 'id'/)
          end
        end

        context "when a structured entry has an unknown key" do
          let(:path) { File.join(fixtures_dir,'bad','waiver_with_unknown_key.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError, /unknown key 'owner'/)
          end
        end

        context "when a structured entry has an unknown scope" do
          let(:path) { File.join(fixtures_dir,'bad','waiver_with_bad_scope.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError, /unknown waiver scope/)
          end
        end
      end
    end
  end

  describe "#initialize" do
    context "when given no arguments" do
      it "must set @ignore to an empty Set" do
        expect(subject.ignore).to be_kind_of(Set)
        expect(subject.ignore).to be_empty
      end
    end

    context "when given :ignore" do
      let(:advisory_ids) { %w[CVE-123 CVE-456] }

      subject { described_class.new(ignore: advisory_ids) }

      it "must initialize @ignore to contain :ignore" do
        expect(subject.ignore).to be_kind_of(Set)
        expect(subject.ignore).to be == Set.new(advisory_ids)
      end

      it "must expose each ID as a local, unapproved waiver" do
        expect(subject.waivers.size).to eq(2)
        expect(subject.waivers).to all(satisfy { |w| w.scope == :local && !w.approved })
      end
    end

    context "when given :waivers" do
      let(:waivers) do
        [
          Bundler::Audit::Waiver.new(id: 'CVE-123', source: 'SEC-1',
                                     scope: :release, approved: true),
          Bundler::Audit::Waiver.new(id: 'CVE-123', source: 'debug',
                                     scope: :local,   approved: false)
        ]
      end

      subject { described_class.new(waivers: waivers) }

      it "must keep both waivers for the same ID" do
        expect(subject.waivers).to eq(waivers)
        expect(subject.ignore).to be == Set['CVE-123']
      end
    end
  end
end
