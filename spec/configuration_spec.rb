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
      end

      context "assessments" do
        context "when assessments is a list of valid entries" do
          let(:path) { File.join(fixtures_dir,'assessments.yml') }

          it "loads the assessments" do
            expect(subject.assessments.size).to eq(2)
            expect(subject.assessments.map(&:severity)).to eq([:low, :critical])
          end
        end

        context "when assessments is not an array" do
          let(:path) { File.join(fixtures_dir,'bad','assessments_is_not_an_array.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError)
          end
        end

        context "when an assessment is missing severity" do
          let(:path) { File.join(fixtures_dir,'bad','assessment_missing_severity.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError,/missing 'severity'/)
          end
        end

        context "when an assessment has an invalid severity" do
          let(:path) { File.join(fixtures_dir,'bad','assessment_invalid_severity.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError,/invalid severity/)
          end
        end

        context "when an assessment has an unknown key" do
          let(:path) { File.join(fixtures_dir,'bad','assessment_unknown_key.yml') }

          it "raises a validation error" do
            expect { subject }.to raise_error(described_class::InvalidConfigurationError,/unknown key/)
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
    end

    context "when given :assessments" do
      subject do
        described_class.new(assessments: [
          {advisory: 'CVE-2020-1234', severity: :medium}
        ])
      end

      it "must build Assessment objects" do
        expect(subject.assessments).to all(be_kind_of(Bundler::Audit::Assessment))
      end
    end
  end

  describe "#assessments_for" do
    subject do
      described_class.new(assessments: [
        {advisory: 'CVE-2020-1234', severity: :low},
        {advisory: 'GHSA-aaaa-bbbb-cccc', severity: :high}
      ])
    end

    it "must return the assessments bound to the advisory" do
      matching = subject.assessments_for('GHSA-aaaa-bbbb-cccc')

      expect(matching.size).to eq(1)
      expect(matching.first.severity).to be(:high)
    end

    it "must return an empty Array when nothing matches" do
      expect(subject.assessments_for('CVE-1999-0001')).to be_empty
    end
  end
end
