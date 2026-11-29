# frozen_string_literal: true

RSpec.describe Dry::Validation::Contract, "classification" do
  subject(:contract) { contract_class.new }

  let(:input) do
    {
      applicant: "placeholder-applicant",
      department: "placeholder-department",
      salary_band: "placeholder-band",
      performance_score: 0
    }
  end

  context "with declared input and output levels" do
    let(:contract_class) do
      Class.new(Dry::Validation::Contract) do
        params do
          required(:applicant).filled(:string)
          required(:department).filled(:string)
          required(:salary_band).filled(:string)
          required(:performance_score).filled(:integer)
        end

        classify_input :applicant, as: :public
        classify_input :department, as: :public
        classify_input :salary_band, as: :internal

        rule(:applicant, :department) do |context:|
          context[:summary] = "PLACEHOLDER: #{values[:applicant]} / #{values[:department]}"
        end

        rule(:salary_band, :performance_score) do |context:|
          context[:review_note] = "PLACEHOLDER: #{values[:salary_band]}##{values[:performance_score]}"
        end

        classify_output :summary, as: :public
        classify_output :review_note, as: :public
      end
    end

    let(:result) { contract.(input) }

    it "keeps validation semantics unchanged" do
      expect(result).to be_success
      expect(result.errors.to_h).to be_empty
      expect(result.context[:summary]).to eql("PLACEHOLDER: placeholder-applicant / placeholder-department")
      expect(result.context[:review_note]).to eql("PLACEHOLDER: placeholder-band#0")
    end

    it "still reports failures normally" do
      expect(contract.(input.merge(applicant: ""))).to be_failure
    end

    it "classifies an output that only reads public inputs as public" do
      entry = result.classification_report[:summary]

      expect(entry.level).to be(:public)
      expect(entry).not_to be_pending
      expect(entry.inputs).to eql([:applicant] => :public, [:department] => :public)
      expect(entry.rule_keys).to eql(%i[applicant department])
    end

    it "marks a declared-public output as pending when it reads an undeclared input" do
      entry = result.classification_report[:review_note]

      expect(entry).to be_pending
      expect(entry.level).to be(:pending)
      expect(entry.evidenced_level).to be(:internal)
      expect(entry.unknown_inputs).to eql([[:performance_score]])
    end

    it "exposes a traceable report hash" do
      report = result.classification_report.to_h

      expect(report[:summary][:level]).to be(:public)
      expect(report[:review_note][:level]).to be(:pending)
      expect(report[:review_note][:inputs]).to include([:salary_band] => :internal)
    end
  end

  context "when a declared-public output reads only declared internal inputs" do
    let(:contract_class) do
      Class.new(Dry::Validation::Contract) do
        params do
          required(:applicant).filled(:string)
          required(:salary_band).filled(:string)
        end

        classify_input :applicant, as: :public
        classify_input :salary_band, as: :internal

        rule(:salary_band) do |context:|
          context[:review_note] = "PLACEHOLDER: #{values[:salary_band]}"
        end

        classify_output :review_note, as: :public
      end
    end

    it "raises the effective level to the highest input level" do
      entry = contract.(applicant: "placeholder", salary_band: "placeholder-band")
                      .classification_report[:review_note]

      expect(entry.declared).to be(:public)
      expect(entry.level).to be(:internal)
      expect(entry).not_to be_pending
    end
  end

  context "without any classification declarations" do
    let(:contract_class) do
      Class.new(Dry::Validation::Contract) do
        params do
          required(:applicant).filled(:string)
        end

        rule(:applicant) do |context:|
          context[:summary] = values[:applicant]
        end
      end
    end

    it "does not build a report and leaves the context untouched" do
      result = contract.(applicant: "placeholder")

      expect(result.classification_report).to be_nil
      expect(result.context[:summary]).to eql("placeholder")
    end
  end

  context "with an invalid level" do
    it "raises an argument error" do
      expect {
        Class.new(Dry::Validation::Contract) do
          classify_input :applicant, as: :unknown_level
        end
      }.to raise_error(ArgumentError, /unknown classification level/)
    end
  end
end
