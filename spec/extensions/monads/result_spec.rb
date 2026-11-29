# frozen_string_literal: true

RSpec.describe Dry::Validation::Result do
  before { Dry::Validation.load_extensions(:monads) }

  let(:schema) do
    Class.new(Dry::Validation::Contract) do
      schema do
        required(:name).filled(:string, size?: 2..4)
      end
    end.new
  end

  let(:result) { schema.(input) }

  context "with valid input" do
    let(:input) { {name: "Jane"} }

    describe "#to_monad" do
      it "returns a Success value" do
        monad = result.to_monad

        expect(monad).to be_a Dry::Monads::Result
        expect(monad).to be_a_success
        expect(monad.value!).to be(result)
      end
    end
  end

  context "with invalid input" do
    let(:input) { {name: ""} }

    describe "#to_monad" do
      it "returns a Failure value" do
        monad = result.to_monad

        expect(monad).to be_a_failure
        expect(monad.failure).to eql(result)
      end
    end

    describe "read/write values through the monad" do
      let(:schema) do
        Class.new(Dry::Validation::Contract) do
          schema do
            required(:name).filled(:string)
            required(:role).filled(:string)
          end

          rule(:role) do
            key.failure("not permitted") if values[:role] == "admin"
          end
        end.new
      end

      it "exposes write values only from a Success and permits backfill from a Failure" do
        success = schema.(name: "Jane", role: "member").to_monad
        failure = schema.(name: "Jane", role: "admin").to_monad

        expect(success).to be_a_success
        expect(success.value!.write_values.to_h).to eql(name: "Jane", role: "member")
        expect(success.value!.permitted_values.to_h).to eql(name: "Jane", role: "member")

        expect(failure).to be_a_failure
        expect(failure.failure.write_values).to be_nil
        expect(failure.failure.permitted_values.to_h).to eql(name: "Jane")
      end
    end
  end
end
