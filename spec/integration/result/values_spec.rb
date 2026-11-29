# frozen_string_literal: true

RSpec.describe Dry::Validation::Result, "#write_values and #permitted_values" do
  subject(:contract) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "ProfileContract"
      end

      params do
        required(:email).filled(:string)
        required(:role).filled(:string, included_in?: %w[member admin])
        optional(:display_name).filled(:string)
      end

      rule(:role) do
        key.failure("cannot assign admin without an admin context") if values[:role] == "admin"
      end
    end.new
  end

  describe "#write_values" do
    it "exposes the values on a successful result" do
      result = contract.(email: "jane@doe.org", role: "member", display_name: "Jane")

      expect(result).to be_success
      expect(result.write_values).to be_a(Dry::Validation::Values)
      expect(result.write_values.to_h).to eql(
        email: "jane@doe.org", role: "member", display_name: "Jane"
      )
    end

    it "returns nil on a rule failure so nothing can be persisted" do
      result = contract.(email: "jane@doe.org", role: "admin", display_name: "Jane")

      expect(result).to be_failure
      expect(result.write_values).to be_nil
    end

    it "returns nil on a schema failure" do
      result = contract.(role: "member")

      expect(result).to be_failure
      expect(result.write_values).to be_nil
    end
  end

  describe "#permitted_values" do
    it "returns every value on a successful result" do
      result = contract.(email: "jane@doe.org", role: "member", display_name: "Jane")

      expect(result.permitted_values).to be_a(Dry::Validation::Values)
      expect(result.permitted_values.to_h).to eql(result.values.to_h)
    end

    it "keeps the valid fields when a cross-field rule fails" do
      result = contract.(email: "jane@doe.org", role: "admin", display_name: "Jane")

      expect(result.errors.to_h).to eql(role: ["cannot assign admin without an admin context"])
      expect(result.permitted_values.to_h).to eql(
        email: "jane@doe.org", display_name: "Jane"
      )
    end

    it "keeps the valid fields when a base type check fails" do
      result = contract.(role: "member", display_name: "Jane")

      expect(result.errors.to_h).to eql(email: ["is missing"])
      expect(result.permitted_values.to_h).to eql(role: "member", display_name: "Jane")
    end

    it "drops the whole root key when a nested value has an error" do
      nested_contract = Class.new(Dry::Validation::Contract) do
        params do
          required(:email).filled(:string)
          optional(:address).hash do
            required(:city).filled(:string)
            required(:zip).filled(:string)
          end
        end
      end.new

      result = nested_contract.(
        email: "jane@doe.org",
        address: {city: "", zip: "12345"}
      )

      expect(result.permitted_values.to_h).to eql(email: "jane@doe.org")
    end

    it "does not mutate the original values" do
      result = contract.(email: "jane@doe.org", role: "admin")

      expect(result.permitted_values.to_h).to eql(email: "jane@doe.org")
      expect(result.values.to_h).to eql(email: "jane@doe.org", role: "admin")
    end
  end
end
