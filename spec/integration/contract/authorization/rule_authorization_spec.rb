# frozen_string_literal: true

require "dry/validation/contract"

RSpec.describe Dry::Validation::Contract, "rule authorization" do
  subject(:contract) { contract_class.new }

  let(:contract_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "GuardedContract"
      end

      params do
        required(:action).filled(:string)
        optional(:role).maybe(:string)
      end

      rule(:action).authorize(:supervisor) do
        key.failure("only supervisors may approve") if value == "approve"
      end
    end
  end

  it "does not evaluate a guarded rule without a trusted role" do
    result = contract.(action: "approve")

    expect(result).to be_failure
    expect(result.errors.to_h[:action]).to include(
      a_hash_including(code: :rule_not_authorized)
    )
    expect(result.denied?).to be(true)
  end

  it "evaluates a guarded rule with a trusted role from context" do
    result = contract.({action: "approve"}, {roles: ["supervisor"]})

    expect(result.errors.to_h).to eql(action: ["only supervisors may approve"])
    expect(result.denied?).to be(false)
  end

  it "ignores a role supplied only with the input" do
    result = contract.(action: "approve", role: "supervisor")

    expect(result.authorization.roles).to eql([])
    expect(result.denied?).to be(true)
  end

  it "accepts symbols and a single role value" do
    result = contract.({action: "approve"}, {roles: :supervisor})

    expect(result.authorization.roles).to eql(["supervisor"])
    expect(result.denied?).to be(false)
  end

  it "reads trusted roles from a configurable context key" do
    klass = Class.new(Dry::Validation::Contract) do
      config.authorization_key = :confirmed_roles

      params { required(:action).filled(:string) }

      rule(:action).authorize(:supervisor) do
        key.failure("only supervisors may approve")
      end
    end

    result = klass.new.call({action: "approve"}, {confirmed_roles: ["supervisor"]})

    expect(result.authorization.roles).to eql(["supervisor"])
    expect(result.denied?).to be(false)
  end

  it "supports roles provided through default context" do
    contract = contract_class.new(default_context: {roles: ["supervisor"]})

    expect(contract.(action: "approve").errors.to_h).to eql(
      action: ["only supervisors may approve"]
    )
  end

  it "exposes the decision reason" do
    result = contract.(action: "approve")
    decision = result.authorization.decisions.first

    expect(decision).to include(
      allowed: false,
      source: :context,
      path: [:action],
      required_roles: ["supervisor"],
      trusted_roles: [],
      rule: 0
    )
    expect(decision[:reason]).to eql("requires one of: supervisor")
  end

  it "records a denied outcome in the rule trace" do
    expect(contract.(action: "approve").rule_trace).to eql(
      [{
        rule: 0,
        keys: [:action],
        outcome: :denied,
        required_roles: ["supervisor"],
        trusted_roles: [],
        reason: :not_authorized,
        denied: [{
          path: [:action],
          required_roles: ["supervisor"],
          reason: "requires one of: supervisor"
        }]
      }]
    )
  end

  context "with alternative roles" do
    let(:contract_class) do
      Class.new(Dry::Validation::Contract) do
        params { required(:action).filled(:string) }

        rule(:action).authorize(:supervisor, :admin) do
          key.failure("not allowed")
        end
      end
    end

    it "allows any one of the required roles" do
      expect(contract.call({action: "x"}, roles: ["admin"]).denied?).to be(false)
    end

    it "denies when none of the roles are trusted" do
      expect(contract.call({action: "x"}, roles: ["clerk"]).denied?).to be(true)
    end
  end
end
