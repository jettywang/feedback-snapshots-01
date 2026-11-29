# frozen_string_literal: true

require "dry-validation"

# Contract guarding an account profile update.
#
# The schema enforces base type checks. The rule adds a cross-field
# permission check that the schema cannot express on its own.
class ProfileContract < Dry::Validation::Contract
  params do
    required(:email).filled(:string)
    required(:role).filled(:string, included_in?: %w[member admin])
    optional(:display_name).filled(:string)
  end

  # A member is not allowed to promote themselves to the admin role.
  rule(:role) do
    key.failure("cannot assign admin without an admin context") if values[:role] == "admin"
  end
end

# Update service with a single explicit commit entry point.
#
# It only accepts write values produced by a successful contract result.
# A rejected contract never reaches the store; the caller uses the
# permitted values instead to backfill the form.
class ProfileUpdateService
  class Store
    attr_reader :records

    def initialize(records)
      @records = records
    end

    def find(id)
      records.fetch(id)
    end

    def write(id, attributes)
      records[id] = records.fetch(id).merge(attributes)
    end
  end

  attr_reader :store

  def initialize(contract:, store:)
    @contract = contract
    @store = store
  end

  # @return [Dry::Validation::Result]
  def submit(id, input, context = {})
    result = @contract.call(input, context)

    # write_values is nil on failure, so the store stays untouched.
    @store.write(id, result.write_values.to_h) if result.success?

    result
  end
end

contract = ProfileContract.new
service = ProfileUpdateService.new(
  contract: contract,
  store: ProfileUpdateService::Store.new(
    1 => {email: "jane@doe.org", role: "member", display_name: "Jane"}
  )
)

scenarios = {
  "full success" => {email: "jane@doe.org", role: "member", display_name: "Jane Doe"},
  "cross-field permission failure (base types pass)" => {
    email: "jane@doe.org", role: "admin", display_name: "Jane Doe"
  },
  "missing field (base type failure)" => {role: "member", display_name: "Jane Doe"}
}

scenarios.each do |name, input|
  puts "=== #{name} ==="

  result = service.submit(1, input)

  puts "success?        => #{result.success?}"
  puts "errors          => #{result.errors.to_h.inspect}"

  # Read side: what the form may render again after a rejection.
  puts "permitted_values=> #{result.permitted_values.to_h.inspect}"

  # Write side: only a successful result exposes values for persistence.
  puts "write_values    => #{result.write_values&.to_h.inspect}"
  puts "stored record   => #{service.store.find(1).inspect}"
  puts
end

# The runtime context is validated together with the submitted data boundary.
begin
  contract.call({email: "jane@doe.org", role: "member"}, "not-a-hash")
rescue ArgumentError => e
  puts "context boundary => #{e.message}"
end

# Monads callers keep the original success/failure discrimination.
begin
  require "dry/monads"
  Dry::Validation.load_extensions(:monads)

  monad = contract.call(email: "jane@doe.org", role: "admin").to_monad
  puts "monad           => #{monad.class}"
rescue LoadError
  puts "monad           => dry-monads not installed, skipping"
end
