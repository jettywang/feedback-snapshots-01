# frozen_string_literal: true

require "digest"
require "json"

module SecurityMigration
  # Stable fingerprints for the exact values an approval is bound to.
  #
  # Approvals never match on a bare value alone: the ledger record also carries
  # the canonical setting and the source key that was explicitly registered.
  module Fingerprint
    module_function

    def of(value)
      Digest::SHA256.hexdigest(canonical_json(value))
    end

    def canonical_json(value)
      JSON.generate(canonicalize(value))
    end

    def canonicalize(value)
      case value
      when Hash
        value.keys.sort_by(&:to_s).each_with_object({}) do |key, normalized|
          normalized[key.to_s] = canonicalize(value[key])
        end
      when Array
        value.map { |item| canonicalize(item) }
      else
        value
      end
    end
  end
end
