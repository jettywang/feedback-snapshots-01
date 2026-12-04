# frozen_string_literal: true

require "json"
require "time"
require "securerandom"

module SecurityMigration
  # A single approval grant (or revocation) for a security setting value.
  #
  # An approval is anchored to the stable `canonical_key` of the setting and to
  # the `registered_key` that was explicitly written when the grant was made.
  # It is additionally bound to the exact value fingerprint. That triple is what
  # lets an approval survive a hierarchy rollback without approving values that
  # merely coincide with a default.
  class ApprovalRecord
    STATUSES = %w[granted revoked].freeze

    attr_reader :approval_id, :canonical_key, :registered_key, :origin,
                :value, :fingerprint, :approver, :approved_at, :status, :scope

    def initialize(attributes)
      @approval_id = fetch(attributes, :approval_id)
      @canonical_key = fetch(attributes, :canonical_key).to_s
      @registered_key = fetch(attributes, :registered_key).to_s
      @origin = attributes[:origin]
      @value = attributes[:value]
      @fingerprint = attributes[:fingerprint] || Fingerprint.of(@value)
      @approver = attributes[:approver]
      @approved_at = attributes[:approved_at]
      @status = attributes[:status] || "granted"
      @scope = attributes[:scope]
      raise ArgumentError, "unknown approval status: #{@status}" unless STATUSES.include?(@status)
    end

    def granted?
      @status == "granted"
    end

    def revoked?
      @status == "revoked"
    end

    def self.from_h(hash)
      pick = lambda do |*names|
        names.each do |name|
          return hash[name] if hash.key?(name)
        end
        nil
      end

      new(
        approval_id: pick.call("approval_id", :approval_id),
        canonical_key: pick.call("canonical_key", :canonical_key),
        registered_key: pick.call("registered_key", :registered_key),
        origin: pick.call("origin", :origin),
        value: pick.call("value", :value),
        fingerprint: pick.call("value_fingerprint", "fingerprint", :value_fingerprint, :fingerprint),
        approver: pick.call("approver", :approver),
        approved_at: pick.call("approved_at", :approved_at),
        status: pick.call("status", :status),
        scope: pick.call("scope", :scope)
      )
    end

    def to_h
      {
        approval_id: @approval_id,
        canonical_key: @canonical_key,
        registered_key: @registered_key,
        origin: @origin,
        value: @value,
        value_fingerprint: @fingerprint,
        approver: @approver,
        approved_at: @approved_at,
        status: @status,
        scope: @scope
      }.compact
    end

    private

    def fetch(attributes, key)
      return attributes[key] if attributes.key?(key)

      attributes[key.to_s]
    end
  end

  # The approval attached to a resolved source. `carried` marks a grant that
  # was originally registered at another key in the same mapping family and is
  # now honored through the current source key (the rollback case).
  class ApprovalLink
    attr_reader :record, :carried, :carried_from

    def initialize(record:, carried: false, carried_from: nil)
      @record = record
      @carried = carried
      @carried_from = carried_from
    end

    def carried?
      @carried
    end

    %i[approval_id canonical_key registered_key origin approver approved_at
       status scope fingerprint].each do |name|
      define_method(name) { @record.public_send(name) }
    end

    def approved?
      @record.granted?
    end

    def to_h
      @record.to_h.merge(
        "carried" => @carried,
        "carried_from" => @carried_from
      )
    end
  end

  # Collection of approval records with source-aware matching.
  class ApprovalLedger
    attr_reader :records

    def initialize(records = [])
      @records = records
    end

    def self.load(path)
      data = JSON.parse(File.read(path))
      from_hash(data)
    end

    def self.from_hash(data)
      entries = data.is_a?(Hash) ? Array(data["approvals"] || data[:approvals]) : Array(data)
      new(entries.map { |entry| ApprovalRecord.from_h(entry) })
    end

    def add(record)
      @records << record
      record
    end

    # Issue a new grant against an explicitly registered source.
    def grant!(canonical_key:, registered_key:, value:, approver:, origin: nil,
               approval_id: nil, approved_at: nil, scope: nil, status: "granted")
      record = ApprovalRecord.new(
        approval_id: approval_id || "APR-#{SecureRandom.hex(6).upcase}",
        canonical_key: canonical_key,
        registered_key: registered_key,
        origin: origin,
        value: value,
        approver: approver,
        approved_at: approved_at || Time.now.iso8601,
        status: status,
        scope: scope
      )
      add(record)
    end

    # Find the grant governing `source` for `mapping`.
    #
    # An exact match on the currently read source key wins. Otherwise a granted
    # record for the same canonical setting and the same value fingerprint,
    # registered at another key in the mapping's key family, is returned as a
    # carried link. Default sources are never passed here by the resolver.
    def approval_for(mapping, source)
      candidates = @records.select do |record|
        record.granted? &&
          record.canonical_key == mapping.canonical_key &&
          record.fingerprint == source.fingerprint &&
          mapping.key_family.include?(record.registered_key)
      end
      return nil if candidates.empty?

      exact = candidates.find { |record| record.registered_key == source.key }
      return ApprovalLink.new(record: exact, carried: false) if exact

      record = candidates.max_by { |candidate| candidate.approved_at.to_s }
      ApprovalLink.new(record: record, carried: true, carried_from: record.registered_key)
    end

    # All records (including revoked) bound to a mapping, useful for audits.
    def records_for(mapping)
      @records.select { |record| record.canonical_key == mapping.canonical_key }
    end
  end
end
