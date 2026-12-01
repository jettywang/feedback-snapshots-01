# frozen_string_literal: true

module RetentionDecisions
  # Kept: covered by a valid, manually reviewed retention hold.
  HELD = "HELD"
  # Kept: the create event is the baseline needed to reify any later version.
  BASELINE = "BASELINE"
  # Kept: within the keep-most-recent-N retention policy.
  POLICY_RECENT = "POLICY_RECENT"
  # Parked, not deleted: policy/verification unavailable or query interrupted.
  PENDING_REVIEW = "PENDING_REVIEW"
  # Destroyed after all checks passed.
  DELETED = "DELETED"
end

# Retention policy: keep the most recent N versions per record. A `nil` or
# missing configuration means the policy cannot be evaluated right now.
class RetentionPolicy
  class Unavailable < StandardError; end

  # A policy source that cannot currently be evaluated (config missing, or a
  # policy change mid-flight). Any attempt to read the keep window raises.
  def self.unconfigured
    allocate
  end

  def initialize(keep_last:)
    raise Unavailable, "retention policy is not configured" if keep_last.nil?
    raise ArgumentError, "keep_last must be a positive integer" unless keep_last.is_a?(Integer) && keep_last.positive?
    @keep_last = keep_last
  end

  def protected_indexes(total)
    raise Unavailable, "retention policy is not configured" unless defined?(@keep_last)
    ((total - @keep_last)...total).to_a
  end
end

# Stand-in for the compliance/verification service the cleaner must consult
# (hold validity check, policy source). `available` toggles an outage or an
# interrupted query; while unavailable, destruction is never allowed.
class ComplianceGateway
  class QueryInterrupted < StandardError; end

  attr_accessor :available

  def initialize(available: true)
    @available = available
  end

  def verify!
    raise QueryInterrupted, "compliance query interrupted" unless @available
  end
end

class VersionCleaner
  include RetentionDecisions

  def initialize(store:, registry:, audit_log:, policy:, gateway:)
    @store = store
    @registry = registry
    @audit_log = audit_log
    @policy = policy
    @gateway = gateway
    @run_sequence = 0
  end

  # Runs cleanup for one record. Decisions are made per version. Under no
  # circumstance does this issue an item-wide delete; at worst a version is
  # parked as PENDING_REVIEW and retried on the next run.
  def run!(record, now:)
    @run_sequence += 1
    run_id = "run-#{@run_sequence}"
    versions = @store.for_item(record)
    protected = policy_protected_indexes(versions.length)
    gateway_ok = verify_gateway

    versions.each_with_index do |version, index|
      decide(run_id, version, index, protected, gateway_ok, now)
    end
    run_id
  end

  private

  def verify_gateway
    @gateway.verify!
    true
  rescue ComplianceGateway::QueryInterrupted
    false
  end

  def policy_protected_indexes(total)
    @policy.protected_indexes(total)
  rescue RetentionPolicy::Unavailable
    :unavailable
  end

  def decide(run_id, version, index, protected, gateway_ok, now)
    holds = @registry.valid_holds_for(version)
    if holds.any?
      keep(run_id, version, HELD,
           "covered by #{holds.map(&:id).join(', ')}: #{holds.map(&:reason).join('; ')}",
           holds.first.id, now)
    elsif version.event == "create"
      keep(run_id, version, BASELINE,
           "create event anchors the chain; deleting it breaks reification",
           nil, now)
    elsif protected == :unavailable || !gateway_ok
      park(run_id, version, now, protected)
    elsif protected.include?(index)
      keep(run_id, version, POLICY_RECENT,
           "within the keep-most-recent-N tail of the record", nil, now)
    else
      destroy(run_id, version, now)
    end
  end

  def keep(run_id, version, decision, detail, hold_id, now)
    @audit_log.record!(
      run_id: run_id, at: now, item_id: version.item_id,
      version_id: version.id, decision: decision,
      reason_code: decision, detail: detail, hold_id: hold_id
    )
  end

  def park(run_id, version, now, protected, message = nil)
    reason =
      if protected == :unavailable
        "retention policy changed or unconfigured; cannot prove this version is eligible to delete"
      else
        "compliance verification unavailable or query interrupted; deletion parked for review"
      end
    reason = "#{reason} (#{message})" if message
    @audit_log.record!(
      run_id: run_id, at: now, item_id: version.item_id,
      version_id: version.id, decision: PENDING_REVIEW,
      reason_code: PENDING_REVIEW, detail: reason, hold_id: nil
    )
  end

  def destroy(run_id, version, now)
    @store.destroy(version)
    @audit_log.record!(
      run_id: run_id, at: now, item_id: version.item_id,
      version_id: version.id, decision: DELETED,
      reason_code: DELETED,
      detail: "outside every hold window, not baseline, outside policy tail",
      hold_id: nil
    )
  end
end
