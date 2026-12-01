# frozen_string_literal: true

# Read-only view used by the compliance desk. It joins the surviving versions,
# the audit log and the hold registry so an officer can answer "why was this
# version kept (or destroyed), and under which approval?".
class ComplianceQuery
  def initialize(store:, registry:, audit_log:)
    @store = store
    @registry = registry
    @audit_log = audit_log
  end

  def surviving_versions(record)
    @store.for_item(record)
  end

  def latest_decision(version)
    @audit_log.for_version(version.id).last
  end

  def why_kept(record)
    surviving_versions(record).map do |version|
      entry = latest_decision(version)
      hold = @registry.all.find { |candidate| candidate.id == entry&.hold_id }
      {
        version_id: version.id,
        at: version.created_at,
        event: version.event,
        decision: entry&.decision,
        reason_code: entry&.reason_code,
        detail: entry&.detail,
        hold_id: entry&.hold_id,
        approver: hold&.approver,
        window: hold ? "#{hold.window_start} .. #{hold.window_end}" : nil
      }
    end
  end

  def destroyed_for(record)
    @store.deleted.select { |version| version.item_id == record.id }.map do |version|
      entry = @audit_log.for_version(version.id).last
      { version_id: version.id, at: version.created_at, event: version.event,
        detail: entry&.detail, run_id: entry&.run_id }
    end
  end

  def rejected_holds
    @registry.rejected
  end

  def full_trail(record)
    (surviving_versions(record) + @store.deleted.select { |version|
      version.item_id == record.id
    }).sort_by(&:id).map do |version|
      entry = @audit_log.for_version(version.id).last
      [version, entry]
    end
  end
end
