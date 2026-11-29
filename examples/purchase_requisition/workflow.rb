# frozen_string_literal: true

require_relative "contract"

module PurchaseRequisition
  # Roles are confirmed by the application *before* calling the workflow; the
  # actor carried in here is an already-authenticated identity, never
  # re-authorized inside the domain layer.
  Actor = Data.define(:name, :role)

  # A review receipt: an explicit requisition version plus the exact field
  # scope the reviewer signed off.
  Approval = Data.define(:version, :fields, :reviewer)

  # What a successful action hands over to the save operation: the action
  # that actually passed, the fields covered by valid approvals, and the
  # requisition version that takes effect.
  Decision = Data.define(:action, :approved_fields, :version)

  # What every call returns to its caller. A failed validation still carries
  # form errors; a stale or out-of-scope request carries a failure reason.
  # Neither replaces any already-confirmed material.
  Outcome = Data.define(:decision, :form_errors, :failure) do
    def self.failure(reason, **details)
      new(decision: nil, form_errors: {}, failure: {reason: reason, **details})
    end

    def self.invalid(form_errors)
      new(decision: nil, form_errors: form_errors, failure: nil)
    end

    def self.passed(decision)
      new(decision: decision, form_errors: {}, failure: nil)
    end

    def ok?
      failure.nil? && form_errors.empty?
    end

    def action
      decision&.action
    end

    def version
      decision&.version
    end

    def approved_fields
      decision ? decision.approved_fields : []
    end
  end

  # The save operation behind the workflow. It only ever receives a Decision
  # produced by a passed action, and journals everything it persists so the
  # actually-saved versions can be audited.
  Store = Data.define(:record, :approvals, :journal) do
    def self.empty
      new(record: nil, approvals: [], journal: [])
    end

    def persist(attributes:, approvals:, decision:)
      version = decision.version
      record = {version: version, attributes: attributes}
      journal << {action: decision.action, version: version,
                  approved_fields: decision.approved_fields}
      with(record: record, approvals: approvals)
    end

    def saved_versions
      journal.map { |entry| entry[:version] }
    end
  end

  # Coordinates drafting and reviewing over one shared contract structure.
  class Workflow
    attr_reader :store

    def initialize(draft_contract: DraftContract.new,
                   review_contract: ReviewContract.new,
                   store: Store.empty)
      @draft_contract = draft_contract
      @review_contract = review_contract
      @store = store
    end

    # 拟定 / 重提: validate the submission, bump the version, and keep only
    # the review receipts whose field scope survived the change.
    def draft(attributes, actor:)
      result = @draft_contract.call(attributes)
      return Outcome.invalid(result.errors.to_h) unless result.success?

      confirmed = result.to_h
      changed = changed_fields(confirmed)
      version = current_version + 1
      # Surviving receipts are carried forward: the fields they cover did not
      # change, so the same evidence now binds to the new version.
      approvals = valid_approvals_after(changed).map do |approval|
        approval.with(version: version)
      end
      decision = Decision.new(action: :draft, version: version,
                              approved_fields: covered_fields(approvals, version))
      @store = @store.persist(attributes: confirmed, approvals: approvals,
                              decision: decision)
      Outcome.passed(decision)
    end

    # 复核: approve an explicit version and field scope. The saved attributes
    # are re-checked against the shared contract before the receipt is
    # issued; a receipt for an old version is rejected and can never fill in
    # for the current one.
    def review(version:, fields:, actor:)
      return Outcome.failure(:no_requisition) if @store.record.nil?
      unless version == current_version
        return Outcome.failure(:stale_version, expected: current_version,
                               received: version)
      end

      unknown = fields.map(&:to_sym) - RequisitionContract::ALL_FIELDS
      return Outcome.failure(:unknown_fields, fields: unknown) if unknown.any?

      result = @review_contract.call(@store.record[:attributes])
      return Outcome.invalid(result.errors.to_h) unless result.success?

      receipt = Approval.new(version: version, fields: fields.map(&:to_sym).sort,
                             reviewer: actor.name)
      approvals = @store.approvals + [receipt]
      decision = Decision.new(action: :review, version: version,
                              approved_fields: covered_fields(approvals, version))
      @store = @store.persist(attributes: @store.record[:attributes],
                              approvals: approvals, decision: decision)
      Outcome.passed(decision)
    end

    def current_version
      @store.record ? @store.record[:version] : 0
    end

    # Receipts still in force for the current version.
    def valid_approvals
      @store.approvals.select { |approval| approval.version == current_version }
    end

    def approved_fields
      valid_approvals.flat_map(&:fields).uniq.sort
    end

    # A requisition is fully reviewed once every permission field is covered
    # by a receipt issued for the current version.
    def fully_approved?
      (RequisitionContract::PERMISSION_FIELDS - approved_fields).empty? &&
        !@store.record.nil?
    end

    private

    def changed_fields(confirmed)
      previous = @store.record ? @store.record[:attributes] : {}
      confirmed.keys.select { |key| confirmed[key] != previous[key] }
    end

    # Unchanged review evidence stays valid; a receipt is dropped only when
    # the resubmission touched a field inside its own scope.
    def valid_approvals_after(changed)
      @store.approvals.reject do |approval|
        (approval.fields & changed).any?
      end
    end

    def covered_fields(approvals, version)
      approvals.select { |approval| approval.version == version }
               .flat_map(&:fields).uniq.sort
    end
  end
end
