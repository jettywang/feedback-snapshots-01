# frozen_string_literal: true

# A manually reviewed retention exception. A hold is scoped to ONE specific
# record and ONE explicit time window: it can never protect an item it does not
# name, nor a version outside its window.
class RetentionHold
  class InvalidHold < StandardError; end

  attr_reader :id, :item_type, :item_id, :window_start, :window_end,
              :reason, :approver, :rejection_reason

  def initialize(id:, item:, window_start:, window_end:, reason:, approver:)
    @id = id
    @item_type = item.class.name
    @item_id = item.id
    @window_start = window_start
    @window_end = window_end
    @reason = reason
    @approver = approver
    @rejection_reason = nil
    validate!
  end

  # Builds a candidate without raising, so the registry can reject malformed
  # submissions and keep the reason on record.
  def self.build_unsafe(id:, item_type:, item_id:, window_start:, window_end:,
                        reason:, approver:)
    allocate.tap do |hold|
      hold.instance_variable_set(:@id, id)
      hold.instance_variable_set(:@item_type, item_type)
      hold.instance_variable_set(:@item_id, item_id)
      hold.instance_variable_set(:@window_start, window_start)
      hold.instance_variable_set(:@window_end, window_end)
      hold.instance_variable_set(:@reason, reason)
      hold.instance_variable_set(:@approver, approver)
      hold.instance_variable_set(:@rejection_reason, nil)
      hold.validate
    end
  end

  def valid?
    @rejection_reason.nil?
  end

  # Approvals take effect only for the named record and the audited window.
  # Comparison is calendar-day based, matching a compliance window expressed
  # as start/end dates against the version's timestamp.
  def covers?(version)
    version_date = version.created_at.utc.to_date
    version.item_type == @item_type &&
      version.item_id == @item_id &&
      version_date >= @window_start &&
      version_date <= @window_end
  end

  # Populates `rejection_reason` without raising; returns whether the hold is
  # admissible. The registry rejects candidates that return false.
  def validate
    problems = []
    problems << "window_start is required" if @window_start.nil?
    problems << "window_end is required" if @window_end.nil?
    if @window_start && @window_end && @window_end < @window_start
      problems << "window_end (#{@window_end}) precedes window_start (#{@window_start})"
    end
    problems << "reason is required" if @reason.nil? || @reason.strip.empty?
    problems << "approver is required" if @approver.nil? || @approver.strip.empty?
    @rejection_reason = problems.empty? ? nil : problems.join("; ")
    valid?
  end

  def validate!
    raise InvalidHold, "hold #{@id} rejected: #{@rejection_reason}" unless validate
  end
end

# Registry of submitted approvals. Invalid submissions are rejected up front and
# kept separately with the reason, so a bad hold can never silently retain data.
class HoldRegistry
  attr_reader :rejected

  def initialize
    @holds = []
    @rejected = []
  end

  def submit(hold)
    unless hold.valid?
      @rejected << {
        hold: hold,
        error: "hold #{hold.id} rejected: #{hold.rejection_reason}",
        at: Time.now.utc
      }
      return nil
    end
    @holds << hold
    hold
  rescue RetentionHold::InvalidHold => e
    @rejected << { hold: hold, error: e.message, at: Time.now.utc }
    nil
  end

  def valid_holds_for(version)
    @holds.select { |hold| hold.valid? && hold.covers?(version) }
  end

  def all
    @holds.dup
  end
end

# Append-only audit trail of every cleanup decision. Entries are never updated
# or deleted; this is what the compliance desk reads to explain why a version
# was kept, parked for review, or destroyed.
class AuditLog
  Entry = Struct.new(:run_id, :at, :item_id, :version_id, :decision,
                     :reason_code, :detail, :hold_id, keyword_init: true)

  def initialize
    @entries = []
  end

  def record!(**attributes)
    @entries << Entry.new(**attributes)
  end

  def for_item(item_id)
    @entries.select { |entry| entry.item_id == item_id }
  end

  def for_version(version_id)
    @entries.select { |entry| entry.version_id == version_id }
  end

  def all
    @entries.dup
  end
end
