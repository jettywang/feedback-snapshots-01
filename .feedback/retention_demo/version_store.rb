# frozen_string_literal: true

require "date"

# A PaperTrail-style version record. The attribute names mirror the columns of
# the standard `versions` table (see lib/generators/paper_trail/migrations) so
# the retention logic in this demo maps one-to-one onto ActiveRecord queries:
#
#   item_type, item_id, event, object, object_changes, whodunnit, created_at
#
# Only the storage is in-memory (the offline sandbox has no sqlite3 gem); no
# decision in the cleanup depends on that choice.
class Version
  attr_reader :id, :item_type, :item_id, :event, :object, :object_changes,
              :whodunnit, :created_at

  def initialize(id:, item_type:, item_id:, event:, object:, object_changes:,
                 whodunnit:, created_at:)
    @id = id
    @item_type = item_type
    @item_id = item_id
    @event = event
    @object = object
    @object_changes = object_changes
    @whodunnit = whodunnit
    @created_at = created_at
  end

  # PaperTrail stores a full snapshot in `object`; reify rebuilds the record
  # exactly as it was at that point in time.
  def reify
    object.dup
  end

  def summary
    if event == "create"
      "created with #{object.inspect}"
    elsif event == "destroy"
      "destroyed (last snapshot #{object.inspect})"
    else
      changes = object_changes.map { |attr, (old_value, new_value)|
        "#{attr}: #{old_value.inspect} -> #{new_value.inspect}"
      }.join(", ")
      "update #{changes}"
    end
  end
end

# In-memory stand-in for the `versions` table. `for_item` is the equivalent of
# `PaperTrail::Version.where(item_type:, item_id:).order(:id)`.
class VersionStore
  attr_reader :deleted

  def initialize
    @rows = []
    @deleted = []
    @sequence = 0
  end

  def add(item:, event:, object:, object_changes: nil, whodunnit:, created_at:)
    @sequence += 1
    version = Version.new(
      id: @sequence,
      item_type: item.class.name,
      item_id: item.id,
      event: event,
      object: object,
      object_changes: object_changes,
      whodunnit: whodunnit,
      created_at: created_at
    )
    @rows << version
    version
  end

  # Chronological order, exactly like RecordHistory#sequence for integer keys.
  def for_item(item)
    @rows.select { |version|
      version.item_type == item.class.name && version.item_id == item.id
    }.sort_by(&:id)
  end

  def all
    @rows.sort_by(&:id)
  end

  # Destruction is explicit and scoped to one row at a time. The cleaner never
  # issues a bulk delete against an item, so whole histories cannot disappear
  # wholesale.
  def destroy(version)
    row = @rows.delete(version)
    @deleted << row if row
    row
  end
end
