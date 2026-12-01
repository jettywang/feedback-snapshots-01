# frozen_string_literal: true

# Minimal `has_paper_trail` analogue: every create/update/destroy appends a
# Version with a full `object` snapshot and, for updates, `object_changes`.
# Reading the current record and reifying old versions stays available at all
# times, including after cleanup runs.
module VersionedRecord
  attr_reader :id, :created_at, :updated_at

  def self.included(base)
    base.extend(ClassMethods)
  end

  module ClassMethods
    def version_store
      @version_store ||= VersionStore.new
    end

    def instances
      @instances ||= {}
    end

    def find(id)
      instances.fetch(id)
    end

    def versions_for(record)
      version_store.for_item(record)
    end
  end

  def versions
    self.class.versions_for(self)
  end

  def version_store
    self.class.version_store
  end

  def snapshot
    attributes.dup
  end

  def record_event!(event, whodunnit:, at:, changes: nil)
    version_store.add(
      item: self,
      event: event,
      object: snapshot,
      object_changes: changes,
      whodunnit: whodunnit,
      created_at: at
    )
  end

  # Rebuilds the record as it was at the given version, mirroring
  # `PaperTrail::Version#reify`. The live record is not modified.
  def reify(version)
    version.reify
  end
end

class Contract
  include VersionedRecord

  ATTRIBUTES = %i[id title status amount owner signed_at].freeze
  attr_accessor :title, :status, :amount, :owner, :signed_at

  @id_sequence = 0

  def self.create!(title:, status:, amount:, owner:, whodunnit:, at:)
    @id_sequence += 1
    record = new
    record.instance_variable_set(:@id, "C-%04d" % @id_sequence)
    record.title = title
    record.status = status
    record.amount = amount
    record.owner = owner
    record.signed_at = nil
    record.instance_variable_set(:@created_at, at)
    record.instance_variable_set(:@updated_at, at)
    instances[record.id] = record
    record.record_event!("create", whodunnit: whodunnit, at: at)
    record
  end

  def update!(whodunnit:, at:, **changes)
    before = snapshot
    changes.each do |key, value|
      raise ArgumentError, "unknown attribute #{key}" unless ATTRIBUTES.include?(key)
      public_send("#{key}=", value)
    end
    @updated_at = at
    object_changes = changes.keys.to_h { |key| [key.to_s, [before[key], public_send(key)]] }
    record_event!("update", whodunnit: whodunnit, at: at, changes: object_changes)
  end

  def destroy!(whodunnit:, at:)
    record_event!("destroy", whodunnit: whodunnit, at: at)
    self.class.instances.delete(id)
  end

  def attributes
    ATTRIBUTES.map { |key| [key, instance_variable_get("@#{key}")] }.to_h
  end
end
